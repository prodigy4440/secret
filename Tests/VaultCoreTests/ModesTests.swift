import XCTest

@testable import VaultCore
import VaultTesting

/// How often the user is asked, and what is remembered about each credential.
final class ModesTests: ServiceTestCase {
  override var sealing: Bool { true }

  private let session = Limits(mode: .session, minutes: 15)
  private let open = Limits(mode: .open)
  private let purposes: [ServiceRequest.Purpose] = [.show, .copy, .output, .run(program: "make")]

  private let setupKey =
    "otpauth://totp/secret?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=30"

  // MARK: Helpers

  private func set(_ name: String, _ limits: Limits) throws {
    let request = ServiceRequest.limit(name: name, to: limits)
    let reply = try send(.request(request))
    guard case .challenge(let challenge) = reply else { return XCTAssertEqual(reply, .done) }
    XCTAssertEqual(try send(.proof(proof(challenge, request))), .done)
  }
  /// Uses an open credential the way the client does, without a fingerprint.
  private func use(
    _ request: ServiceRequest, from peer: Peer? = nil, between: () throws -> Void = {}
  ) throws -> ServiceMessage {
    let reply = try send(.request(request), from: peer)
    guard case .unlock(let id, let locks, _) = reply else { throw Failure("Not open: \(reply)") }
    try between()
    return try send(.unlocked(id: id, keys: locks.map { try keys.open($0) }), from: peer)
  }
  private func listed(_ name: String) throws -> IsolatedEntry {
    guard case .entries(let entries, _, _) = try send(.request(.list(after: ""))),
      let entry = entries.first(where: { $0.name == name })
    else { throw Failure("Not listed") }
    return entry
  }
  private func note(_ name: String) throws -> URL {
    let sealed = try XCTUnwrap(vault.sealed(alice.uid))
    return sealed.folder.appendingPathComponent("notes/" + entryFile(name).lastPathComponent)
  }
  private func notices() throws -> [Notice] {
    guard case .notices(let all) = try send(.request(.notices)) else { throw Failure("No notices") }
    return all
  }
  private func history() throws -> String {
    String(decoding: try vault.history(uid: alice.uid), as: UTF8.self)
  }
  private func isAsked(_ request: ServiceRequest) throws -> String {
    // Three refusals in a minute would be too many.
    now += 61
    defer { _ = try? send(.cancel) }
    return try challenge(request).text
  }

  // MARK: Modes

  func testEveryUseInEveryMode() throws {
    try add("app/key")
    try add("app/prod/key")
    let code = ServiceRequest.add(
      name: "app/code", value: setupKey, description: "", rule: "otp")
    XCTAssertEqual(try send(.request(code)), .done)
    XCTAssertEqual(try listed("app/key").mode, .ask)
    for limits in [.strictest, session, open] {
      try set("app/key", limits)
      XCTAssertEqual(try listed("app/key").mode, limits.mode)
      XCTAssertEqual(try listed("app/key").minutes, limits.minutes)
      for purpose in purposes {
        let request = ServiceRequest.read(names: ["app/key"], purpose: purpose)
        if limits.mode == .open {
          XCTAssertEqual(try use(request), .values(["value-one"]))
        } else {
          _ = try isAsked(request)
        }
      }
      // These always need an approval.
      for request: ServiceRequest in [
        .read(names: ["app/key"], purpose: .move), .compare(name: "app/key", value: "value-one"),
        .moveIn(names: ["app/key"], limits: [.strictest]),
        .delete(name: "app/key"), .rename(name: "app/key", to: "b"), .rotate(name: "app/key", value: "two"),
        .describe(name: "app/key", text: "x"), .setUsername(name: "app/key", username: "x"),
        .protect(name: "app/key", rule: "https://a.example/me"),
        .export(login: 0, production: false, path: "/tmp/x"),
      ] { _ = try isAsked(request) }
    }
  }

  func testProductionAndCodesAlwaysAsk() throws {
    try add("app/prod/key")
    for limits in [session, open] {
      assertDenied(try send(.request(.limit(name: "app/prod/key", to: limits))), "always")
    }
    XCTAssertEqual(try send(.request(.limit(name: "app/prod/key", to: .strictest))), .done)
  }

  func testABrokerOnlyEntryCanBeOpenForItsAddress() throws {
    try add("github/token", "tok_123456", rule: "https://a.example/me")
    try set("github/token", open)
    guard case .unlock = try send(.request(.broker(name: "github/token"))) else {
      return XCTFail("Was asked")
    }
    _ = try send(.cancel)
    assertDenied(try send(.request(read("github/token"))), "Broker-only")
    // It never becomes readable, in no mode.
    assertDenied(try send(.request(.protect(name: "github/token", rule: "touch"))), "Broker-only")
  }

  func testSeveralAskOnlyForThoseThatNeedIt() throws {
    for name in ["a", "b", "c"] { try add(name, "value-" + name) }
    try set("a", open)
    try set("c", open)
    let mixed = ServiceRequest.read(names: ["a", "b", "c"], purpose: .run(program: "make"))
    let challenge = try challenge(mixed)
    XCTAssertEqual(challenge.text, "give b to the program \"make\"")
    XCTAssertEqual(
      try send(.proof(proof(challenge, mixed))), .values(["value-a", "value-b", "value-c"]))
    XCTAssertEqual(
      try use(.read(names: ["a", "c"], purpose: .show)), .values(["value-a", "value-c"]))
    XCTAssertTrue(try history().contains("run/make open a success"))
    XCTAssertTrue(try history().contains("run/make b success"))
  }

  // MARK: Changing the mode

  func testOnlyLooseningAsks() throws {
    try add("app/key")
    let hour = Limits(mode: .session, minutes: 60)
    for (from, to, text) in [
      (Limits.strictest, session, "change app/key from ask to session, 15 minutes"),
      (session, hour, "change app/key from session, 15 minutes to session, 60 minutes"),
      (hour, open, "change app/key from session, 60 minutes to open, without any approval"),
    ] {
      try set("app/key", from)
      XCTAssertEqual(try isAsked(.limit(name: "app/key", to: to)), text)
      XCTAssertEqual(try listed("app/key").mode, from.mode)
      try set("app/key", to)
      let saved = try Data(disk: entryFile("app/key"))
      XCTAssertEqual(try send(.request(.limit(name: "app/key", to: from))), .done)
      XCTAssertEqual(try listed("app/key").mode, from.mode)
      XCTAssertEqual(try Data(disk: entryFile("app/key")), saved, "Tightening writes only the note")
    }
    for minutes in [4, 481, nil] {
      assertFailed(
        try send(.request(.limit(name: "app/key", to: Limits(mode: .session, minutes: minutes)))))
    }
  }

  func testTighteningWhileThePromptIsOpenWins() throws {
    try add("app/key")
    try set("app/key", open)
    let other = Peer(uid: alice.uid, connection: UUID())
    let reply = try use(read("app/key")) {
      XCTAssertEqual(
        try send(.request(.limit(name: "app/key", to: .strictest)), from: other), .done)
    }
    assertDenied(reply)
    // The same for an approval that named the earlier mode.
    try set("app/key", session)
    let request = ServiceRequest.limit(name: "app/key", to: open)
    let challenge = try challenge(request)
    XCTAssertEqual(try send(.request(.limit(name: "app/key", to: .strictest)), from: other), .done)
    assertDenied(try send(.proof(proof(challenge, request))))
    XCTAssertEqual(try listed("app/key").mode, .ask)
  }

  func testAnOpenAnswerWorksOnlyForAnOpenRequest() throws {
    try add("app/key")
    let challenge = try challenge(read("app/key"))
    assertDenied(try send(.unlocked(id: challenge.id, keys: challenge.locks.map { try keys.open($0) })))
  }

  func testNewCredentialsGetTheDefault() throws {
    XCTAssertEqual(try send(.request(.defaultLimits)), .limits(.strictest))
    XCTAssertEqual(
      try isAsked(.setDefault(session)),
      "change the default for new credentials from ask to session, 15 minutes")
    try add("before")
    XCTAssertEqual(try approve(.setDefault(session)), .done)
    XCTAssertEqual(try send(.request(.defaultLimits)), .limits(session))
    try add("after")
    try add("app/production/key")
    XCTAssertEqual(try listed("before").mode, .ask)
    XCTAssertEqual(try listed("after").mode, .session)
    XCTAssertEqual(try listed("app/production/key").mode, .ask)
    XCTAssertEqual(try send(.request(.setDefault(.strictest))), .done)
    XCTAssertEqual(try listed("after").mode, .session)
    // Bob has their own.
    XCTAssertEqual(try send(.request(.defaultLimits), from: bob), .limits(.strictest))
  }

  func testLeavingAProductionNameNeverLoosens() throws {
    XCTAssertEqual(try approve(.setDefault(open)), .done)
    try add("app/prod/key")
    try approve(.rename(name: "app/prod/key", to: "app/dev/key"))
    XCTAssertEqual(try listed("app/dev/key").mode, .ask)
    try set("app/dev/key", open)
    try approve(.rename(name: "app/dev/key", to: "app/prod/key"))
    try approve(.rename(name: "app/prod/key", to: "app/dev/key"))
    XCTAssertEqual(try listed("app/dev/key").mode, .ask)
  }

  func testChangesKeepTheMode() throws {
    try add("app/key")
    try set("app/key", open)
    try approve(.rotate(name: "app/key", value: "two"))
    try approve(.describe(name: "app/key", text: "other"))
    try approve(.rename(name: "app/key", to: "app/new"))
    XCTAssertEqual(try listed("app/new").mode, .open)
    XCTAssertEqual(try use(read("app/new")), .values(["two"]))
  }

  func testWithoutItsNoteACredentialAsksAndSaysWhy() throws {
    try add("app/key")
    try set("app/key", open)
    try Data("{".utf8).save(to: note("app/key"))
    vault = try openVault()
    service = Service(vault: vault, uptime: { self.now }, computer: PretendComputer())
    XCTAssertEqual(
      try isAsked(read("app/key")), "SETTINGS DAMAGED: show app/key in the terminal")
    XCTAssertNil(try listed("app/key").since)
    // Nothing that needs no approval may write a new one.
    assertFailed(try send(.request(.expire(name: "app/key", date: "2027-03-01"))), "--mode")
    XCTAssertTrue(try isAsked(.limit(name: "app/key", to: .strictest)).hasPrefix("SETTINGS DAMAGED"))
    XCTAssertEqual(try approve(.limit(name: "app/key", to: .strictest)), .done)
    XCTAssertEqual(try listed("app/key").mode, .ask)
    XCTAssertNotNil(try listed("app/key").since)
  }

  func testAgentsAreAskedForAnOpenCredential() throws {
    try add("app/key", rule: "https://a.example/me")
    try set("app/key", open)
    let start = Date()
    let rule = AccessRule(
      id: UUID(), agent: .codex, workspace: Samples().project, name: "app/key",
      url: "https://a.example/me", minutes: 0, kind: .check, created: start,
      expires: start.addingTimeInterval(3600))
    try vault.save(rule, uid: alice.uid)
    let use = GrantUse(grant: rule.id, agent: rule.agent, workspace: rule.workspace, how: .check)
    let reply = try send(.request(.use(use)))
    guard case .challenge = reply else { return XCTFail("An agent was not asked: \(reply)") }
    // The user's own use of it asks nobody, and is noticed.
    _ = try send(.cancel)
    guard case .unlock(let id, let locks, _) = try send(.request(.broker(name: "app/key"))) else {
      return XCTFail("Asked")
    }
    _ = try send(.unlocked(id: id, keys: locks.map { try keys.open($0) }))
    XCTAssertEqual(try notices().map(\.name), ["app/key"])
    XCTAssertTrue(try history().contains("broker open app/key"))
  }

  func testProgramsCannotBeLimitedYet() throws {
    try add("app/key")
    let limits = Limits(mode: .ask, programs: [])
    assertFailed(try send(.request(.limit(name: "app/key", to: limits))), "Unsupported")
    assertFailed(try send(.request(.setDefault(limits))), "Unsupported")
  }

  /// A backup must not leave out what only a later version can keep.
  func testABackupRefusesProgramsAndDecoys() throws {
    let export = ServiceRequest.export(login: 0, production: false, path: "/x")
    try add("app/key")
    _ = try isAsked(export)
    let sealed = try XCTUnwrap(vault.sealed(alice.uid))
    let program = Program(path: "/bin/made", identity: "made")
    var note = try XCTUnwrap(sealed.credential("app/key").note)
    note.programs = [program]
    try sealed.save(note, id: sealed.credential("app/key").id)
    assertFailed(try send(.request(export)), "app/key needs a newer version of secret")
    note.programs = nil
    try sealed.save(note, id: sealed.credential("app/key").id)
    _ = try isAsked(export)
    var details = try sealed.credential("app/key").details
    (details.name, details.kind) = ("app/made-up", .decoy)
    try sealed.add("made up", details: details, for: vault.keys(uid: alice.uid).unlocking)
    // The same words, so that they do not say which one is made up.
    assertFailed(try send(.request(export)), "app/made-up needs a newer version of secret")
  }

  /// What a restore relies on.
  func testAddingIsNeverLooserThanTheDefault() throws {
    let all = [.strictest, session, Limits(mode: .session, minutes: 60), open]
    for (index, normal) in all.enumerated() {
      XCTAssertEqual(try send(.request(.setDefault(.strictest))), .done)
      if normal != .strictest {
        let change = ServiceRequest.setDefault(normal)
        XCTAssertEqual(try send(.proof(proof(challenge(change), change))), .done)
      }
      for (number, limits) in all.enumerated() {
        let name = "app/\(index)-\(number)"
        XCTAssertEqual(
          try send(
            .request(.add(name: name, value: "v", description: "", rule: "touch", limits: limits))), .done)
        XCTAssertEqual(try listed(name).mode, limits.stricter(normal).mode)
        XCTAssertEqual(try listed(name).minutes, limits.stricter(normal).minutes)
      }
    }
  }

  func testAnExpiryDateIsAddedInOneStep() throws {
    func adding(_ name: String, _ date: String?) -> ServiceRequest {
      .add(name: name, value: "v", description: "", rule: "touch", limits: .strictest, expires: date)
    }
    XCTAssertEqual(try send(.request(adding("app/a", "2027-03-01"))), .done)
    XCTAssertEqual(try listed("app/a").expires, "2027-03-01")
    for date in ["", "2027-02-29", "none"] {
      assertFailed(try send(.request(adding("app/b", date))), "Use a date")
    }
    assertFailed(try send(.request(.expire(name: "app/b", date: ""))), "Unknown")
    // Messages without a date stay as they were.
    let text = String(decoding: try Wire.encode(ClientMessage.request(adding("app/b", nil))), as: UTF8.self)
    XCTAssertFalse(text.contains("expires"))
  }

  // MARK: History

  func testRequestsWithoutAnApprovalCannotPushOutTheHistory() throws {
    try add("app/key")
    try add("app/other")
    try set("app/key", open)
    let before = try history().split(separator: "\n").count
    for _ in 0..<300 {
      assertFailed(try send(.request(.expire(name: "no/such", date: ""))))
      XCTAssertEqual(try send(.request(.limit(name: "app/other", to: .strictest))), .done)
      XCTAssertEqual(try send(.request(.setDefault(.strictest))), .done)
      XCTAssertEqual(try send(.request(.expire(name: "app/other", date: ""))), .done)
    }
    // Only the first refusals. Changes that change nothing are not written down.
    XCTAssertLessThanOrEqual(try history().split(separator: "\n").count - before, 60)

    let make = ServiceRequest.read(names: ["app/key"], purpose: .run(program: "make"))
    for index in 0..<1500 {
      _ = try use(make)
      XCTAssertEqual(
        try send(.request(.expire(name: "app/other", date: index % 2 == 0 ? "2030-01-01" : ""))), .done)
    }
    // An approval is always written down.
    try approve(read("app/other"))
    let text = try shownHistory()
    let lines = text.split(separator: "\n")
    XCTAssertLessThan(lines.count - before, 1200)
    XCTAssertTrue(text.contains("show app/other success"))
    XCTAssertTrue(text.contains("run/make open app/key success"))
    // Nothing is lost: each line says how many it stands for.
    var uses = 0
    for line in lines where line.hasSuffix("app/key success") && line.contains(" open ") {
      let count = line.split(separator: " ").first { $0.hasPrefix("times/") }
      uses += count.flatMap { Int($0.dropFirst(6)) } ?? 1
    }
    XCTAssertEqual(uses, 1500)
    XCTAssertEqual(try notices().first?.count, 1500)

    // Neither looking at it nor cancelling writes anything more.
    for _ in 0..<200 {
      _ = try send(.request(make))
      _ = try send(.cancel)
      _ = try send(.request(.history(skip: 0)))
      assertFailed(try send(.request(.cancelDowngrade)))
    }
    XCTAssertLessThan(try history().split(separator: "\n").count - lines.count, 80)
  }

  func testCountedUsesKeepTheirName() throws {
    let names = (0..<25).map { "app/n\($0)" }
    for name in names + ["app/key"] {
      try add(name)
      try set(name, open)
    }
    for _ in 0..<1000 { _ = try use(read("app/n0")) }
    for name in names {
      for _ in 0..<3 {
        _ = try send(.request(read(name)))
        _ = try send(.cancel)
      }
    }
    _ = try use(read("app/key"))
    let shown = try shownHistory()
    XCTAssertTrue(shown.contains("times/1 show open app/key success"), shown.suffix(900) + "")
    XCTAssertFalse(try history().contains("times/1 show open app/key success"), "only shown")
    // A new day, and nothing but a list.
    now += 86_400
    _ = try self.names()
    XCTAssertTrue(try history().contains("times/1 show open app/key success"))
    let again = try shownHistory().components(separatedBy: "times/1 show open app/key success")
    XCTAssertEqual(again.count, 2, "shown once")
  }
  func testANewDayAlsoWritesWhatWasCountedAMomentAgo() throws {
    try add("app/key")
    try set("app/key", open)
    now = 86_400 * 3 - 10
    for _ in 0..<501 { _ = try use(read("app/key")) }
    XCTAssertFalse(try history().contains("times/"))
    now += 20
    _ = try names()
    XCTAssertTrue(try history().contains("times/1 show open app/key success"))
  }

  func testPagesOfTheHistoryFitTogether() throws {
    try add("app/key")
    try set("app/key", open)
    let sealed = try XCTUnwrap(vault.sealed(alice.uid))
    let filler = String(repeating: "x", count: 900)
    for _ in 0..<30 { try sealed.record((0..<100).map { "2026-01-01T00:00:00Z old \(filler)\($0) success" }) }
    for _ in 0..<501 { _ = try use(read("app/key")) }
    let other = Peer(uid: alice.uid, connection: UUID())
    var data = Data()
    var pages = 0
    while true {
      guard case .history(let page, let more) = try send(.request(.history(skip: data.count))) else {
        return XCTFail("No history")
      }
      data += page
      pages += 1
      // Meanwhile the hour ends, something else is written, and somebody else reads it.
      now += 3601
      _ = try use(read("app/key"), from: other)
      _ = try send(.request(.history(skip: 0)), from: other)
      guard more else { break }
    }
    XCTAssertGreaterThan(pages, 1)
    // A request that arrives after its connection was closed must not keep the text for ever.
    for _ in 0..<5 {
      let closed = Peer(uid: alice.uid, connection: UUID())
      service.disconnected(closed)
      _ = try send(.request(.history(skip: 0)), from: closed)
    }
    XCTAssertLessThanOrEqual(service.shown.count, 3)
    let text = String(decoding: data, as: UTF8.self)
    XCTAssertEqual(text.components(separatedBy: "times/1 show open app/key success").count, 2)
    XCTAssertTrue(text.split(separator: "\n").allSatisfy { $0.hasPrefix("20") })
  }

  /// What the user sees, which can be several pages.
  private func shownHistory() throws -> String {
    var data = Data()
    while true {
      guard case .history(let page, let more) = try send(.request(.history(skip: data.count))) else {
        throw Failure("No history")
      }
      data += page
      guard more else { return String(decoding: data, as: UTF8.self) }
    }
  }

  func testNewCredentialsCanBeStricterThanTheDefault() throws {
    try approve(.setDefault(open))
    func new(_ name: String, _ limits: Limits?) throws -> Mode? {
      let request = ServiceRequest.add(
        name: name, value: "v", description: "", rule: "touch", limits: limits)
      XCTAssertEqual(try send(.request(request)), .done)
      return try listed(name).mode
    }
    XCTAssertEqual(try new("app/a", nil), .open)
    XCTAssertEqual(try new("app/b", .strictest), .ask)
    XCTAssertEqual(try new("app/c", session), .session)
    XCTAssertEqual(try send(.request(.setDefault(session))), .done)
    XCTAssertEqual(try new("app/d", open), .session)
  }

  func testReplacingDamagedSettingsIsSaid() throws {
    let changes: [ServiceRequest] = [
      .describe(name: "app/key", text: "x"), .rotate(name: "app/key", value: "y"),
      .setUsername(name: "app/key", username: "me"), .rename(name: "app/key", to: "app/new"),
    ]
    for change in changes {
      try add("app/key")
      try set("app/key", open)
      let id = entryFile("app/key").lastPathComponent
      let folder = try XCTUnwrap(vault.sealed(alice.uid)).folder
      try Disk.remove(folder.appendingPathComponent("notes/" + id))
      guard case .warning(let text, .done) = try approve(change) else { return XCTFail("\(change)") }
      XCTAssertTrue(text.contains("settings of app/key were damaged"), text)
      for name in try names() { try approve(.delete(name: name)) }
    }
  }

  func testRefusalsDoNotStopOpenCredentials() throws {
    try add("app/key")
    try add("app/open")
    try set("app/open", open)
    for _ in 0..<5 {
      _ = try? challenge(read("app/key"))
      _ = try send(.cancel)
    }
    assertDenied(try send(.request(read("app/key"))), "Too many")
    XCTAssertEqual(try use(read("app/open")), .values(["value-one"]))
  }

  // MARK: Expiry and last use

  func testExpiryDatesNeedNoApprovalAndBlockNothing() throws {
    try add("app/key")
    XCTAssertEqual(try send(.request(.expire(name: "app/key", date: "2020-02-29"))), .done)
    XCTAssertEqual(try listed("app/key").expires, "2020-02-29")
    XCTAssertEqual(try approve(read("app/key")), .values(["value-one"]))
    for date in ["2021-02-29", "2027-3-1", "2027-13-01", "tomorrow", "2027-03-01\n", "２０２７-03-01"] {
      assertFailed(try send(.request(.expire(name: "app/key", date: date))), "date")
    }
    try approve(.rotate(name: "app/key", value: "two"))
    XCTAssertEqual(try listed("app/key").expires, "2020-02-29")
    XCTAssertEqual(try send(.request(.expire(name: "app/key", date: ""))), .done)
    XCTAssertNil(try listed("app/key").expires)
  }

  func testCodesNeverOpen() throws {
    let code = ServiceRequest.add(
      name: "app/code", value: setupKey, description: "", rule: "otp")
    XCTAssertEqual(try send(.request(code)), .done)
    for limits in [session, open] {
      assertDenied(try send(.request(.limit(name: "app/code", to: limits))), "always asks")
    }
    XCTAssertEqual(try send(.request(.limit(name: "app/code", to: .strictest))), .done)
    // Not through the default either, for the code or for a production name.
    try approve(.setDefault(open))
    try add("app/plain")
    try add("app/prod/key")
    try approve(.rename(name: "app/code", to: "app/old"))
    XCTAssertEqual(try send(.request(code)), .done)
    XCTAssertEqual(try listed("app/plain").mode, .open)
    for name in ["app/prod/key", "app/code", "app/old"] {
      XCTAssertEqual(try listed(name).mode, .ask, name)
    }
    _ = try isAsked(.code(name: "app/code", purpose: .show))
    _ = try isAsked(read("app/prod/key"))
  }

  func testAnOpenUseNeedsEveryKey() throws {
    try add("app/key")
    try set("app/key", open)
    guard case .unlock(let id, _, _) = try send(.request(read("app/key"))) else { return XCTFail("Asked") }
    assertDenied(try send(.unlocked(id: id, keys: [])))
    XCTAssertEqual(try notices(), [])
  }

  func testLastUse() throws {
    try add("app/key")
    XCTAssertNil(try listed("app/key").used)
    XCTAssertNotNil(try listed("app/key").since)
    for (purpose, use) in zip(purposes, ["show", "copy", "output", "run"]) {
      _ = try isAsked(.read(names: ["app/key"], purpose: purpose))
      XCTAssertNotEqual(try listed("app/key").use, use, "An approval that was refused is no use")
      try approve(.read(names: ["app/key"], purpose: purpose))
      XCTAssertEqual(try listed("app/key").use, use)
    }
    let used = try XCTUnwrap(listed("app/key").used)
    XCTAssertLessThan(abs(used - StoredEntry.Details.now()), 60_000)
    try approve(.rename(name: "app/key", to: "app/new"))
    try approve(.rotate(name: "app/new", value: "two"))
    XCTAssertEqual(try listed("app/new").used, used)
    try approve(.delete(name: "app/new"))
    try add("app/new")
    XCTAssertNil(try listed("app/new").used)
  }

  func testAUseCountsEvenIfItCannotBeNoted() throws {
    try add("app/key")
    let files = FailingFiles(Disk.system)
    vault = try Vault(root: root, files: files, cleaning: true, sealing: true)
    try vault.unlock(
      with: vault.locks(uid: alice.uid).map { try keys.open($0.lock, for: .index) }, uid: alice.uid)
    service = Service(vault: vault, uptime: { self.now }, computer: PretendComputer())
    let request = read("app/key")
    let challenge = try challenge(request)
    files.closed = "notes"
    guard case .warning(let text, .values(["value-one"])) = try send(.proof(proof(challenge, request)))
    else { return XCTFail("No warning") }
    XCTAssertTrue(text.contains("app/key"), text)
  }

  // MARK: Notices

  func testOnlyUsesWithoutApprovalAreNoticed() throws {
    try add("app/key")
    try add("app/open")
    try set("app/open", open)
    try approve(read("app/key"))
    XCTAssertEqual(try notices(), [])
    _ = try use(read("app/open"))
    _ = try use(.read(names: ["app/open"], purpose: .run(program: "make")))
    let notice = try XCTUnwrap(notices().first)
    XCTAssertEqual(notice.name, "app/open")
    XCTAssertEqual(notice.count, 2)
    XCTAssertEqual(notice.use, "run")
    XCTAssertEqual(notice.program, "make")
    // Showing them clears nothing.
    XCTAssertEqual(try notices().first?.count, 2)
    XCTAssertEqual(try send(.request(.notices), from: bob), .notices([]))
  }

  func testClearingNeedsAnApprovalAndKeepsWhatCameLater() throws {
    for name in ["a", "b"] {
      try add(name)
      try set(name, open)
      _ = try use(read(name))
    }
    let challenge = try challenge(.clearNotices)
    XCTAssertEqual(challenge.text, "clear the notices about 2 uses of open credentials")
    let other = Peer(uid: alice.uid, connection: UUID())
    guard case .unlock(let id, let locks, _) = try send(.request(read("b")), from: other) else {
      return XCTFail("Not open")
    }
    _ = try send(.unlocked(id: id, keys: locks.map { try keys.open($0) }), from: other)
    XCTAssertEqual(try send(.proof(proof(challenge, .clearNotices))), .done)
    XCTAssertEqual(try notices().map(\.name), ["b"])
    XCTAssertEqual(try notices().first?.count, 2)
    try approve(.clearNotices)
    XCTAssertEqual(try notices(), [])
    assertFailed(try send(.request(.clearNotices)), "No notices")
  }
}

/// The files of v0.7.0 have no place for any of this.
final class NoModesTests: ServiceTestCase {
  func testOlderFilesRefuseThem() throws {
    try add("app/key")
    for request: ServiceRequest in [
      .limit(name: "app/key", to: Limits(mode: .open)), .setDefault(Limits(mode: .open)),
      .expire(name: "app/key", date: "2027-03-01"), .clearNotices,
      .add(name: "b", value: "v", description: "", rule: "touch", expires: "2027-03-01"),
    ] { assertFailed(try send(.request(request)), "encrypted vault") }
    XCTAssertEqual(try send(.request(.notices)), .notices([]))
    XCTAssertEqual(try send(.request(.defaultLimits)), .limits(.strictest))
    guard case .entries(let entries, _, _) = try send(.request(.list(after: ""))) else { return XCTFail() }
    XCTAssertNil(entries[0].mode)
  }
}
