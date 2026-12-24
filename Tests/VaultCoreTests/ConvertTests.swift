import XCTest

@testable import VaultCore
import VaultTesting

/// The change from the files of v0.7.0 to an encrypted vault.
final class ConvertTests: XCTestCase {
  private let alice = Peer(uid: 501, connection: UUID())
  private let admin = Peer(uid: 0, connection: UUID())
  private let keys = SoftwareKeys()
  private var root: URL!
  private var service: Service!
  private let update = Update()

  private final class Update: @unchecked Sendable { var isOpen = false }

  override func setUpWithError() throws {
    root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try Vault(root: root).enroll(keys.record, uid: alice.uid)
  }
  override func tearDown() { try? Disk.remove(root) }

  // MARK: Helpers

  private func file(_ name: String) -> URL { root.appendingPathComponent("users/501/" + name) }
  private func plainFile(_ name: String) -> URL { file("entries/\(Vault.id(name)).json") }

  private func details(_ name: String, rule: String = "touch") -> StoredEntry.Details {
    StoredEntry.Details(
      uid: alice.uid, name: name, description: "note", rule: rule, created: 1, modified: 2,
      revision: UUID())
  }
  /// As v0.7.0 leaves it.
  private func put(_ name: String, _ value: String, rule: String = "touch") throws {
    let entry = try StoredEntry(
      value, details: details(name, rule: rule), for: keys.record.unlocking)
    try Vault(root: root).write(entry, name: name, uid: alice.uid, replacing: false)
  }
  /// A new start of the service.
  @discardableResult
  private func start(sealing: Bool = true, files: (any Files)? = nil) throws -> Vault {
    let update = update
    let vault = try Vault(
      root: root, files: files ?? Disk.system, cleaning: true, sealing: sealing,
      isUpdating: { update.isOpen })
    vault.prepare()
    service = Service(vault: vault, uptime: { 1000 }, computer: PretendComputer())
    return vault
  }
  private func exchange(_ message: ClientMessage, from peer: Peer? = nil) throws -> ServiceMessage {
    try Wire.decode(
      ServiceMessage.self, from: service.handle(Wire.encode(message), from: peer ?? alice))
  }
  /// Like the real client: opens the vault when the service asks for it.
  private func send(_ message: ClientMessage) throws -> ServiceMessage {
    let reply = try exchange(message)
    guard case .locked(let locks) = reply else { return reply }
    let opened = try exchange(.open(keys: locks.map { try keys.open($0.lock, for: .index) }))
    guard opened == .done else { return opened }
    return try exchange(message)
  }
  private func approve(_ request: ServiceRequest) throws -> ServiceMessage {
    guard case .challenge(let challenge) = try send(.request(request)) else {
      return try send(.request(request))
    }
    return try send(
      .proof(
        keys.proof(challenge, request: Wire.encode(ClientMessage.request(request)), uid: alice.uid)))
  }
  private func value(_ name: String) throws -> String {
    guard case .values(let values) = try approve(.read(names: [name], purpose: .show)) else {
      return "?"
    }
    return values[0]
  }
  private func names() throws -> [String] {
    guard case .entries(let entries, _, _) = try send(.request(.list(after: ""))) else { return ["?"] }
    return entries.map(\.name)
  }
  private func damaged() throws -> [DamagedEntry] {
    guard case .entries(_, let damaged, _) = try send(.request(.list(after: ""))) else { return [] }
    return damaged
  }
  private func count() throws -> Int {
    guard case .status(_, _, let entries) = try exchange(.status, from: admin) else { return -1 }
    return entries
  }
  private func assertFailed(_ reply: ServiceMessage, _ text: String, line: UInt = #line) {
    guard case .failed(let message, _) = reply else { return XCTFail("\(reply)", line: line) }
    XCTAssertTrue(text.isEmpty || message.contains(text), message, line: line)
  }
  private func snapshot() throws -> [String: Data] {
    var found: [String: Data] = [:]
    for file in Disk.files(under: root)
    where !file.path.contains("/vault") && file.lastPathComponent != PlainVault.canary {
      found[file.path] = try Disk.read(file)
    }
    return found
  }

  // MARK: Tests

  func testNothingChangesWithoutTheSwitch() throws {
    try put("a", "one")
    try start(sealing: false)
    XCTAssertEqual(try value("a"), "one")
    XCTAssertFalse(Disk.exists(file("vault")))
    XCTAssertFalse(Disk.exists(file("vault.new")))
  }

  func testEverythingArrives() throws {
    try put("app/a", "one")
    try put("app/b", "two", rule: "https://b.example/")
    let old = try Vault(root: root)
    let rule = try Samples().grant(name: "app/a")
    try old.save(rule, uid: alice.uid)
    // Its entry is gone, so it allows nothing.
    try old.save(Samples().grant(name: "gone"), uid: alice.uid)
    try old.remember("made-up", uid: alice.uid)
    try old.record("show", ["app/a"], "success", uid: alice.uid)
    let history = try old.history(uid: alice.uid)
    let before = try snapshot()

    let vault = try start()
    XCTAssertEqual(try snapshot(), before, "the old files are only read")
    XCTAssertTrue(Disk.exists(file("vault.new")))
    XCTAssertFalse(Disk.exists(file("vault")))
    // A key and two credentials, before anybody opened it, just as v0.7.0 counted.
    XCTAssertEqual(try count(), 3)

    XCTAssertEqual(try names(), ["app/a", "app/b"])
    XCTAssertTrue(Disk.exists(file("vault")))
    XCTAssertFalse(Disk.exists(file("vault.new")))
    XCTAssertEqual(try value("app/a"), "one")
    XCTAssertEqual(try vault.grants(uid: alice.uid).rules, [rule])
    XCTAssertEqual(try vault.unresolved(uid: alice.uid), ["made-up"])
    XCTAssertTrue(try vault.history(uid: alice.uid).starts(with: history))
    // What the vault holds, what v0.7.0 would still find, and one more, so that its updater refuses to
    // return to files that are out of date.
    XCTAssertEqual(try count(), 3 + 3 + 1)

    // No name can be read in the new files.
    for item in Disk.files(under: file("vault")) {
      let text = String(decoding: try Disk.read(item), as: UTF8.self)
      XCTAssertFalse(text.contains("app/") || text.contains("b.example"), item.path)
    }
    try start()
    XCTAssertEqual(try value("app/a"), "one")
  }

  func testOldFilesStayRealUntilTheUserOpensTheVault() throws {
    try put("a", "one")
    try start()
    // Another start converts again, in case v0.7.0 has run in between.
    try put("b", "two")
    try start()
    XCTAssertEqual(try names(), ["a", "b"])
  }

  func testNothingChangesWhileAnUpdateCanBeTakenBack() throws {
    try put("a", "one")
    update.isOpen = true
    try start()
    XCTAssertEqual(try names(), ["a"])
    XCTAssertTrue(Disk.exists(file("vault.new")))
    XCTAssertEqual(try count(), 2)
    let add = ServiceRequest.add(name: "b", value: "two", description: "", rule: "touch")
    assertFailed(try send(.request(add)), "not finished")
    assertFailed(try send(.request(.delete(name: "a"))), "not finished")
    XCTAssertEqual(try value("a"), "one", "reading works")
    update.isOpen = false
    XCTAssertEqual(try send(.request(add)), .done)
    XCTAssertTrue(Disk.exists(file("vault")))
    XCTAssertEqual(try names(), ["a", "b"])
  }

  func testDamagedFilesAreKeptAndCanBeDeleted() throws {
    try put("a", "one")
    try put("bad", "two")
    try Data("junk".utf8).save(to: plainFile("bad"))
    try start()
    XCTAssertEqual(try damaged().map(\.id), [Vault.id("bad")])
    XCTAssertEqual(try send(.status), .status(version: VaultCore.version, enrolled: true, entries: 2))
    XCTAssertEqual(
      try Data(disk: file("vault/damaged/entry-" + Vault.id("bad"))), Data("junk".utf8))
    XCTAssertEqual(try approve(.deleteDamaged(id: Vault.id("bad"))), .done)
    XCTAssertEqual(try damaged(), [])
    XCTAssertFalse(Disk.exists(plainFile("bad")))
    XCTAssertEqual(try value("a"), "one")
  }

  func testADamagedGrantOrHistoryDoesNotStopTheRest() throws {
    try put("a", "one")
    let old = try Vault(root: root)
    let rule = try Samples().grant(name: "a")
    let bad = try Samples().grant(name: "a")
    for rule in [rule, bad] { try old.save(rule, uid: alice.uid) }
    try Data("{".utf8).save(to: file("grants/\(bad.id.uuidString).json"))
    try old.record("show", ["a"], "success", uid: alice.uid)
    Disk.setMode(file("history.log"), 0o644)
    let vault = try start()
    XCTAssertEqual(try value("a"), "one")
    XCTAssertEqual(try vault.grants(uid: alice.uid).rules, [rule])
    XCTAssertEqual(try vault.grants(uid: alice.uid).damaged, [])
    XCTAssertEqual(
      Set(try Disk.list(file("vault/damaged"))), ["grant-" + bad.id.uuidString, "history.log"])
    XCTAssertEqual(try damaged(), [])
  }

  func testADamagedRecordIsNamedAndItsApprovalCoversOneFile() throws {
    try put("a", "one")
    try put("b", "two")
    let vault = try start()
    XCTAssertEqual(try names(), ["a", "b"])
    let id = try XCTUnwrap(vault.sealed(alice.uid)).credential("a").id
    let record = file("vault/records/" + id)
    try Data("junk".utf8).save(to: record)
    XCTAssertEqual(try damaged(), [DamagedEntry(id: id, name: "a")])
    let request = ServiceRequest.delete(name: "a")
    guard case .challenge(let asked) = try send(.request(request)) else { return XCTFail() }
    XCTAssertEqual(asked.text, "delete a, which is damaged")
    try Data("other".utf8).save(to: record)
    let late = try keys.proof(
      asked, request: Wire.encode(ClientMessage.request(request)), uid: alice.uid)
    assertFailed(try send(.proof(late)), "changed")
    XCTAssertEqual(try approve(request), .done)
    XCTAssertEqual(try names(), ["b"])
    XCTAssertEqual(try damaged(), [])
  }

  /// The type of a damaged record is not known, so removing all access must not delete a credential.
  func testRevokingEverythingKeepsDamagedCredentials() throws {
    for name in ["a", "b", "c"] { try put(name, "one") }
    let vault = try start()
    _ = try names()
    let sealed = try XCTUnwrap(vault.sealed(alice.uid))
    let (a, b) = (try sealed.credential("a").id, try sealed.credential("b").id)
    // One still has a note that tells what it was.
    try Disk.remove(file("vault/notes/" + b))
    for id in [a, b] { try Data("junk".utf8).save(to: file("vault/records/" + id)) }
    XCTAssertEqual(try send(.request(.revoke(.all))), .revoked(1))
    XCTAssertEqual(try Disk.read(file("vault/records/" + a)), Data("junk".utf8))
    XCTAssertEqual(try Disk.read(file("vault/damaged/entry-" + b)), Data("junk".utf8))
    XCTAssertEqual(try damaged(), [DamagedEntry(id: a, name: "a"), DamagedEntry(id: b, name: nil)])
    XCTAssertEqual(try names(), ["c"])
    XCTAssertEqual(try approve(.deleteDamaged(id: b)), .done)
    XCTAssertEqual(try damaged().count, 1)
  }

  func testChangesAlsoRemoveTheOldCopy() throws {
    for name in ["a", "b", "c", "d"] { try put(name, "old-" + name) }
    try start()
    XCTAssertEqual(try approve(.rotate(name: "a", value: "new")), .done)
    XCTAssertEqual(try approve(.delete(name: "b")), .done)
    XCTAssertEqual(try approve(.rename(name: "c", to: "e")), .done)
    XCTAssertEqual(["a", "b", "c", "d"].map { Disk.exists(plainFile($0)) }, [false, false, false, true])
    XCTAssertEqual(try value("a"), "new")
    XCTAssertEqual(try value("e"), "old-c")
  }

  func testRenamingKeepsWhatTheNoteSays() throws {
    let code =
      "otpauth://totp/secret?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=30"
    try put("a", "one")
    try put("site/password", "word")
    try put("site/otp", code, rule: "otp")
    let vault = try start()
    _ = try names()
    let sealed = try XCTUnwrap(vault.sealed(alice.uid))
    for name in ["a", "site/password", "site/otp"] {
      let id = try sealed.credential(name).id
      var note = try sealed.note(id)
      note.expires = "2027-03-01"
      try sealed.save(note, id: id)
    }
    let id = try sealed.credential("a").id
    XCTAssertEqual(try approve(.rename(name: "a", to: "b")), .done)
    XCTAssertEqual(try sealed.credential("b").id, id)
    XCTAssertEqual(try approve(.renameLogin(from: "site", to: "new", code: true)), .done)
    for name in ["b", "new/password", "new/otp"] {
      XCTAssertEqual(try sealed.credential(name).note?.expires, "2027-03-01", name)
      XCTAssertEqual(try sealed.credential(name).note?.name, name)
    }
    XCTAssertEqual(try names(), ["b", "new/otp", "new/password"])
  }

  func testOldFilesAreForgottenAfterAWhileOrOnRequest() throws {
    try put("a", "one")
    let vault = try start()
    _ = try names()
    XCTAssertTrue(Disk.exists(plainFile("a")))
    let sealed = try XCTUnwrap(vault.sealed(alice.uid))
    var settings = try sealed.settings()
    XCTAssertNotNil(settings.moved)
    settings.moved = StoredEntry.Details.now() - (Vault.keptSeconds - 60) * 1000
    try sealed.save(settings)
    try start()
    _ = try names()
    XCTAssertTrue(Disk.exists(plainFile("a")))
    settings.moved = StoredEntry.Details.now() - (Vault.keptSeconds + 60) * 1000
    try sealed.save(settings)
    try start()
    XCTAssertEqual(try value("a"), "one")
    XCTAssertEqual(try Disk.list(file("")), ["vault"])
    XCTAssertEqual(try send(.request(.forgetOld)), .done, "again")
  }

  func testAnInterruptedConversionLosesNothing() throws {
    try put("a", "one")
    try put("b", "two")
    let before = try snapshot()
    var finished = false
    for left in 0..<60 where !finished {
      try? Disk.remove(file("vault"))
      let vault = try start(files: FailingFiles(Disk.system, left: left))
      finished = (try? vault.isSealed(uid: alice.uid)) == true && (try? names()) == ["a", "b"]
      XCTAssertEqual(try snapshot(), before, "\(left)")
      try start()
      XCTAssertEqual(try names(), ["a", "b"], "\(left)")
      XCTAssertEqual(try value("b"), "two", "\(left)")
    }
    XCTAssertTrue(finished)
  }

  func testAFileThatCannotBeReadNowStopsTheConversion() throws {
    try put("a", "one")
    try put("b", "two")
    let files = FailingFiles(Disk.system)
    files.unreadable = [plainFile("b").lastPathComponent]
    try start(files: files)
    XCTAssertEqual(try count(), 0, "so the update is refused")
    XCTAssertFalse(Disk.exists(file("vault")))
    files.unreadable = []
    XCTAssertEqual(try names(), ["a", "b"])
  }

  func testAnotherChipCannotOpenTheVault() throws {
    try put("a", "one")
    try start()
    let stranger = SoftwareKeys()
    guard case .locked(let locks) = try exchange(.request(.list(after: ""))) else { return XCTFail() }
    for wrong in [Data(count: 32), Data(count: 31), Data()] {
      assertFailed(try exchange(.open(keys: [wrong])), "")
    }
    XCTAssertThrowsError(
      try locks.map { try stranger.open($0.lock, for: .index) }.first.map {
        if case .failed = try exchange(.open(keys: [$0])) { throw Failure("Refused") }
      })
    guard case .locked = try exchange(.request(.list(after: ""))) else { return XCTFail("open") }
    XCTAssertFalse(Disk.exists(file("vault")))
  }

  // MARK: Going back

  private func confirm(_ change: Proposal) throws -> ServiceMessage {
    let reply = try send(.request(.propose(change)))
    guard case .proposed(let code) = reply else { return reply }
    return try exchange(.confirm(uid: alice.uid, code: code), from: admin)
  }
  private func plan() throws -> DowngradePlan {
    guard case .downgrade(let plan) = try send(.request(.downgradePlan)) else { throw Failure("No plan") }
    return plan
  }
  private let add = ServiceRequest.add(name: "new", value: "three", description: "", rule: "touch")
  /// What v0.7.0 finds, without any of the code for encrypted vaults.
  private func startOld() throws -> PlainVault {
    // Its start removes every file with this beginning.
    try? Disk.remove(file("entries/" + PlainVault.canary))
    return try PlainVault(root: root, files: Disk.system, cleaning: true)
  }
  private func open(_ name: String, in old: PlainVault) throws -> String {
    let entry = try old.entry(name, uid: alice.uid)
    return try entry.open(with: keys.open(entry.stored.lock))
  }

  func testGoingBackIncludesWhatIsNew() throws {
    try put("a", "one")
    try put("b", "two")
    let old = try Vault(root: root)
    try old.save(Samples().grant(name: "a"), uid: alice.uid)
    let vault = try start()
    XCTAssertEqual(try send(.request(add)), .done)
    XCTAssertEqual(try approve(.rotate(name: "a", value: "changed")), .done)
    XCTAssertEqual(try approve(.delete(name: "b")), .done)
    try vault.remember("made-up", uid: alice.uid)
    XCTAssertEqual(try count(), 3 + 1 + 1)
    XCTAssertEqual(try plan(), DowngradePlan(isPrepared: false, left: [], others: []))
    XCTAssertEqual(try confirm(.downgrade), .done)
    XCTAssertEqual(try plan().isPrepared, true)
    XCTAssertEqual(try count(), 3, "what v0.7.0 will count")

    // Nothing can change now, but access can end and values can be used.
    assertFailed(try send(.request(.delete(name: "a"))), "--cancel")
    assertFailed(try send(.request(.forgetOld)), "--cancel")
    assertFailed(try confirm(.downgrade), "--cancel")
    XCTAssertEqual(try send(.request(.revoke(.all))), .revoked(1))
    XCTAssertEqual(try value("a"), "changed")
    try start()
    XCTAssertEqual(try plan().isPrepared, true, "also after a restart")

    let v7 = try startOld()
    XCTAssertEqual(try v7.readable(uid: alice.uid), 3)
    XCTAssertEqual(try v7.all(uid: alice.uid).entries.map(\.name), ["a", "new"])
    XCTAssertEqual(try open("a", in: v7), "changed")
    XCTAssertEqual(try open("new", in: v7), "three")
    XCTAssertEqual(try v7.grants(uid: alice.uid).rules, [])
    XCTAssertEqual(try v7.unresolved(uid: alice.uid), ["made-up"])
    XCTAssertEqual(try v7.keys(uid: alice.uid), keys.record)
    XCTAssertTrue(
      String(decoding: try v7.history(uid: alice.uid), as: UTF8.self).contains("rotate a success"))
  }

  func testCancellingGoesOnAsBefore() throws {
    try put("a", "one")
    try start()
    assertFailed(try send(.request(.cancelDowngrade)), "Nothing was prepared")
    XCTAssertEqual(try confirm(.downgrade), .done)
    XCTAssertEqual(try send(.request(.cancelDowngrade)), .done)
    XCTAssertEqual(try send(.request(add)), .done)
    XCTAssertEqual(try names(), ["a", "new"])
  }

  /// Its update was refused or stopped, so nobody used it.
  func testAnOldVersionThatOnlyStartedChangesNothing() throws {
    try put("a", "one")
    try start()
    XCTAssertEqual(try confirm(.downgrade), .done)
    _ = try startOld()
    try start()
    XCTAssertEqual(try plan().isPrepared, false)
    XCTAssertFalse(Disk.exists(file(Vault.asideName)))
    XCTAssertEqual(try send(.request(add)), .done)
  }

  /// v0.7.0 only started, and then this version came again, but its update is not finished yet.
  private func startUnfinished() throws -> Vault {
    try put("a", "one")
    try put("b", "two")
    try Vault(root: root).save(Samples().grant(name: "a"), uid: alice.uid)
    try start()
    _ = try names()
    XCTAssertEqual(try confirm(.downgrade), .done)
    _ = try startOld()
    update.isOpen = true
    let vault = try start()
    XCTAssertEqual(try names(), ["a", "b"])
    return vault
  }

  func testAFailedUpdateDoesNotHideWhatTheOldVersionChangesLater() throws {
    let vault = try startUnfinished()
    // Until it is known who goes on, nothing may change, and access that ended must not work.
    assertFailed(try send(.request(add)), "")
    assertFailed(try send(.request(.cancelDowngrade)), "not finished")
    XCTAssertThrowsError(try vault.grants(uid: alice.uid))
    // The update fails, and the old version goes on.
    let v7 = try startOld()
    try v7.delete(id: Vault.id("b"), uid: alice.uid)
    for (name, replacing) in [("a", true), ("c", false)] {
      let entry = try StoredEntry("newer", details: details(name), for: keys.record.unlocking)
      try v7.write(entry, name: name, uid: alice.uid, replacing: replacing)
    }
    // The next one starts, and succeeds.
    try start()
    update.isOpen = false
    XCTAssertEqual(try names(), ["a", "c"])
    XCTAssertEqual(try value("a"), "newer")
    XCTAssertEqual(try send(.request(.leftBehind)), .names(["b"]))
  }

  func testAFinishedUpdateSettlesWithoutAnotherStart() throws {
    let vault = try startUnfinished()
    update.isOpen = false
    XCTAssertEqual(try send(.request(add)), .done)
    XCTAssertEqual(try names(), ["a", "b", "new"])
    XCTAssertEqual(try plan().isPrepared, false)
    XCTAssertEqual(try vault.grants(uid: alice.uid).rules, [])
    XCTAssertTrue(try history(vault).contains("WARNING: v0.7.0"))
    XCTAssertFalse(Disk.exists(file(Vault.asideName)))
  }

  func testReturningNeverBringsBackAnOpenMode() throws {
    for isTightened in [false, true] {
      try Disk.remove(root)
      try Vault(root: root).enroll(keys.record, uid: alice.uid)
      try put("a", "one")
      try put("b", "two")
      try start()
      _ = try names()
      XCTAssertEqual(try approve(.limit(name: "a", to: Limits(mode: .open))), .done)
      if isTightened { XCTAssertEqual(try send(.request(.limit(name: "a", to: .strictest))), .done) }
      XCTAssertEqual(try confirm(.downgrade), .done)
      try startOld().delete(id: Vault.id("b"), uid: alice.uid)
      try start()
      XCTAssertEqual(try names(), ["a"])
      guard case .challenge = try send(.request(.read(names: ["a"], purpose: .show))) else {
        return XCTFail("Not asked")
      }
      _ = try exchange(.cancel)
      XCTAssertEqual(try value("a"), "one")
    }
  }

  func testSettingAsideNeverDeletes() throws {
    try put("a", "one")
    try put("b", "two")
    let files = FailingFiles(Disk.system)
    var vault = try start(files: files)
    _ = try names()
    let id = try record(of: "a", vault).lastPathComponent
    let request = ServiceRequest.deleteDamaged(id: id)
    // The file can be read again at any moment during the approval.
    for reads in 0..<12 {
      files.unreadable = ["records/" + id]
      files.failures = nil
      vault = try start(files: files)
      XCTAssertEqual(try damaged(), [DamagedEntry(id: id, name: "a", reason: .unreadable)])
      guard case .challenge(let challenge) = try send(.request(request)) else { return XCTFail("\(reads)") }
      XCTAssertEqual(
        challenge.text,
        "set aside \(id.prefix(12)) (a), which cannot be read now and could be a good credential")
      files.failures = reads
      _ = try send(
        .proof(
          keys.proof(challenge, request: Wire.encode(ClientMessage.request(request)), uid: alice.uid)))
      files.unreadable = []
      try start(files: files)
      XCTAssertEqual(try value("a"), "one", "\(reads)")
      XCTAssertEqual(try damaged(), [])
    }
  }

  func testWhatWasSetAsideComesBack() throws {
    for name in ["a", "b"] { try put(name, "one") }
    let files = FailingFiles(Disk.system)
    let vault = try start(files: files)
    _ = try names()
    XCTAssertEqual(try approve(.limit(name: "a", to: Limits(mode: .open))), .done)
    XCTAssertEqual(try send(.request(.expire(name: "a", date: "2030-01-01"))), .done)
    let id = try record(of: "a", vault).lastPathComponent
    files.unreadable = ["records/" + id, "damaged/entry-" + id]
    try start(files: files)
    XCTAssertEqual(try approve(.deleteDamaged(id: id)), .done)
    for _ in 0..<2 {
      try start(files: files)
      XCTAssertEqual(try damaged(), [DamagedEntry(id: id, name: "a", reason: .setAside)])
    }
    // It does not hold up a backup of the others.
    guard
      case .challenge(let backup) = try send(
        .request(.export(login: 0, production: false, path: fullPath("/x"))))
    else { return XCTFail("No backup") }
    XCTAssertTrue(backup.text.contains("(1 isolated)"), backup.text)
    _ = try exchange(.cancel)
    guard case .challenge(let challenge) = try send(.request(.deleteDamaged(id: id))) else {
      return XCTFail("Not asked")
    }
    XCTAssertEqual(
      challenge.text,
      "delete for good \(id.prefix(12)) (a), which was set aside and could be a good credential")
    _ = try exchange(.cancel)

    // Not while another one has its name.
    files.unreadable = []
    XCTAssertEqual(
      try send(.request(.add(name: "a", value: "new", description: "", rule: "touch"))), .done)
    try start(files: files)
    XCTAssertEqual(try value("a"), "new")
    XCTAssertEqual(try damaged(), [DamagedEntry(id: id, name: "a", reason: .setAside)])
    XCTAssertEqual(try approve(.rename(name: "a", to: "c")), .done)
    try start(files: files)
    XCTAssertEqual(try damaged(), [])
    XCTAssertEqual(try names(), ["a", "b", "c"])
    guard case .entries(let entries, _, _) = try send(.request(.list(after: ""))) else { return XCTFail("") }
    XCTAssertEqual(entries[0].expires, "2030-01-01")
    // Nobody approved that the older one is open again.
    XCTAssertEqual(entries[0].mode, .ask)
    XCTAssertEqual(try value("c"), "new")
  }

  private func setAside(_ id: String, _ files: FailingFiles) throws {
    files.unreadable = ["records/" + id, "damaged/entry-" + id]
    try start(files: files)
    XCTAssertEqual(try approve(.deleteDamaged(id: id)), .done)
  }

  func testAccessDoesNotComeBackWithACredential() throws {
    let rule = try Samples().grant(name: "a")
    for isOlder in [false, true] {
      try put("a", "one")
      let files = FailingFiles(Disk.system)
      let vault = try start(files: files)
      _ = try names()
      try vault.save(rule, uid: alice.uid)
      let id = try record(of: "a", vault).lastPathComponent
      let records = try Disk.list(file("vault/records"))
      let grant = try XCTUnwrap(records.first { $0 != id })
      let content = try Disk.read(file("vault/records/" + grant))
      try setAside(id, files)
      XCTAssertFalse(Disk.exists(file("vault/records/" + grant)))
      XCTAssertEqual(try send(.request(.revoke(.all))), .revoked(0))
      // As if the service had stopped before it was deleted.
      if isOlder {
        try Disk.system.write(
          content, to: file("vault/records/" + grant), replacing: false, reached: { _ in })
      }
      files.unreadable = []
      try start(files: files)
      XCTAssertEqual(try names(), ["a"])
      XCTAssertEqual(try send(.request(.grants(after: ""))), .grants([], damaged: [], more: false))
      try Disk.remove(root)
      try Vault(root: root).enroll(keys.record, uid: alice.uid)
    }
  }

  func testOneBadFileKeepsNothingElseAway() throws {
    for name in ["a", "b"] { try put(name, "one") }
    let files = FailingFiles(Disk.system)
    let vault = try start(files: files)
    _ = try names()
    let ids = try ["a", "b"].map { try record(of: $0, vault).lastPathComponent }
    files.unreadable = Set(ids.flatMap { ["records/" + $0, "damaged/entry-" + $0] })
    try start(files: files)
    for id in ids { XCTAssertEqual(try approve(.deleteDamaged(id: id)), .done) }
    XCTAssertEqual(try names(), [])
    // The note of each in turn, because either could come first.
    for id in ids {
      files.unreadable = ["notes/" + id]
      try start(files: files)
      XCTAssertEqual(try names(), ["a", "b"])
      XCTAssertEqual(try damaged(), [])
      guard case .challenge = try send(.request(.read(names: ["a"], purpose: .show))) else {
        return XCTFail("Not asked")
      }
      _ = try exchange(.cancel)
      XCTAssertTrue(Disk.exists(file("vault/damaged/note-" + id)))
      for id in ids {
        try Disk.system.rename(
          file("vault/records/" + id), to: file("vault/damaged/entry-" + id))
      }
    }
  }

  func testWarningsComeBackAndGrantsDoNot() throws {
    try put("a", "one")
    let vault = try start()
    _ = try names()
    try vault.save(Samples().grant(name: "a"), uid: alice.uid)
    let known = try Disk.list(file("vault/records"))
    try vault.remember("made-up", uid: alice.uid)
    let warning = try XCTUnwrap(Disk.list(file("vault/records")).first { !known.contains($0) })
    let credential = try record(of: "a", vault).lastPathComponent
    let grant = try XCTUnwrap(known.first { $0 != credential })
    try Disk.system.makeFolder(file("vault/damaged"))
    for id in [warning, grant] {
      try Disk.system.rename(file("vault/records/" + id), to: file("vault/damaged/entry-" + id))
    }
    try start()
    XCTAssertEqual(try names(), ["a"])
    XCTAssertEqual(try damaged(), [])
    XCTAssertTrue(Disk.exists(file("vault/records/" + warning)))
    XCTAssertFalse(Disk.exists(file("vault/records/" + grant)))
    XCTAssertFalse(Disk.exists(file("vault/damaged/entry-" + grant)))
  }

  func testWhatWasSetAsideIsNamedAfterReturning() throws {
    for name in ["a", "b", "c"] { try put(name, "one") }
    let files = FailingFiles(Disk.system)
    let vault = try start(files: files)
    _ = try names()
    try setAside(try record(of: "a", vault).lastPathComponent, files)
    // The older files still have it, so nothing may replace them without the user.
    assertFailed(try send(.request(.downgradePlan)), "Only the older files")
    XCTAssertEqual(try approve(.forgetOld), .done)
    XCTAssertEqual(try plan().left, ["a"])
    XCTAssertEqual(try confirm(.downgrade), .done)
    try startOld().delete(id: Vault.id("c"), uid: alice.uid)
    let new = try start(files: files)
    XCTAssertEqual(try names(), ["b"])
    XCTAssertEqual(try send(.request(.leftBehind)), .names(["a", "c"]))
    // Only the user can delete it, not the time.
    let sealed = try XCTUnwrap(new.sealed(alice.uid))
    var settings = try sealed.settings()
    settings.moved = 1000
    try sealed.save(settings)
    try start(files: files)
    XCTAssertEqual(try send(.request(.leftBehind)), .names(["a", "c"]))
    XCTAssertEqual(try approve(.forgetOld), .done)
    XCTAssertEqual(try send(.request(.leftBehind)), .names([]))
  }

  func testDeletingOrChangingAlsoRemovesTheReplacedCopy() throws {
    for name in ["a", "b", "c", "d", "e"] { try put(name, "one") }
    let files = FailingFiles(Disk.system)
    let vault = try start(files: files)
    _ = try names()
    let records = try ["a", "b", "c", "d", "e"].reduce(into: [String: String]()) {
      $0[$1] = try record(of: $1, vault).lastPathComponent
    }
    XCTAssertEqual(try approve(.forgetOld), .done)
    XCTAssertEqual(try confirm(.downgrade), .done)
    try startOld().delete(id: Vault.id("c"), uid: alice.uid)
    try start(files: files)
    XCTAssertEqual(try names(), ["a", "b", "d", "e"])
    let copy = { (name: String) in self.file("vault.old/records/" + records[name]!) }
    for name in records.keys { XCTAssertTrue(Disk.exists(copy(name)), name) }

    XCTAssertEqual(try approve(.delete(name: "a")), .done)
    XCTAssertEqual(try approve(.rename(name: "b", to: "new")), .done)
    XCTAssertEqual(try approve(.rotate(name: "d", value: "two")), .done)
    for name in ["a", "b", "d"] { XCTAssertFalse(Disk.exists(copy(name)), name) }
    XCTAssertEqual(try send(.request(.leftBehind)), .names(["c"]))
    // A problem with the replaced vault does not keep anyone from the one in use.
    files.unreadable = [records["e"]!]
    try start(files: files)
    XCTAssertEqual(try approve(.delete(name: "e")), .done)
    files.unreadable = []
    try start(files: files)
    XCTAssertEqual(try names(), ["d", "new"])
    XCTAssertEqual(try send(.request(.leftBehind)), .names(["c", "e"]))
  }

  func testDecoysAreNotNamedAfterReturning() throws {
    try put("a", "one")
    try put("b", "two")
    let files = FailingFiles(Disk.system)
    let vault = try start(files: files)
    _ = try names()
    for name in ["trap", "lost"] {
      XCTAssertEqual(try send(.request(.addDecoy(name: name))), .done)
    }
    // Its kind is known again after the return.
    try setAside(try record(of: "lost", vault).lastPathComponent, files)
    XCTAssertEqual(try confirm(.downgrade), .done)
    try startOld().delete(id: Vault.id("b"), uid: alice.uid)
    files.unreadable = []
    try start(files: files)
    XCTAssertEqual(try names(), ["a"])
    XCTAssertEqual(try send(.request(.leftBehind)), .names(["b"]))
  }

  func testRenamingALoginNeverOpensIt() throws {
    try put("site/password", "word")
    let vault = try start()
    _ = try names()
    XCTAssertEqual(try approve(.limit(name: "site/password", to: Limits(mode: .open))), .done)
    XCTAssertEqual(try send(.request(.limit(name: "site/password", to: .strictest))), .done)
    try Disk.remove(file("vault/notes/" + record(of: "site/password", vault).lastPathComponent))
    try start()
    guard
      case .warning(_, .done) = try approve(.renameLogin(from: "site", to: "new", code: false))
    else { return XCTFail("No warning") }
    guard case .challenge = try send(.request(.read(names: ["new/password"], purpose: .show))) else {
      return XCTFail("Not asked")
    }
  }

  func testDeletingWhatWasSetAsideAlsoRemovesItsNote() throws {
    try put("a", "one")
    let files = FailingFiles(Disk.system)
    let vault = try start(files: files)
    _ = try names()
    let id = try record(of: "a", vault).lastPathComponent
    files.unreadable = ["records/" + id, "damaged/entry-" + id]
    try start(files: files)
    XCTAssertEqual(try approve(.deleteDamaged(id: id)), .done)
    XCTAssertEqual(try approve(.deleteDamaged(id: id)), .done)
    XCTAssertEqual(try damaged(), [])
    XCTAssertFalse(Disk.exists(file("vault/notes/" + id)))
    XCTAssertFalse(Disk.exists(file("vault/damaged/entry-" + id)))
  }

  func testUnreadableSettingsDoNotCondemnACredential() throws {
    try put("a", "one")
    let files = FailingFiles(Disk.system)
    var vault = try start(files: files)
    _ = try names()
    XCTAssertEqual(try approve(.limit(name: "a", to: Limits(mode: .open))), .done)
    let id = try record(of: "a", vault).lastPathComponent
    files.unreadable = ["notes/" + id]
    vault = try start(files: files)
    XCTAssertEqual(try damaged(), [DamagedEntry(id: id, name: "a", reason: .settings)])
    let request = ServiceRequest.deleteDamaged(id: id)
    guard case .challenge(let challenge) = try send(.request(request)) else { return XCTFail("Not asked") }
    XCTAssertEqual(
      challenge.text, "set aside the settings of a, which cannot be read now. It then asks every time")
    _ = try exchange(.cancel)
    XCTAssertEqual(try approve(request), .done)
    XCTAssertEqual(try damaged(), [])
    guard case .challenge = try send(.request(.read(names: ["a"], purpose: .show))) else {
      return XCTFail("Not asked")
    }
    _ = try exchange(.cancel)
    XCTAssertEqual(try value("a"), "one")
    XCTAssertTrue(Disk.exists(file("vault/damaged/note-" + id)))
    files.unreadable = []
    XCTAssertEqual(try approve(.delete(name: "a")), .done)
    XCTAssertFalse(Disk.exists(file("vault/damaged/note-" + id)))
  }

  func testDeletingOneOfTwoSaysWhatItIs() throws {
    try put("a", "one")
    try put("b", "two")
    let vault = try start()
    _ = try names()
    let sealed = try XCTUnwrap(vault.sealed(alice.uid))
    sealed.isPreparing = true
    let id = try sealed.add(sealed.credential("a").stored)
    sealed.isPreparing = false
    guard case .challenge(let challenge) = try send(.request(.deleteDamaged(id: id))) else {
      return XCTFail("Not asked")
    }
    XCTAssertEqual(challenge.text, "delete \(id.prefix(12)), one of two credentials with the name a")
  }

  func testReturningUsesWhatTheOldVersionChanged() throws {
    try put("a", "one")
    try put("b", "two")
    try start()
    XCTAssertEqual(try confirm(.downgrade), .done)
    let v7 = try startOld()
    try v7.delete(id: Vault.id("b"), uid: alice.uid)
    let changed = try StoredEntry("newer", details: details("a"), for: keys.record.unlocking)
    try v7.write(changed, name: "a", uid: alice.uid, replacing: true)

    try start()
    XCTAssertEqual(try count(), 2)
    XCTAssertEqual(try value("a"), "newer")
    XCTAssertEqual(try names(), ["a"])
    XCTAssertEqual(try send(.request(.leftBehind)), .names(["b"]))
    try start()
    XCTAssertEqual(try send(.request(.leftBehind)), .names(["b"]))
    guard case .challenge(let asked) = try send(.request(.forgetOld)) else { return XCTFail("Not asked") }
    XCTAssertEqual(asked.text, "delete the older files for good, also what is only there: b")
    XCTAssertTrue(Disk.exists(file(Vault.asideName)))
    XCTAssertEqual(try send(.cancel), .done)
    XCTAssertEqual(try approve(.forgetOld), .done)
    XCTAssertEqual(try Disk.list(file("")), ["vault"])
    XCTAssertEqual(try send(.request(.leftBehind)), .names([]))
  }

  func testOlderVaultsAreNeverDeletedUnasked() throws {
    for name in ["a", "b"] { try put(name, "one") }
    try start()
    _ = try names()
    func roundTrip(deleting name: String?) throws -> Vault {
      XCTAssertEqual(try confirm(.downgrade), .done)
      let v7 = try startOld()
      if let name { try v7.delete(id: Vault.id(name), uid: alice.uid) }
      try v7.record("show", ["a"], "success", uid: alice.uid)
      let vault = try start()
      XCTAssertEqual(try names(), ["a"])
      return vault
    }
    func text() throws -> String {
      guard case .challenge(let asked) = try send(.request(.forgetOld)) else { return "Not asked" }
      _ = try send(.cancel)
      return asked.text
    }
    try age(roundTrip(deleting: "b"))
    try start()
    _ = try names()
    // The files with readable names go, but not the only copy of a credential.
    XCTAssertFalse(Disk.exists(plainFile("a")))
    XCTAssertEqual(try send(.request(.leftBehind)), .names(["b"]))
    XCTAssertEqual(try text(), "delete the older files for good, also what is only there: b")
    // Nobody can look into the one before that.
    try age(roundTrip(deleting: nil))
    try start()
    _ = try names()
    XCTAssertTrue(Disk.exists(file("vault.old.2")))
    XCTAssertEqual(try text(), "delete the older files for good. Some of them could not be compared")
    XCTAssertEqual(try approve(.forgetOld), .done)
    XCTAssertEqual(try Disk.list(file("")), ["vault"])
    XCTAssertEqual(try send(.request(.forgetOld)), .done, "nothing is left to ask about")
    // One that does not open any more.
    _ = try roundTrip(deleting: nil)
    for name in ["key", "key.copy"] { try? Disk.remove(file("vault.old/" + name)) }
    let vault = try start()
    _ = try names()
    try age(vault)
    try start()
    _ = try names()
    XCTAssertTrue(Disk.exists(file("vault.old")))
    XCTAssertEqual(try text(), "delete the older files for good. Some of them could not be compared")
  }

  private func forgettingText() throws -> String {
    guard case .challenge(let asked) = try send(.request(.forgetOld)) else { return "Not asked" }
    _ = try send(.cancel)
    return asked.text
  }

  func testManyNamesCanAlwaysBeForgotten() throws {
    let letters = "abcdefghijklmnopqrstuvwxyz".map { String($0) }
    let names = ["a", "b"].flatMap { first in letters.map { first + $0 } }
    for name in names + ["zz"] { try put(name, "one") }
    try start()
    _ = try self.names()
    XCTAssertEqual(try confirm(.downgrade), .done)
    let v7 = try startOld()
    for name in names { try v7.delete(id: Vault.id(name), uid: alice.uid) }
    try start()
    XCTAssertEqual(try self.names(), ["zz"])
    // As if it had been replaced more than once.
    try Disk.system.makeFolder(file("vault.old.2"))
    let text = try forgettingText()
    XCTAssertTrue(text.contains("only there: aa, ab, ") && text.contains(" more. Some of them"), text)
    XCTAssertEqual(try approve(.forgetOld), .done)
    XCTAssertEqual(try Disk.list(file("")), ["vault"])
  }

  func testADamagedOlderFileIsMentionedBesideNames() throws {
    for name in ["a", "c"] { try put(name, "one") }
    try start()
    _ = try names()
    try startOld().delete(id: Vault.id("a"), uid: alice.uid)
    try addWithOldVersion("a")
    try Data("junk".utf8).save(to: plainFile("c"))
    try start()
    XCTAssertEqual(
      try forgettingText(),
      "delete the older files for good, also what is only there: a. Some of them could not be compared")
  }

  func testANewCredentialWithTheSameNameHidesNothing() throws {
    for name in ["a", "b"] { try put(name, "one") }
    try start()
    _ = try names()
    XCTAssertEqual(try confirm(.downgrade), .done)
    try startOld().delete(id: Vault.id("b"), uid: alice.uid)
    let vault = try start()
    XCTAssertEqual(
      try send(.request(.add(name: "b", value: "other", description: "", rule: "touch"))), .done)
    XCTAssertEqual(try send(.request(.leftBehind)), .names(["b"]))
    try age(vault)
    try start()
    _ = try names()
    XCTAssertTrue(Disk.exists(file("vault.old")))
    XCTAssertEqual(try forgettingText(), "delete the older files for good, also what is only there: b")
    // Changing or deleting the new one does not touch the older one, which nobody was asked about.
    XCTAssertEqual(try approve(.rotate(name: "b", value: "third")), .done)
    XCTAssertEqual(try send(.request(.leftBehind)), .names(["b"]))
    XCTAssertEqual(try approve(.delete(name: "b")), .done)
    // Changing one does not make it another one.
    XCTAssertEqual(try approve(.describe(name: "a", text: "new")), .done)
    XCTAssertEqual(try approve(.rotate(name: "a", value: "two")), .done)
    XCTAssertEqual(try send(.request(.leftBehind)), .names(["b"]))
  }

  func testAnOlderCopyGoesOnlyWithItsOwnCredential() throws {
    for name in ["a", "b"] { try put(name, "one") }
    var vault = try start()
    _ = try names()
    XCTAssertEqual(try confirm(.downgrade), .done)
    try startOld().delete(id: Vault.id("b"), uid: alice.uid)
    vault = try start()
    _ = try names()
    // Not prepared, so only its files have this one.
    try addWithOldVersion("c")
    vault = try start()
    XCTAssertEqual(try send(.request(.leftBehind)), .names(["b", "c"]))
    for name in ["b", "c"] {
      let add = ServiceRequest.add(name: name, value: "other", description: "", rule: "touch")
      XCTAssertEqual(try send(.request(add)), .done)
    }
    XCTAssertEqual(try approve(.describe(name: "c", text: "hi")), .done)
    XCTAssertTrue(Disk.exists(plainFile("c")))
    XCTAssertEqual(try send(.request(.leftBehind)), .names(["b", "c"]))
    // Nobody can tell whether a damaged one is the same as the older one.
    let record = try record(of: "b", vault)
    try Data("x".utf8).save(to: record)
    try start()
    let id = try XCTUnwrap(damaged().first?.id)
    XCTAssertEqual(try approve(.deleteDamaged(id: id)), .done)
    XCTAssertEqual(try send(.request(.leftBehind)), .names(["b", "c"]))
  }

  func testWhatTheOldVersionCannotUseIsNamed() throws {
    try put("a", "one")
    try put("b", "two")
    try put("c", "x")
    try Data("junk".utf8).save(to: plainFile("c"))
    let vault = try start()
    _ = try names()
    let sealed = try XCTUnwrap(vault.sealed(alice.uid))
    var decoy = details("trap")
    decoy.kind = .decoy
    try sealed.add("x", details: decoy, for: keys.record.unlocking)
    try Data("junk".utf8).save(to: file("vault/records/" + sealed.credential("b").id))
    // Its older copy is the only good one.
    assertFailed(try send(.request(.downgradePlan)), "version of b.")
    XCTAssertEqual(try approve(.forgetOld), .done)
    // The decoy needs an approval to be named, so it is not here.
    XCTAssertEqual(try plan().left, ["b", Vault.id("c")].sorted())
    XCTAssertEqual(try confirm(.downgrade), .done)
    XCTAssertEqual(try startOld().all(uid: alice.uid).entries.map(\.name), ["a"])
  }

  func testEveryUserHasToPrepare() throws {
    let bob = Peer(uid: 502, connection: UUID())
    let theirs = SoftwareKeys()
    try Vault(root: root).enroll(theirs.record, uid: bob.uid)
    try put("a", "one")
    let vault = try start()
    // Their old files are still the real ones until they open the new vault.
    XCTAssertEqual(try plan().others, [])
    try vault.unlock(
      with: vault.locks(uid: bob.uid).map { try theirs.open($0.lock, for: .index) }, uid: bob.uid)
    XCTAssertEqual(try plan().others, [bob.uid])
    XCTAssertEqual(try confirm(.downgrade), .done)
    // Alice's key and entry are ready. Bob's vault still counts more than v0.7.0 would find.
    XCTAssertEqual(try count(), 2 + (1 + 1 + 1))
    try vault.prepareDowngrade(uid: bob.uid)
    XCTAssertEqual(try plan().others, [])
    XCTAssertEqual(try count(), 3)
  }

  func testAnInterruptedPreparationCountsAsNone() throws {
    var finished = false
    for left in 0..<60 where !finished {
      try? Disk.remove(root)
      try Vault(root: root).enroll(keys.record, uid: alice.uid)
      try put("a", "one")
      try start()
      XCTAssertEqual(try send(.request(add)), .done)
      let files = FailingFiles(Disk.system)
      let vault = try start(files: files)
      _ = try names()
      files.left = left
      finished = (try? vault.prepareDowngrade(uid: alice.uid)) != nil
      files.left = nil
      let next = try start()
      _ = try names()
      XCTAssertFalse(try history(next).contains("WARNING"), "\(left)")
      XCTAssertEqual(try plan().isPrepared, finished, "\(left)")
      XCTAssertEqual(try names(), ["a", "new"], "\(left)")
      XCTAssertEqual(try value("new"), "three", "\(left)")
    }
    XCTAssertTrue(finished)
  }

  // MARK: A new Touch ID key

  // MARK: Found in the review

  private func ready(_ request: ServiceRequest) throws -> Challenge {
    let reply = try send(.request(request))
    guard case .challenge(let challenge) = reply else { throw Failure("No challenge: \(reply)") }
    return challenge
  }
  private func answer(_ challenge: Challenge, _ request: ServiceRequest) throws -> ServiceMessage {
    try send(
      .proof(
        keys.proof(challenge, request: Wire.encode(ClientMessage.request(request)), uid: alice.uid)))
  }
  private func record(of name: String, _ vault: Vault) throws -> URL {
    let id = try XCTUnwrap(vault.sealed(alice.uid)).credential(name).id
    return file("vault/records/" + id)
  }

  func testAnApprovalFromBeforeThePreparationChangesNothing() throws {
    try put("a", "one")
    try put("b", "two")
    try start()
    _ = try names()
    let request = ServiceRequest.rotate(name: "a", value: "new")
    let challenge = try ready(request)
    // The user proposes it on another connection.
    let other = Peer(uid: alice.uid, connection: UUID())
    guard case .proposed(let code) = try exchange(.request(.propose(.downgrade)), from: other) else {
      return XCTFail("Not proposed")
    }
    XCTAssertEqual(try exchange(.confirm(uid: alice.uid, code: code), from: admin), .done)
    assertFailed(try answer(challenge, request), "")
    let old = try startOld()
    XCTAssertEqual(try open("a", in: old), "one")
    XCTAssertEqual(try open("b", in: old), "two")
  }

  func testTheOldVersionNeverFindsAsMuchWithoutPreparation() throws {
    for name in ["a", "b", "c", "d"] { try put(name, "one") }
    var vault = try start()
    _ = try names()
    XCTAssertEqual(try approve(.delete(name: "d")), .done)
    // Not even if every record and both copies of the key are damaged.
    for name in ["a", "b", "c"] { try Data("x".utf8).save(to: record(of: name, vault)) }
    vault = try start()
    XCTAssertGreaterThan(
      try count(), try PlainVault(root: root, files: Disk.system, cleaning: false).readable(uid: alice.uid))
    let damaged = try count()
    for name in ["key", "key.copy"] { try Data("x".utf8).save(to: file("vault/" + name)) }
    try start()
    XCTAssertGreaterThan(
      try count(), try PlainVault(root: root, files: Disk.system, cleaning: false).readable(uid: alice.uid))
    XCTAssertLessThan(try count(), damaged, "A newer version that cannot open the key is noticed")
  }

  func testRevokingReachesCredentialsThatCannotBeUsedNow() throws {
    try put("a", "one")
    let rule = try Samples().grant(name: "a")
    try Vault(root: root).save(rule, uid: alice.uid)
    let files = FailingFiles(Disk.system)
    var vault = try start(files: files)
    _ = try names()
    let name = try record(of: "a", vault).lastPathComponent
    files.unreadable = [name]
    vault = try start(files: files)
    _ = try names()
    XCTAssertEqual(try vault.grants(uid: alice.uid).rules, [rule])
    XCTAssertEqual(try exchange(.request(.revoke(.all))), .revoked(1))
    files.unreadable = []
    vault = try start()
    _ = try names()
    XCTAssertEqual(try vault.grants(uid: alice.uid).rules, [])
    XCTAssertEqual(try value("a"), "one")
  }

  func testRevokingDestroysNoWarningThatCannotBeReadNow() throws {
    try put("a", "one")
    try Vault(root: root).remember("made-up", uid: alice.uid)
    let files = FailingFiles(Disk.system)
    var vault = try start(files: files)
    _ = try names()
    let name = try record(of: "a", vault).lastPathComponent
    let warning = try XCTUnwrap(Disk.list(file("vault/records")).first { $0 != name })
    files.unreadable = [warning]
    vault = try start(files: files)
    _ = try names()
    // Nothing shows that it was no access, so the user has to know.
    assertFailed(try exchange(.request(.revoke(.all))), "again")
    files.unreadable = []
    vault = try start()
    XCTAssertEqual(try damaged(), [])
    XCTAssertEqual(try vault.unresolved(uid: alice.uid), ["made-up"])
  }

  func testAFileThatNeverGetsReadableCanBeSetAside() throws {
    try put("a", "one")
    try put("b", "two")
    try Vault(root: root).remember("made-up", uid: alice.uid)
    let files = FailingFiles(Disk.system)
    var vault = try start(files: files)
    _ = try names()
    let known = try ["a", "b"].map { try record(of: $0, vault).lastPathComponent }
    let warning = try XCTUnwrap(Disk.list(file("vault/records")).first { !known.contains($0) })
    // On a bad place of the disk. Moving it does not need its content.
    files.unreadable = [warning, "entry-" + warning]
    vault = try start(files: files)
    XCTAssertEqual(try damaged().map(\.reason), [.unreadable])
    let backup = ServiceRequest.export(login: 0, production: false, path: fullPath("/x"))
    assertFailed(try send(.request(backup)), "damaged")
    guard case .challenge(let challenge) = try send(.request(.deleteDamaged(id: warning))) else {
      return XCTFail("Not asked")
    }
    XCTAssertTrue(challenge.text.contains("could be a good credential"), challenge.text)
    XCTAssertEqual(try exchange(.cancel), .done)
    XCTAssertEqual(try approve(.deleteDamaged(id: warning)), .done)
    XCTAssertTrue(Disk.exists(file("vault/damaged/entry-" + warning)), "only set aside")
    XCTAssertEqual(try damaged().map(\.id), [warning])
    XCTAssertTrue(try vault.hasDamagedWarnings(uid: alice.uid))
    XCTAssertEqual(try vault.grants(uid: alice.uid, complete: true).rules, [])
    // The second time it is gone for good.
    XCTAssertEqual(try approve(.deleteDamaged(id: warning)), .done)
    XCTAssertEqual(try damaged(), [])
    XCTAssertFalse(try vault.hasDamagedWarnings(uid: alice.uid))
    guard case .challenge = try send(.request(backup)) else { return XCTFail("No backup") }
    // One that is only named is never lost like this.
    _ = try exchange(.cancel)
    files.unreadable = [known[0]]
    vault = try start(files: files)
    _ = try names()
    assertFailed(try send(.request(.delete(name: "a"))), "")
    XCTAssertTrue(Disk.exists(file("vault/records/" + known[0])))
  }

  func testADamagedWarningIsShownAndCanBeDeleted() throws {
    try put("a", "one")
    try Vault(root: root).remember("made-up", uid: alice.uid)
    var vault = try start()
    _ = try names()
    XCTAssertFalse(try vault.hasDamagedWarnings(uid: alice.uid))
    let name = try record(of: "a", vault).lastPathComponent
    let warning = file(
      "vault/records/" + (try XCTUnwrap(Disk.list(file("vault/records")).first { $0 != name })))
    let good = try Disk.read(warning)
    for bad in [good.dropLast() + [good.last! ^ 1], Data("x".utf8) + good] {
      try Data(bad).save(to: warning)
      vault = try start()
      XCTAssertEqual(try damaged().map(\.id), [warning.lastPathComponent])
      XCTAssertTrue(try vault.hasDamagedWarnings(uid: alice.uid))
      XCTAssertEqual(try plan().left, [warning.lastPathComponent])
    }
    XCTAssertEqual(try approve(.deleteDamaged(id: warning.lastPathComponent)), .done)
    XCTAssertFalse(try vault.hasDamagedWarnings(uid: alice.uid))
    XCTAssertEqual(try names(), ["a"])
  }

  func testUsesDuringAnUpdateStayInTheHistory() throws {
    try put("a", "one")
    update.isOpen = true
    try start()
    XCTAssertEqual(try value("a"), "one")
    for sealing in [true, false] {
      let vault = try start(sealing: sealing)
      _ = try names()
      let lines = String(decoding: try vault.history(uid: alice.uid), as: UTF8.self)
      XCTAssertEqual(lines.components(separatedBy: "show a success").count, 2, lines)
    }
  }

  func testUsesAfterThePreparationReachTheOldVersion() throws {
    try put("a", "one")
    try start()
    _ = try names()
    XCTAssertEqual(try confirm(.downgrade), .done)
    XCTAssertEqual(try value("a"), "one")
    // Still the files that were made for the old version, so nothing is converted again.
    XCTAssertFalse(
      try PlainVault(root: root, files: Disk.system, cleaning: false).hasTakenOver(uid: alice.uid))
    let lines = String(decoding: try startOld().history(uid: alice.uid), as: UTF8.self)
    XCTAssertTrue(lines.contains("show a success"), lines)
  }

  func testAccessStaysEndedEvenIfTheOldVersionWasNotUsed() throws {
    try put("a", "one")
    try Vault(root: root).save(Samples().grant(name: "a"), uid: alice.uid)
    try start()
    _ = try names()
    XCTAssertEqual(try confirm(.downgrade), .done)
    _ = try startOld()
    let vault = try start()
    XCTAssertEqual(try names(), ["a"])
    XCTAssertFalse(Disk.exists(file("vault.old")))
    XCTAssertEqual(try vault.grants(uid: alice.uid).rules, [])
  }

  func testAVaultThatIsNotCompleteIsMadeAgain() throws {
    for name in ["one", "two"] { try put(name, "x") }
    let vault = try start()
    let folder = file("vault.new/notes/")
    let note = folder.appendingPathComponent(try XCTUnwrap(Disk.list(folder).first))
    try Data("x".utf8).save(to: note)
    XCTAssertNotNil(vault)
    assertFailed(try send(.request(.list(after: ""))), "unchanged")
    XCTAssertFalse(Disk.exists(file("vault")))
    XCTAssertEqual(try names(), ["one", "two"])
    XCTAssertTrue(Disk.exists(file("vault")))
  }

  func testAVaultThatCannotBeCheckedNowIsNotUsed() throws {
    try put("a", "one")
    try Vault(root: root).record("show", ["a"], "success", uid: alice.uid)
    let files = FailingFiles(Disk.system)
    try start(files: files)
    files.unreadable = ["1"]
    for _ in 0..<2 {
      assertFailed(try send(.request(.list(after: ""))), "")
      XCTAssertFalse(Disk.exists(file("vault")))
    }
    files.unreadable = []
    XCTAssertEqual(try names(), ["a"])
  }

  func testADamagedFileOfTheOldVersionDoesNotBlockTheReturn() throws {
    try put("a", "one")
    try put("b", "two")
    try start()
    _ = try names()
    XCTAssertEqual(try confirm(.downgrade), .done)
    _ = try startOld()
    Disk.setMode(plainFile("b"), 0o644)
    try start()
    XCTAssertEqual(try count(), 2)
    XCTAssertEqual(try names(), ["a"])
    XCTAssertEqual(try damaged().map(\.id), [Vault.id("b")])
  }

  func testTheNameOfADamagedOldEntryStaysTaken() throws {
    try put("a", "one")
    try Data("x".utf8).save(to: plainFile("a"))
    try start()
    XCTAssertEqual(try damaged().count, 1)
    assertFailed(
      try send(.request(.add(name: "a", value: "new", description: "", rule: "touch"))), "exists")
    XCTAssertEqual(try approve(.deleteDamaged(id: Vault.id("a"))), .done)
    XCTAssertEqual(try send(.request(.add(name: "a", value: "new", description: "", rule: "touch"))), .done)
  }

  func testAFileThatWasNotWrittenCorrectlyStopsTheConversion() throws {
    try put("a", "one")
    try Vault(root: root).save(Samples().grant(name: "a"), uid: alice.uid)
    for folder in ["records", "notes", "history"] {
      let files = FailingFiles(Disk.system)
      files.spoiled = folder
      try Vault(root: root).record("show", ["a"], "success", uid: alice.uid)
      try start(files: files)
      XCTAssertEqual(try count(), 0, folder)
      XCTAssertFalse(Disk.exists(file("vault")))
    }
    try start()
    XCTAssertEqual(try value("a"), "one")
  }

  func testADamagedOldHistoryIsMentioned() throws {
    try put("a", "one")
    try Vault(root: root).record("show", ["a"], "success", uid: alice.uid)
    Disk.setMode(file("history.log"), 0o644)
    let vault = try start()
    _ = try names()
    let lines = String(decoding: try vault.history(uid: alice.uid), as: UTF8.self)
    XCTAssertTrue(lines.contains("WARNING"), lines)
  }

  func testCarriedWarningsPushOutNoOthers() throws {
    for sealing in [false, true] {
      try? Disk.remove(root)
      try Vault(root: root).enroll(keys.record, uid: alice.uid)
      try put("a", "one")
      let old = try Vault(root: root)
      let mine = "x-\(Vault.id("a"))-1"
      for number in 1..<PlainVault.maximumUnresolved { try old.remember("other-\(number)", uid: alice.uid) }
      try old.remember(mine, uid: alice.uid)
      let vault = try start(sealing: sealing)
      _ = try names()
      XCTAssertEqual(try approve(.rename(name: "a", to: "b")), .done)
      let left = try vault.unresolved(uid: alice.uid)
      XCTAssertEqual(left.filter { $0.hasPrefix("other-") }.count, PlainVault.maximumUnresolved - 1)
      XCTAssertTrue(left.contains("x-\(Vault.id("b"))-1"))
    }
  }

  func testWhatTheOldVersionChangedWithoutPreparationIsNamed() throws {
    try put("a", "one")
    try put("b", "two")
    try start()
    _ = try names()
    let old = try PlainVault(root: root, files: Disk.system, cleaning: false)
    let entry = try StoredEntry("changed", details: details("b"), for: keys.record.unlocking)
    try old.write(entry, name: "b", uid: alice.uid, replacing: true)
    let vault = try start()
    XCTAssertEqual(try value("b"), "two")
    XCTAssertEqual(try send(.request(.leftBehind)), .names(["b"]))
    // It ran, so its start removed what this version had left there.
    XCTAssertFalse(try history(vault).contains("WARNING"))
  }

  private func history(_ vault: Vault) throws -> String {
    String(decoding: try vault.history(uid: alice.uid), as: UTF8.self)
  }
  private func age(_ vault: Vault) throws {
    let sealed = try XCTUnwrap(vault.sealed(alice.uid))
    var settings = try sealed.settings()
    settings.moved = 1
    try sealed.save(settings)
  }

  func testOldFilesAreOnlyForgottenAfterAWholeComparison() throws {
    try put("a", "one")
    try put("b", "two")
    let files = FailingFiles(Disk.system)
    let vault = try start(files: files)
    _ = try names()
    let entry = try StoredEntry("changed", details: details("b"), for: keys.record.unlocking)
    try startOld().write(entry, name: "b", uid: alice.uid, replacing: true)
    try age(vault)
    let (first, second) = (try record(of: "a", vault), try record(of: "b", vault))
    files.unreadable = [first.lastPathComponent]
    try start(files: files)
    _ = try names()
    XCTAssertTrue(Disk.exists(plainFile("b")))
    files.unreadable = []
    // The older copy may be the only good one.
    let good = try Disk.read(second)
    try Data("x".utf8).save(to: second)
    try start()
    _ = try names()
    XCTAssertTrue(Disk.exists(plainFile("b")))
    try good.save(to: second)
    try start()
    XCTAssertEqual(try send(.request(.leftBehind)), .names(["b"]))
  }

  func testAnUnpreparedReturnEndsAccessAndKeepsWarnings() throws {
    try put("a", "one")
    try Vault(root: root).save(Samples().grant(name: "a"), uid: alice.uid)
    var vault = try start()
    _ = try names()
    XCTAssertEqual(try vault.grants(uid: alice.uid).rules.count, 1)
    let old = try startOld()
    for rule in try old.grants(uid: alice.uid).rules {
      try old.deleteGrant(rule.id.uuidString, uid: alice.uid)
    }
    try old.remember("made-up", uid: alice.uid)
    for _ in 0..<2 {
      vault = try start()
      XCTAssertEqual(try names(), ["a"])
      XCTAssertEqual(try vault.grants(uid: alice.uid).rules, [])
      XCTAssertEqual(try vault.unresolved(uid: alice.uid), ["made-up"])
      XCTAssertEqual(try history(vault).components(separatedBy: "WARNING").count, 2)
    }
  }

  func testARefusedReturnIsMentioned() throws {
    try put("a", "one")
    try start()
    _ = try names()
    XCTAssertEqual(try confirm(.downgrade), .done)
    _ = try startOld()
    let vault = try start()
    _ = try names()
    XCTAssertTrue(try history(vault).contains("WARNING: v0.7.0"))
  }

  func testRevokingDoesNotHideADamagedWarning() throws {
    try put("a", "one")
    try Vault(root: root).remember("made-up", uid: alice.uid)
    var vault = try start()
    _ = try names()
    let name = try record(of: "a", vault).lastPathComponent
    let warning = try XCTUnwrap(Disk.list(file("vault/records")).first { $0 != name })
    try Data("x".utf8).save(to: file("vault/records/" + warning))
    vault = try start()
    _ = try names()
    _ = try exchange(.request(.revoke(.all)))
    XCTAssertTrue(try vault.hasDamagedWarnings(uid: alice.uid))
    XCTAssertEqual(try approve(.deleteDamaged(id: warning)), .done)
    XCTAssertFalse(try vault.hasDamagedWarnings(uid: alice.uid))
  }

  /// As if v0.7.0 had run beside the vault and saved a new credential there.
  private func addWithOldVersion(_ name: String) throws {
    let entry = try StoredEntry("made-up", details: details(name), for: keys.record.unlocking)
    try startOld().write(entry, name: name, uid: alice.uid, replacing: false)
  }

  func testDeletingWhatHasNoNameKeepsEveryOlderCopy() throws {
    try put("a", "one")
    try put("b", "two")
    var vault = try start()
    _ = try names()
    let id = try record(of: "b", vault).lastPathComponent
    for folder in ["records", "notes"] { try Data("x".utf8).save(to: file("vault/\(folder)/\(id)")) }
    vault = try start()
    // Nothing else can open it now.
    XCTAssertEqual(try send(.request(.leftBehind)), .names(["b"]))
    XCTAssertFalse(try history(vault).contains("WARNING"))
    try addWithOldVersion("seven")
    try start()
    XCTAssertEqual(try approve(.deleteDamaged(id: id)), .done)
    for name in ["a", "b", "seven"] { XCTAssertTrue(Disk.exists(plainFile(name)), name) }
    XCTAssertEqual(try send(.request(.leftBehind)), .names(["b", "seven"]))
    XCTAssertEqual(try approve(.forgetOld), .done)
    XCTAssertEqual(try send(.request(.leftBehind)), .names([]))
  }

  func testGoingBackNeverReplacesWhatOnlyTheOlderFilesHave() throws {
    try put("a", "one")
    let files = FailingFiles(Disk.system)
    try start(files: files)
    _ = try names()
    try addWithOldVersion("seven")
    let vault = try start(files: files)
    assertFailed(try send(.request(.downgradePlan)), "seven")
    assertFailed(try confirm(.downgrade), "seven")
    XCTAssertTrue(Disk.exists(plainFile("seven")))
    // The user gives it up.
    XCTAssertEqual(try approve(.forgetOld), .done)
    XCTAssertEqual(try plan(), DowngradePlan(isPrepared: false, left: [], others: []))
    XCTAssertEqual(try confirm(.downgrade), .done)
    XCTAssertTrue(vault.plain.isPrepared(uid: alice.uid))
    XCTAssertEqual(try plan().isPrepared, true)
  }

  func testDamageDoesNotHideWhatTheOldVersionAdded() throws {
    try put("a", "one")
    try put("b", "two")
    try Data("x".utf8).save(to: plainFile("b"))
    var vault = try start()
    _ = try names()
    // The damaged one is kept with the vault too, so nothing is lost with the older files.
    try age(vault)
    try start()
    _ = try names()
    XCTAssertFalse(Disk.exists(plainFile("a")))

    try Disk.remove(root)
    try Vault(root: root).enroll(keys.record, uid: alice.uid)
    try put("a", "one")
    try put("b", "two")
    try Data("x".utf8).save(to: plainFile("b"))
    vault = try start()
    _ = try names()
    try addWithOldVersion("seven")
    try age(vault)
    try start()
    XCTAssertEqual(try send(.request(.leftBehind)), .names(["seven"]))
    XCTAssertTrue(Disk.exists(plainFile("seven")))
    // Other damage than the vault knows could be of a newer value.
    try Disk.remove(plainFile("seven"))
    try Data("y".utf8).save(to: plainFile("b"))
    try start()
    XCTAssertEqual(try send(.request(.leftBehind)), .names([]))
    XCTAssertTrue(Disk.exists(plainFile("a")))
  }

  func testAccessStaysOffUntilTheOldVersionIsNoted() throws {
    try put("a", "one")
    let old = try Vault(root: root)
    try old.save(Samples().grant(name: "a"), uid: alice.uid)
    try old.remember("made-up", uid: alice.uid)
    let files = FailingFiles(Disk.system)
    var vault = try start(files: files)
    _ = try names()
    let known = try XCTUnwrap(vault.sealed(alice.uid)).grants().grants.map(\.id)
    let own = try record(of: "a", vault).lastPathComponent
    let warning = try XCTUnwrap(
      Disk.list(file("vault/records")).first { $0 != own && !known.contains($0) })
    _ = try startOld()
    files.unreadable = [warning]
    vault = try start(files: files)
    // Credentials work, access does not.
    XCTAssertEqual(try names(), ["a"])
    XCTAssertEqual(try value("a"), "one")
    XCTAssertThrowsError(try vault.grants(uid: alice.uid))
    XCTAssertThrowsError(try vault.save(Samples().grant(name: "a"), uid: alice.uid))
    XCTAssertTrue(try vault.hasDamagedWarnings(uid: alice.uid))
    XCTAssertFalse(try history(vault).contains("WARNING"))
    // Without a new start.
    files.unreadable = []
    XCTAssertEqual(try vault.grants(uid: alice.uid).rules, [])
    XCTAssertFalse(try vault.hasDamagedWarnings(uid: alice.uid))
    XCTAssertTrue(try history(vault).contains("WARNING: v0.7.0"))
    try vault.save(Samples().grant(name: "a"), uid: alice.uid)
    XCTAssertEqual(try vault.grants(uid: alice.uid).rules.count, 1)
  }

  /// v0.7.0 ended the access and left a warning, and one file cannot be read at the return.
  private func returnWithUnreadableFile() throws -> (vault: Vault, files: FailingFiles) {
    try? Disk.remove(root)
    try Vault(root: root).enroll(keys.record, uid: alice.uid)
    try put("a", "one")
    let first = try Vault(root: root)
    try first.save(Samples().grant(name: "a"), uid: alice.uid)
    try first.remember("made-up", uid: alice.uid)
    let files = FailingFiles(Disk.system)
    let vault = try start(files: files)
    _ = try names()
    let sealed = try XCTUnwrap(vault.sealed(alice.uid))
    let known = try sealed.grants().grants.map(\.id) + [sealed.credential("a").id]
    let old = try startOld()
    for rule in try old.grants(uid: alice.uid).rules {
      try old.deleteGrant(rule.id.uuidString, uid: alice.uid)
    }
    try old.remember("from-old", uid: alice.uid)
    files.unreadable = Set(try Disk.list(file("vault/records"))).subtracting(known)
    let next = try start(files: files)
    _ = try names()
    return (next, files)
  }
  private func assertNoted(_ vault: Vault, line: UInt = #line) throws {
    XCTAssertEqual(try vault.grants(uid: alice.uid).rules, [], line: line)
    XCTAssertEqual(try vault.unresolved(uid: alice.uid).sorted(), ["from-old", "made-up"], line: line)
    XCTAssertTrue(try history(vault).contains("WARNING: v0.7.0"), line: line)
  }

  func testForgettingTheOldFilesDoesNotForgetThatTheOldVersionRan() throws {
    let (vault, files) = try returnWithUnreadableFile()
    assertFailed(try send(.request(.forgetOld)), "Agent access is off")
    XCTAssertTrue(Disk.exists(plainFile("a")))
    files.unreadable = []
    XCTAssertEqual(try approve(.forgetOld), .done)
    try assertNoted(vault)
  }

  func testPreparingDoesNotForgetThatTheOldVersionRan() throws {
    let (vault, files) = try returnWithUnreadableFile()
    assertFailed(try send(.request(.downgradePlan)), "Agent access is off")
    assertFailed(try confirm(.downgrade), "Agent access is off")
    files.unreadable = []
    XCTAssertEqual(try confirm(.downgrade), .done)
    XCTAssertEqual(try vault.plain.unresolved(uid: alice.uid).sorted(), ["from-old", "made-up"])
    XCTAssertEqual(try send(.request(.cancelDowngrade)), .done)
    try assertNoted(vault)
  }

  func testWarningsCouldBeMissingUntilTheOldVersionIsNoted() throws {
    try put("a", "one")
    let files = FailingFiles(Disk.system)
    var vault = try start(files: files)
    _ = try names()
    _ = try startOld()
    // Everything can be read, but the notice cannot be saved.
    files.closed = "entries"
    vault = try start(files: files)
    _ = try names()
    XCTAssertTrue(try vault.hasDamagedWarnings(uid: alice.uid))
    files.closed = nil
    XCTAssertFalse(try vault.hasDamagedWarnings(uid: alice.uid))
  }

  func testWhatCannotBeReadNowIsNotCalledLeftBehind() throws {
    try put("a", "one")
    try put("b", "two")
    let files = FailingFiles(Disk.system)
    var vault = try start(files: files)
    _ = try names()
    // Both its record and its note, so that its name is not known.
    files.unreadable = [try record(of: "a", vault).lastPathComponent]
    vault = try start(files: files)
    XCTAssertEqual(try send(.request(.leftBehind)), .names([]))
    assertFailed(try send(.request(.downgradePlan)), "cannot be read now")
    files.unreadable = []
    XCTAssertEqual(try plan().left, [])
  }

  func testAVaultWithoutItsKeyIsMadeAgainFromThePreparedFiles() throws {
    try put("a", "one")
    try start()
    _ = try names()
    XCTAssertEqual(try confirm(.downgrade), .done)
    _ = try startOld()
    for name in ["key", "key.copy"] { try Data("x".utf8).save(to: file("vault/" + name)) }
    try start()
    XCTAssertEqual(try value("a"), "one")
  }

  private func propose(_ new: SoftwareKeys) throws -> String {
    let change = Proposal.signing(key: new.record.signing, handle: new.record.signingHandle)
    guard case .proposed(let code) = try send(.request(.propose(change))) else {
      throw Failure("Not proposed")
    }
    return code
  }

  func testANewTouchKeyNeedsTheUserAndAnAdministrator() throws {
    try put("a", "one")
    let vault = try start()
    let new = SoftwareKeys()
    let code = try propose(new)
    let confirm = ClientMessage.confirm(uid: alice.uid, code: code)
    XCTAssertEqual(try vault.keys(uid: alice.uid).signing, keys.record.signing)
    assertFailed(try exchange(confirm), "administrator")
    assertFailed(try exchange(.confirm(uid: 502, code: code), from: admin), "not prepared")
    assertFailed(try exchange(.confirm(uid: alice.uid, code: "x"), from: admin), "not prepared")
    XCTAssertEqual(try exchange(confirm, from: admin), .done)
    XCTAssertEqual(try vault.keys(uid: alice.uid).signing, new.record.signing)
    XCTAssertEqual(try vault.keys(uid: alice.uid).unlocking, keys.record.unlocking)
    assertFailed(try exchange(confirm, from: admin), "not prepared")
  }

  func testANewTouchKeyRepairsDamagedSettings() throws {
    try put("a", "one")
    let vault = try start()
    _ = try names()
    try Data("junk".utf8).save(to: file("vault/settings"))
    let code = try propose(keys)
    XCTAssertEqual(try exchange(.confirm(uid: alice.uid, code: code), from: admin), .done)
    XCTAssertEqual(try vault.keys(uid: alice.uid).signing, keys.record.signing)
    XCTAssertEqual(try value("a"), "one")
  }
}
