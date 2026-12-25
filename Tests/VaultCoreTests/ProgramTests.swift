import XCTest

@testable import VaultCore
import VaultTesting

/// Which programs may get a value.
final class ProgramTests: ServiceTestCase {
  override var sealing: Bool { true }

  private let make = Program(path: "/opt/bin/make", identity: "identifier \"make\" and anchor apple")
  private let tool = Program(path: "/opt/bin/tool", identity: "cdhash H\"11\"")
  private let shell = Program(path: "/bin/sh", identity: "identifier \"com.apple.sh\" and anchor apple")

  private let unknown = "LIMITS AND PROGRAMS UNKNOWN: "

  // MARK: Helpers

  private func allow(_ program: Program?, for name: String = "app/key") -> ServiceRequest {
    .allowPrograms(name: name, programs: program.map { [$0] }, only: false)
  }
  private func allow(_ programs: [Program], only: Bool = true, for name: String = "app/key") -> ServiceRequest
  {
    .allowPrograms(name: name, programs: programs, only: only)
  }
  private func run(_ program: Program?, _ names: String..., label: String = "make") -> ServiceRequest {
    .read(names: names, purpose: .run(program: label, identity: program?.identity))
  }
  private func programs(_ name: String = "app/key") throws -> [Program]? {
    guard case .entries(let entries, _, _) = try send(.request(.list(after: ""))),
      let entry = entries.first(where: { $0.name == name })
    else { throw Failure("Not listed") }
    return entry.programs
  }
  /// Asked for, and then cancelled.
  private func question(_ request: ServiceRequest) throws -> String {
    now += 61
    defer { _ = try? send(.cancel) }
    return try challenge(request).text
  }
  private func note(_ name: String) throws -> URL {
    let sealed = try XCTUnwrap(vault.sealed(alice.uid))
    return sealed.folder.appendingPathComponent("notes/" + entryFile(name).lastPathComponent)
  }
  private func restart() throws {
    vault = try openVault()
    service = Service(vault: vault, uptime: { self.now }, computer: PretendComputer())
  }

  // MARK: Using

  func testOnlyAnAllowedProgramGetsTheValue() throws {
    try add("app/key")
    XCTAssertEqual(try approve(run(nil, "app/key")), .values(["value-one"]))
    XCTAssertEqual(try send(.request(allow(make))), .done)
    XCTAssertEqual(try programs(), [make])
    XCTAssertEqual(try approve(run(make, "app/key")), .values(["value-one"]))
    // The name says nothing. Without an identity, the caller could not tell what it starts.
    for other in [tool, nil] {
      assertDenied(try send(.request(run(other, "app/key"))), "/opt/bin/make")
      now += 61
    }
    let history = String(decoding: try vault.history(uid: alice.uid), as: UTF8.self)
    XCTAssertTrue(history.contains("run/make app/key denied"))
  }

  func testNothingElseCanReadALimitedCredential() throws {
    try add("app/key")
    for limits in [Limits.strictest, Limits(mode: .session, minutes: 15), Limits(mode: .open)] {
      now += 61
      if limits != .strictest { try approve(.limit(name: "app/key", to: limits)) }
      XCTAssertEqual(try send(.request(allow(make))), .done)
      for purpose: ServiceRequest.Purpose in [.show, .copy, .output, .move] {
        assertDenied(try send(.request(.read(names: ["app/key"], purpose: purpose))), "--program any")
      }
      XCTAssertEqual(try approve(allow(nil)), .done)
    }
  }

  func testOneLimitedCredentialStopsTheWholeCommand() throws {
    try add("app/key")
    try add("b")
    XCTAssertEqual(try send(.request(allow(make))), .done)
    assertDenied(try send(.request(run(tool, "app/key", "b"))), "app/key")
    XCTAssertEqual(try approve(run(make, "app/key", "b")), .values(["value-one", "value-one"]))
  }

  func testAModeDoesNotOpenItForOtherPrograms() throws {
    try add("app/key")
    XCTAssertEqual(try send(.request(allow(make))), .done)
    try approve(.limit(name: "app/key", to: Limits(mode: .open)))
    XCTAssertEqual(try programs(), [make])
    guard case .unlock = try send(.request(run(make, "app/key"))) else { return XCTFail("Asked") }
    _ = try send(.cancel)
    assertDenied(try send(.request(run(tool, "app/key"))), "app/key")
    // Tightening the mode keeps them too.
    XCTAssertEqual(try send(.request(.limit(name: "app/key", to: .strictest))), .done)
    XCTAssertEqual(try programs(), [make])
  }

  func testBrokerAndGrantsStillWork() throws {
    try add("app/key")
    XCTAssertEqual(try send(.request(allow(make))), .done)
    try approve(.protect(name: "app/key", rule: "https://a.example/me"))
    XCTAssertEqual(try programs(), [make])
    XCTAssertTrue(try question(.broker(name: "app/key")).hasPrefix("GET https://a.example/me"))
    let start = Date()
    let rule = AccessRule(
      id: UUID(), agent: .codex, workspace: Samples().project, name: "app/key",
      url: "https://a.example/me", minutes: 0, kind: .check, created: start,
      expires: start.addingTimeInterval(3600))
    try vault.save(rule, uid: alice.uid)
    let use = GrantUse(grant: rule.id, agent: rule.agent, workspace: rule.workspace, how: .check)
    XCTAssertFalse(try question(.use(use)).isEmpty)
  }

  // MARK: Changing

  func testOnlyLooseningAsks() throws {
    try add("app/key")
    let saved = try Data(disk: entryFile("app/key"))
    XCTAssertEqual(try send(.request(allow(nil))), .done)
    XCTAssertEqual(try send(.request(allow(make))), .done)
    XCTAssertEqual(try Data(disk: entryFile("app/key")), saved, "Tightening writes only the note")
    // Allowed already, wherever it is.
    let moved = Program(path: "/elsewhere/make", identity: make.identity)
    XCTAssertEqual(try send(.request(allow(moved))), .done)
    XCTAssertEqual(try programs(), [make])

    XCTAssertEqual(
      try question(allow(tool)),
      "let app/key also be used by one more program, exactly as it is now, besides 1 other: "
        + #""/opt/bin/tool". The other: "/opt/bin/make""#)
    XCTAssertEqual(
      try question(allow(shell)),
      "let app/key also be used by one more program and its updates, which can run any other program or "
        + #"script, besides 1 other: "/bin/sh". The other: "/opt/bin/make""#)
    XCTAssertEqual(try programs(), [make])
    XCTAssertEqual(try approve(allow(tool)), .done)
    XCTAssertEqual(try programs(), [make, tool])
    XCTAssertEqual(try approve(run(tool, "app/key", label: "tool")), .values(["value-one"]))
    XCTAssertEqual(
      try question(allow(nil)),
      "let every program use app/key, not only make, tool")
    XCTAssertEqual(try approve(allow(nil)), .done)
    XCTAssertNil(try programs())
    XCTAssertEqual(try approve(read("app/key")), .values(["value-one"]))
    let history = String(decoding: try vault.history(uid: alice.uid), as: UTF8.self)
    for line in [
      "program/make app/key success", "program/tool app/key success", "program/any app/key success",
    ] {
      XCTAssertTrue(history.contains(line), line)
    }
  }

  func testAnUpdatedProgramReplacesItsOlderVersion() throws {
    try add("app/key")
    XCTAssertEqual(try send(.request(allow(tool))), .done)
    let new = Program(path: tool.path, identity: "cdhash H\"22\"")
    assertDenied(try send(.request(run(new, "app/key", label: "tool"))), "updated")
    XCTAssertEqual(
      try question(allow(new)),
      #"let app/key be used by a changed program, exactly as it is now: "/opt/bin/tool""#)
    XCTAssertEqual(try approve(allow(new)), .done)
    XCTAssertEqual(try programs(), [new])
    now += 61
    assertDenied(try send(.request(run(tool, "app/key", label: "tool"))))
  }

  func testAListIsReplacedInOneStep() throws {
    try add("app/key")
    let git = Program(path: "/usr/bin/git", identity: "identifier \"git\" and anchor apple")
    // The first list is a limit, whatever its size.
    XCTAssertEqual(try send(.request(allow([make, tool]))), .done)
    XCTAssertEqual(try programs(), [make, tool])
    XCTAssertEqual(
      try question(allow([shell, git, make])),
      "let app/key be used only by 3 programs (2 new) and their updates, 2 of which can run any other "
        + "program or script, and no longer by 1 other. "
        + #"New: "/bin/sh", "/usr/bin/git". Already allowed: "/opt/bin/make". Dropped: "/opt/bin/tool""#)
    XCTAssertEqual(try programs(), [make, tool])
    XCTAssertEqual(try approve(allow([shell, git, make])), .done)
    XCTAssertEqual(try programs(), [shell, git, make])
    // Fewer need no approval, also if one is somewhere else now, or named twice.
    let moved = Program(path: "/elsewhere/make", identity: make.identity)
    XCTAssertEqual(try send(.request(allow([moved, git, make]))), .done)
    XCTAssertEqual(Set(try XCTUnwrap(programs())), [make, git])
    XCTAssertEqual(try send(.request(allow([git]))), .done)
    XCTAssertEqual(try programs(), [git])
    XCTAssertEqual(
      try question(allow([tool])),
      "let app/key be used only by 1 program (1 new), exactly as it is now, and no longer by 1 other. "
        + #"New: "/opt/bin/tool". Dropped: "/usr/bin/git""#)
    XCTAssertEqual(try approve(allow([tool, git])), .done)
    let update = Program(path: tool.path, identity: "cdhash H\"22\"")
    XCTAssertEqual(
      try question(allow([update, git])),
      "let app/key be used only by 2 programs (1 changed) and their updates, except for 1. "
        + #"Changed: "/opt/bin/tool". Already allowed: "/usr/bin/git""#)
    let history = String(decoding: try vault.history(uid: alice.uid), as: UTF8.self)
    for line in ["programs/only-3 app/key success", "programs/only-1 app/key success"] {
      XCTAssertTrue(history.contains(line), line)
    }
  }

  func testAnotherProgramNowAtTheOldPath() throws {
    let elsewhere = Program(path: "/opt/bin/tool-old", identity: tool.identity)
    let update = Program(path: tool.path, identity: "cdhash H\"22\"")
    for only in [true, false] {
      try add("app/\(only)")
      XCTAssertEqual(try send(.request(allow([tool, make], for: "app/\(only)"))), .done)
      for new in [[elsewhere, update, make], [update, elsewhere, make]] {
        XCTAssertEqual(try approve(allow(new, only: only, for: "app/\(only)")), .done)
        XCTAssertEqual(Set(try XCTUnwrap(programs("app/\(only)"))), [elsewhere, update, make])
        XCTAssertEqual(try programs("app/\(only)")?.count, 3)
        XCTAssertEqual(try send(.request(allow([tool, make], for: "app/\(only)"))), .done)
      }
    }
  }

  func testSeveralAreAddedInOneStep() throws {
    try add("app/key")
    XCTAssertEqual(try send(.request(allow([make], only: false))), .done)
    let other = Program(path: "/opt/other", identity: "cdhash H\"33\"")
    XCTAssertEqual(
      try question(allow([tool, make, shell, other], only: false)),
      "let app/key also be used by 3 more programs and their updates, except for 2, 1 of which can run any "
        + "other program or script, besides 1 other: "
        + #""/opt/bin/tool", "/bin/sh", "/opt/other". The other: "/opt/bin/make""#)
    XCTAssertEqual(try approve(allow([tool, make, shell, other], only: false)), .done)
    XCTAssertEqual(try programs(), [make, tool, shell, other])
    XCTAssertEqual(try send(.request(allow([tool, shell], only: false))), .done)
    let update = Program(path: tool.path, identity: "cdhash H\"22\"")
    let new = Program(path: "/opt/new", identity: "cdhash H\"44\"")
    XCTAssertTrue(
      try question(allow([update, new], only: false)).hasPrefix(
        "let app/key also be used by 2 programs (1 new, 1 changed), exactly as they are now, besides 3 others: "
      ))
  }

  func testOneBadProgramChangesNothing() throws {
    try add("app/key")
    XCTAssertEqual(try send(.request(allow([make, tool]))), .done)
    let many = (0..<21).map { Program(path: "/bin/p\($0)", identity: "p\($0)") }
    for only in [true, false] {
      for bad in [[], [make, Program(path: "tool", identity: "a")], many] {
        assertFailed(try send(.request(allow(bad, only: only))))
      }
    }
    assertFailed(try send(.request(.allowPrograms(name: "app/key", programs: nil, only: true))))
    assertFailed(try send(.request(allow(Array(many.prefix(19)), only: false))), "20")
    XCTAssertEqual(try programs(), [make, tool])
    XCTAssertEqual(try approve(allow(Array(many.prefix(20)))), .done)
    XCTAssertEqual(try programs()?.count, 20)
  }

  func testAListForDamagedSettings() throws {
    try add("app/key")
    XCTAssertEqual(try send(.request(allow([make]))), .done)
    try Disk.remove(note("app/key"))
    try restart()
    XCTAssertEqual(
      try question(allow([make, tool])),
      unknown + "let app/key be used only by 2 programs and their updates, except for 1, 1 of which can run "
        + #"any other program or script: "/opt/bin/make", "/opt/bin/tool""#)
    XCTAssertEqual(try approve(allow([make, tool])), .done)
    XCTAssertEqual(try programs(), [make, tool])
  }

  /// The numbers and the warning stay in front, however long the paths are.
  func testALongReplacementFitsInThePrompt() throws {
    let long = String(repeating: "n", count: 80)
    try add(long)
    let path = "/" + String(repeating: "é", count: 500)
    func list(_ start: String) -> [Program] {
      (0..<20).map { Program(path: path + "\($0)", identity: "\(start)\($0)") }
    }
    XCTAssertEqual(try send(.request(allow(list("a"), for: long))), .done)
    let other = (0..<20).map { Program(path: "/x" + path + "\($0)", identity: "b\($0)") }
    let text = try question(allow(other, for: long))
    XCTAssertTrue(
      text.hasPrefix(
        "let \(long) be used only by 20 programs (20 new) and their updates, and no longer by 20 others. New: "
      ),
      text)
    XCTAssertLessThanOrEqual(text.utf8.count, 4096)
    XCTAssertTrue(text.hasSuffix(". Dropped: 20 more") || text.hasSuffix(". Dropped: 20 programs"), text)
    XCTAssertEqual(try approve(allow(other, for: long)), .done)
  }

  func testChangesDuringAnApprovalWin() throws {
    try add("app/key")
    let other = Peer(uid: alice.uid, connection: UUID())
    let request = run(tool, "app/key")
    let asked = try challenge(request)
    XCTAssertEqual(try send(.request(allow(make)), from: other), .done)
    assertDenied(try send(.proof(proof(asked, request))), "changed")
    // The same for an approval that would have added one.
    let adding = try challenge(allow(tool))
    let second = try challenge(allow(nil), from: other)
    XCTAssertEqual(try send(.proof(proof(second, allow(nil))), from: other), .done)
    assertDenied(try send(.proof(proof(adding, allow(tool)))))
    XCTAssertNil(try programs())
  }

  func testChangesKeepThePrograms() throws {
    try add("app/key")
    XCTAssertEqual(try send(.request(allow(make))), .done)
    try approve(.rotate(name: "app/key", value: "two"))
    try approve(.describe(name: "app/key", text: "other"))
    try approve(.rename(name: "app/key", to: "app/prod/key"))
    try approve(.rename(name: "app/prod/key", to: "app/new"))
    XCTAssertEqual(try programs("app/new"), [make])
    assertDenied(try send(.request(read("app/new"))))
    try restart()
    XCTAssertEqual(try programs("app/new"), [make])
  }

  func testARenamedLoginKeepsThePrograms() throws {
    try add("site/password")
    XCTAssertEqual(try send(.request(allow(make, for: "site/password"))), .done)
    try approve(.renameLogin(from: "site", to: "other", code: false))
    XCTAssertEqual(try programs("other/password"), [make])
  }

  func testBadProgramsAreRefused() throws {
    try add("app/key")
    for bad in [
      Program(path: "make", identity: "a"), Program(path: "", identity: "a"),
      Program(path: "/a", identity: ""),
      Program(path: "/a\u{202E}b", identity: "a"), Program(path: "/a\nb", identity: "a"),
      Program(path: "/a", identity: "a\nb"),
      Program(path: "/" + String(repeating: "a", count: 1024), identity: "a"),
      Program(path: "/a", identity: String(repeating: "a", count: 2049)),
    ] { assertFailed(try send(.request(allow(bad))), "program") }
    for limits in [Limits(mode: .ask, programs: []), Limits(mode: .ask, programs: [make])] {
      assertFailed(try send(.request(.limit(name: "app/key", to: limits))), "Unsupported")
      assertFailed(try send(.request(.setDefault(limits))), "Unsupported")
    }
    XCTAssertNil(try programs())
    try setPrograms((0..<20).map { Program(path: "/bin/p\($0)", identity: "p\($0)") })
    assertFailed(try send(.request(allow(make))), "20")
  }

  func testOnlyPasswordsHavePrograms() throws {
    try add("github/token", "tok_123456", rule: "https://a.example/me")
    let code = ServiceRequest.add(
      name: "app/code",
      value:
        "otpauth://totp/secret?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=30",
      description: "",
      rule: "otp")
    XCTAssertEqual(try send(.request(code)), .done)
    for name in ["github/token", "app/code"] {
      assertDenied(try send(.request(allow(make, for: name))), "no program")
    }
  }

  func testEveryProgramOfAFullListIsShown() throws {
    let long = String(repeating: "n", count: 80)
    try add(long)
    let path = "/" + String(repeating: "p", count: 1000)
    try setPrograms((0..<20).map { Program(path: path + "\($0)", identity: "p\($0)") }, of: long)
    XCTAssertEqual(try programs(long)?.count, 20)
    XCTAssertFalse(try question(allow(nil, for: long)).isEmpty)
    assertDenied(try send(.request(read(long))))
  }

  /// Anybody can limit a credential to a program without an approval, so the next one has to show it.
  func testAddingAProgramNamesTheOthers() throws {
    try add("app/key")
    let evil = Program(path: "/tmp/evil/git", identity: "e")
    try setPrograms([evil, tool])
    XCTAssertEqual(
      try question(allow(make)),
      "let app/key also be used by one more program and its updates, which can run any other program or "
        + #"script, besides 2 others: "/opt/bin/make". The others: "/tmp/evil/git", "/opt/bin/tool""#)
    XCTAssertEqual(
      try question(allow(Program(path: tool.path, identity: "new"))),
      "let app/key be used by a changed program and its updates, besides 1 other: "
        + #""/opt/bin/tool". The other: "/tmp/evil/git""#)

    let long = String(repeating: "n", count: 80)
    try add(long)
    let path = "/" + String(repeating: "p", count: 1000)
    try setPrograms((0..<19).map { Program(path: path + "\($0)", identity: "p\($0)") }, of: long)
    let text = try question(
      allow(Program(path: "/" + String(repeating: "q", count: 1023), identity: "q"), for: long))
    XCTAssertLessThanOrEqual(text.utf8.count, 4096)
    XCTAssertTrue(text.contains("besides 19 others: "))
    XCTAssertTrue(text.hasSuffix(#"p18""#), String(text.suffix(40)))

    // Every character takes more space.
    let wide = "/" + String(repeating: "\u{1F511}", count: 200)
    try setPrograms((0..<19).map { Program(path: wide + "\($0)", identity: "p\($0)") }, of: long)
    let short = try question(allow(Program(path: wide, identity: "q"), for: long))
    XCTAssertLessThanOrEqual(short.utf8.count, 4096)
    XCTAssertNotNil(short.firstMatch(of: #/" and [0-9]+ more$/#), String(short.suffix(40)))
  }

  /// A path can have almost any name, so it must not look like the rest of the prompt.
  func testAPathCannotImitateOrPushAwayThePrompt() throws {
    try add("app/key")
    let imitating = Program(path: "/tmp/x and its updates, besides /usr/bin/git", identity: "cdhash H\"1\"")
    try setPrograms([imitating])
    XCTAssertEqual(
      try question(allow(tool)),
      "let app/key also be used by one more program, exactly as it is now, besides 1 other: "
        + #""/opt/bin/tool". The other: "/tmp/x and its updates, besides /usr/bin/git""#)
    try setPrograms([tool])
    XCTAssertEqual(
      try question(allow(imitating)),
      "let app/key also be used by one more program, exactly as it is now, besides 1 other: "
        + #""/tmp/x and its updates, besides /usr/bin/git". The other: "/opt/bin/tool""#)

    let quotes = Program(path: #"/tmp/a". The other: "/b\c”"#, identity: "cdhash H\"2\"")
    let quoted = try question(allow(quotes))
    XCTAssertTrue(
      quoted.hasSuffix(#": "/tmp/a\". The other: \"/b\\c\u{201D}". The other: "/opt/bin/tool""#), quoted)
    // Many signs look like a quotation mark, so nothing outside ASCII is shown as it is.
    for sign in [
      "\u{2032}", "\u{2033}", "\u{02BA}", "\u{05F4}", "\u{3003}", "\u{FF02}", "\u{1CD3}", "é", "🔑",
    ] {
      let path = Program(path: "/a" + sign + "b…c", identity: "a").quotedPath
      let code = String(sign.unicodeScalars.first!.value, radix: 16, uppercase: true)
      XCTAssertEqual(path, #""/a\u{\#(code)}b\u{2026}c""#)
    }
    XCTAssertEqual(Program(path: "/A b/it's~(1)", identity: "a").quotedPath, #""/A b/it's~(1)""#)

    let spaces = Program(path: "/tmp/start" + String(repeating: " ", count: 900) + "/sh", identity: "s")
    let text = try question(allow(spaces))
    XCTAssertTrue(
      text.hasPrefix(
        "let app/key also be used by one more program and its updates, which can run any other program or "
          + #"script, besides 1 other: "/tmp/start "#), text)
    XCTAssertTrue(text.hasSuffix(#"…/sh". The other: "/opt/bin/tool""#), text)
    XCTAssertLessThan(text.count, 400)
    // Also if the name itself is long.
    let long = Program(path: "/tmp/start" + String(repeating: " ", count: 900) + "end", identity: "e")
    XCTAssertTrue(try question(allow(long)).contains(#"end". The other"#))
    XCTAssertTrue(try question(allow(long)).contains(#": "/tmp/start "#))
  }

  func testLongListsArriveInSeveralPages() throws {
    // Quotes take twice the space.
    let identity = String(repeating: "\"", count: 2000)
    let expected = (0..<8).map { "app/key\($0)" }
    for name in expected {
      try add(name)
      try setPrograms(
        (0..<20).map {
          Program(path: "/" + String(repeating: "p", count: 1000), identity: identity + "\($0)")
        },
        of: name)
    }
    var found: [String] = []
    var pages = 0
    while true {
      let reply = try send(.request(.list(after: found.last ?? "")))
      guard case .entries(let page, _, let more) = reply else { return XCTFail("Page \(pages)") }
      XCTAssertLessThan(try Wire.encode(reply).count, Wire.limit)
      XCTAssertTrue(page.allSatisfy { $0.programs?.count == 20 })
      found += page.map(\.name)
      pages += 1
      if !more { break }
    }
    XCTAssertEqual(found, expected)
    XCTAssertGreaterThan(pages, 1)
  }

  func testABackupSaysWhatChangedMeanwhile() throws {
    try add("a")
    try add("app/key")
    let export = ServiceRequest.export(login: 0, production: false, path: fullPath("/b"))
    let asked = try challenge(export)
    let other = Peer(uid: alice.uid, connection: UUID())
    XCTAssertEqual(try send(.request(allow(make)), from: other), .done)
    assertDenied(try send(.proof(proof(asked, export))), "changed")
    XCTAssertEqual(try approve(export), .done)
    // A list that nothing meets cannot be kept, and must not be left out.
    XCTAssertEqual(try approve(allow(tool)), .done)
    try setPrograms([shell])
    assertDenied(try send(.request(export)), "app/key allows no program")
    XCTAssertEqual(try approve(allow(nil)), .done)
    try Disk.remove(note("a"))
    try restart()
    XCTAssertTrue(try question(export).hasPrefix(unknown + "Export all 2"))
  }

  // MARK: Adding

  private func adding(
    _ name: String, _ programs: [Program]?, _ mode: Limits = .strictest, rule: String = "touch",
    value: String = "value-one"
  ) -> ServiceRequest {
    .add(
      name: name, value: value, description: "", rule: rule,
      limits: Limits(mode: mode.mode, minutes: mode.minutes, programs: programs))
  }

  /// What a restore relies on.
  func testANewCredentialKeepsItsPrograms() throws {
    for name in ["app/key", "app/prod/key"] {
      XCTAssertEqual(try send(.request(adding(name, [make, tool]))), .done)
      XCTAssertEqual(try programs(name), [make, tool])
      assertDenied(try send(.request(read(name))))
      now += 61
      XCTAssertEqual(try approve(run(tool, name)), .values(["value-one"]))
      // Both places have them.
      let sealed = try XCTUnwrap(vault.sealed(alice.uid))
      let saved = try sealed.credential(name)
      XCTAssertEqual(saved.details.programs, [make, tool])
      XCTAssertEqual(saved.note?.programs, [make, tool])
    }
    XCTAssertEqual(try send(.request(adding("app/token", [make], rule: "https://a.example/me"))), .done)
    XCTAssertEqual(try programs("app/token"), [make])
    // Whatever the default is, and without a list there is still none.
    XCTAssertEqual(try approve(.setDefault(Limits(mode: .open))), .done)
    XCTAssertEqual(try send(.request(adding("app/open", [make], Limits(mode: .open)))), .done)
    XCTAssertEqual(try programs("app/open"), [make])
    XCTAssertEqual(try send(.request(adding("app/none", nil))), .done)
    XCTAssertNil(try programs("app/none"))
    XCTAssertNil(try XCTUnwrap(vault.sealed(alice.uid)).credential("app/none").details.programs)
    // It is never a way to change one that exists.
    assertFailed(try send(.request(adding("app/key", nil))), "already exists")
    XCTAssertEqual(try programs("app/key"), [make, tool])
  }

  func testCodesNeverHavePrograms() throws {
    let value =
      "otpauth://totp/secret?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=30"
    assertDenied(try send(.request(adding("app/code", [make], rule: "otp", value: value))), "code")
    // Nor through what was approved for a move.
    let limits = Limits(mode: .ask, programs: [make])
    XCTAssertEqual(try approve(.moveIn(names: ["app/code"], limits: [limits])), .done)
    assertDenied(try send(.request(adding("app/code", nil, rule: "otp", value: value))), "code")
    XCTAssertEqual(try names(), [])
    service.disconnected(alice)
    XCTAssertEqual(try send(.request(adding("app/code", nil, rule: "otp", value: value))), .done)
    XCTAssertNil(try programs("app/code"))
    assertDenied(try send(.request(.moveIn(names: ["app/code"], limits: [limits]))), "code")
  }

  func testBadProgramsAreNotAdded() throws {
    for bad in [
      [], Array(repeating: make, count: 21), [Program(path: "make", identity: "a")],
      [make, Program(path: "/a\nb", identity: "a")], [Program(path: "/a", identity: "")],
    ] {
      assertFailed(try send(.request(adding("app/key", bad))))
      assertFailed(
        try send(.request(.moveIn(names: ["app/key"], limits: [Limits(mode: .ask, programs: bad)]))))
    }
    XCTAssertEqual(try names(), [])
  }

  func testAnInterruptionNeverAddsItWithoutItsPrograms() throws {
    struct Crash: Error {}
    var added = 0
    for crash in 1...4 {
      let name = "app/key\(crash)"
      var left = crash
      vault.reached = { _ in
        left -= 1
        if left == 0 { throw Crash() }
      }
      service = Service(vault: vault, uptime: { self.now }, computer: PretendComputer())
      assertFailed(try send(.request(adding(name, [make]))))
      try restart()
      guard try names().contains(name) else { continue }
      added += 1
      XCTAssertEqual(try programs(name), [make])
      assertDenied(try send(.request(read(name))), "can be used only by")
      now += 61
    }
    XCTAssertGreaterThan(added, 0)
  }

  /// A copy that an interrupted move left may have been limited since.
  func testMovingInKeepsThePrograms() throws {
    let limited = Limits(mode: .ask, programs: [make])
    try add("app/key")
    XCTAssertEqual(try send(.request(allow(make))), .done)
    func compare(_ approved: [Limits]) throws -> ServiceMessage {
      XCTAssertEqual(try approve(.moveIn(names: ["app/key", "app/new"], limits: approved)), .done)
      guard case .lock(let lock, _) = try send(.request(.reopen(name: "app/key"))) else {
        throw Failure("No lock")
      }
      return try send(.request(.verify(name: "app/key", value: "value-one", key: keys.open(lock))))
    }
    XCTAssertEqual(try compare([limited, limited]), .done)
    XCTAssertEqual(try programs(), [make])
    // What was approved for a new one counts, whatever the client adds.
    assertDenied(try send(.request(adding("app/new", [tool]))), "app/new")
    XCTAssertEqual(try names(), ["app/key"])
    XCTAssertEqual(try send(.request(adding("app/new", nil))), .done)
    XCTAssertEqual(try programs("app/new"), [make])
    // Loosened after the user saw the list.
    XCTAssertEqual(try approve(allow(nil)), .done)
    XCTAssertEqual(try approve(.delete(name: "app/new")), .done)
    assertDenied(try compare([limited, limited]), "more freely")
  }

  func testMovingInSaysThatLimitsOfACopyAreUnknown() throws {
    try add("app/key")
    try Disk.remove(note("app/key"))
    try restart()
    let names = ["app/key"] + (0..<9).map { "app/long-name-\($0)" }
    let request = ServiceRequest.moveIn(names: names, limits: names.map { _ in Limits(mode: .open) })
    XCTAssertTrue(try question(request).hasPrefix(unknown + "move 10 credentials"))
  }

  private func setPrograms(_ programs: [Program], of name: String = "app/key") throws {
    let sealed = try XCTUnwrap(vault.sealed(alice.uid))
    let id = try sealed.credential(name).id
    var note = try sealed.note(id)
    note.programs = programs
    try sealed.save(note, id: id)
  }

  // MARK: Damage

  /// The limit may have been only in the note, so the user has to decide, knowing that.
  func testWithoutItsNoteEveryUseAsksAndSaysThatTheProgramsAreUnknown() throws {
    try add("app/key")
    XCTAssertEqual(try send(.request(allow(make))), .done)
    try Data("{".utf8).save(to: note("app/key"))
    try restart()
    var uses = [run(tool, "app/key"), run(nil, "app/key")]
    for purpose: ServiceRequest.Purpose in [.show, .copy, .output, .move] {
      uses.append(.read(names: ["app/key"], purpose: purpose))
    }
    for request in uses + uses {
      XCTAssertTrue(try question(request).hasPrefix(unknown), "\(request)")
      XCTAssertEqual(try approve(request), .values(["value-one"]))
    }
    // No other change quietly writes a note that says every program is allowed.
    for change: ServiceRequest in [
      .rotate(name: "app/key", value: "two"), .rename(name: "app/key", to: "site/password"),
      .renameLogin(from: "site", to: "other", code: false),
      .rename(name: "other/password", to: "app/prod/key"),
    ] {
      guard case .warning = try approve(change) else { return XCTFail("\(change)") }
    }
    XCTAssertTrue(try question(read("app/prod/key")).hasPrefix(unknown))

    let one = allow(make, for: "app/prod/key")
    XCTAssertEqual(
      try question(one),
      unknown + "let app/prod/key be used only by one program and its updates, "
        + #"which can run any other program or script: "/opt/bin/make""#)
    XCTAssertEqual(try approve(one), .done)
    XCTAssertEqual(try programs("app/prod/key"), [make])
    XCTAssertEqual(try approve(run(make, "app/prod/key")), .values(["two"]))
    assertDenied(try send(.request(read("app/prod/key"))))
  }

  func testWithoutItsNoteTheListSavedWithTheValueStillCounts() throws {
    try add("app/key")
    try add("b")
    XCTAssertEqual(try send(.request(allow(make))), .done)
    XCTAssertEqual(try approve(allow(tool)), .done)
    try Disk.remove(note("app/key"))
    try restart()
    var refused = [run(shell, "app/key", label: "sh"), run(nil, "app/key"), run(shell, "b", "app/key")]
    for purpose: ServiceRequest.Purpose in [.show, .copy, .output, .move] {
      refused.append(.read(names: ["app/key"], purpose: purpose))
    }
    for request in refused {
      XCTAssertTrue(try question(request).hasPrefix(unknown), "\(request)")
      assertDenied(try approve(request), "can be used only by")
    }
    // A refused move deletes nothing.
    assertDenied(try send(.request(.finishMove(name: "app/key"))))
    XCTAssertEqual(try approve(run(tool, "app/key")), .values(["value-one"]))
    let history = String(decoding: try vault.history(uid: alice.uid), as: UTF8.self)
    XCTAssertTrue(history.contains("run/sh app/key denied"))
  }

  func testTheAdviceAfterAChangeFitsTheEntry() throws {
    try add("github/token", "tok_123456", rule: "https://a.example/me")
    try add("app/key")
    try add("site/password")
    let key =
      "otpauth://totp/secret?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=30"
    try add("site/otp", key, rule: "otp")
    for name in ["github/token", "app/key", "site/password", "site/otp"] { try Disk.remove(note(name)) }
    try restart()
    let password = "--program PATH, or --mode ask, which drops any limit to certain programs"
    func warning(_ request: ServiceRequest) throws -> String {
      guard case .warning(let text, .done) = try approve(request) else { throw Failure("No warning") }
      return text
    }
    let start = "The settings of github/token were damaged, and still are"
    let text = try warning(.describe(name: "github/token", text: "new"))
    XCTAssertTrue(text.hasPrefix(start) && text.hasSuffix("secret edit github/token --mode ask"), text)
    // It says what fits afterwards, also the name.
    XCTAssertTrue(
      try warning(.protect(name: "app/key", rule: "https://a.example/me")).hasSuffix("app/key --mode ask"))
    let both = try warning(.renameLogin(from: "site", to: "new", code: true))
    XCTAssertTrue(both.contains("secret edit new/password " + password), both)
    XCTAssertTrue(both.hasSuffix("secret edit new/otp --mode ask"), both)
  }

  func testCodesAndAgentsSayThatLimitsAreUnknown() throws {
    let long = String(repeating: "n", count: 80)
    let key =
      "otpauth://totp/secret?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=30"
    try add(long, key, rule: "otp")
    let start = Date()
    let rule = AccessRule(
      id: UUID(), agent: .codex, workspace: Samples().project, name: long, url: nil, minutes: 0,
      kind: .otp, created: start, expires: start.addingTimeInterval(3600))
    try vault.save(rule, uid: alice.uid)
    let agent = ServiceRequest.use(
      GrantUse(grant: rule.id, agent: rule.agent, workspace: rule.workspace, how: .code))
    let requests = [.show, .copy, .output].map { ServiceRequest.code(name: long, purpose: $0) } + [agent]
    for request in requests { XCTAssertFalse(try question(request).contains("UNKNOWN")) }
    try Disk.remove(note(long))
    try restart()
    for request in requests {
      XCTAssertTrue(try question(request).hasPrefix(unknown), "\(request)")
      guard case .code = try approve(request) else { return XCTFail("\(request)") }
    }
  }

  /// The prompt did not say it.
  func testANoteThatIsLostDuringTheApprovalStopsIt() throws {
    try add("app/key")
    let asked = try challenge(read("app/key"))
    try Disk.remove(note("app/key"))
    assertDenied(try send(.proof(proof(asked, read("app/key")))), "changed")
    XCTAssertEqual(try approve(read("app/key")), .values(["value-one"]))
  }

  func testUnknownLimitsAreSaidForTheLongestNames() throws {
    let long = String(repeating: "n", count: 80)
    try add(long)
    try Disk.remove(note(long))
    try restart()
    for request: ServiceRequest in [
      run(nil, long, label: String(repeating: "p", count: 64)), .read(names: [long], purpose: .move),
      .limit(name: long, to: Limits(mode: .session, minutes: 480)),
      .limit(name: long, to: Limits(mode: .open)),
      allow(Program(path: "/" + String(repeating: "p", count: 1023), identity: "a"), for: long),
    ] { XCTAssertTrue(try question(request).hasPrefix(unknown)) }
  }

  func testAProgramLimitDuringAMoveWins() throws {
    try add("app/key")
    let move = ServiceRequest.read(names: ["app/key"], purpose: .move)
    let asked = try challenge(move)
    let other = Peer(uid: alice.uid, connection: UUID())
    XCTAssertEqual(try send(.request(allow(make)), from: other), .done)
    assertDenied(try send(.proof(proof(asked, move))), "changed")
  }

  func testRepairingWithAModeSaysThatEveryProgramCanUseIt() throws {
    try add("app/key")
    try Disk.remove(note("app/key"))
    try restart()
    let request = ServiceRequest.limit(name: "app/key", to: .strictest)
    XCTAssertEqual(
      try question(request),
      unknown + "let app/key ask every time, and let every program use it. "
        + "If it was limited to certain programs, that limit is dropped")
    XCTAssertEqual(try approve(request), .done)
    XCTAssertEqual(try approve(read("app/key")), .values(["value-one"]))
  }

  func testRepairingWithAModeNamesTheProgramsSavedWithTheValue() throws {
    try add("app/key")
    XCTAssertEqual(try send(.request(allow(make))), .done)
    XCTAssertEqual(try approve(allow(tool)), .done)
    try Disk.remove(note("app/key"))
    try restart()
    let request = ServiceRequest.limit(name: "app/key", to: .strictest)
    XCTAssertEqual(
      try question(request),
      unknown + "let app/key ask every time, and let it be used by 2 programs. If it was limited to "
        + #"fewer, that limit is dropped. The programs: "/opt/bin/make", "/opt/bin/tool""#)
    XCTAssertEqual(try approve(request), .done)
    XCTAssertEqual(try programs(), [make, tool])
  }

  func testTheAdviceForDamagedSettingsKeepsALimitFirst() throws {
    try add("app/key")
    try Disk.remove(note("app/key"))
    try restart()
    assertFailed(
      try send(.request(.expire(name: "app/key", date: "2030-01-01"))),
      "--program PATH, or --mode ask, which drops any limit to certain programs")
  }

  /// A production name must not turn that into a list that cannot be saved.
  func testACrashBetweenValueAndNoteLeavesAProductionCredentialUsable() throws {
    struct Crash: Error {}
    let new = Program(path: tool.path, identity: "cdhash H\"22\"")
    var empty = 0
    for crash in 1...4 {
      let name = "app/prod/key\(crash)"
      try add(name)
      XCTAssertEqual(try send(.request(allow(tool, for: name))), .done)
      let request = allow(new, for: name)
      var left = Int.max
      vault.reached = { _ in
        left -= 1
        if left == 0 { throw Crash() }
      }
      service = Service(vault: vault, uptime: { self.now }, computer: PretendComputer())
      let asked = try challenge(request)
      left = crash
      _ = try send(.proof(proof(asked, request)))
      try restart()
      let list = try programs(name)
      if list == [] { empty += 1 }
      XCTAssertEqual(try approve(.rotate(name: name, value: "two")), .done)
      XCTAssertEqual(try approve(.describe(name: name, text: "other")), .done)
      XCTAssertEqual(try programs(name), list)
      let plain = "app/plain\(crash)"
      XCTAssertEqual(try approve(.rename(name: name, to: plain)), .done)
      XCTAssertEqual(try programs(plain), list)
      if list == [] { assertDenied(try send(.request(run(new, plain))), "no program") }
      if list != [new] { XCTAssertEqual(try approve(allow(new, for: plain)), .done) }
      XCTAssertEqual(try approve(run(new, plain)), .values(["two"]))
    }
    XCTAssertGreaterThan(empty, 0)
  }

  func testListsWithoutACommonProgramAllowNone() throws {
    try add("app/key")
    XCTAssertEqual(try send(.request(allow(make))), .done)
    XCTAssertEqual(try approve(allow(tool)), .done)
    try setPrograms([shell])
    XCTAssertEqual(try programs(), [])
    for request in [read("app/key"), run(make, "app/key"), run(shell, "app/key"), run(nil, "app/key")] {
      assertDenied(try send(.request(request)), "no program")
      now += 61
    }
    assertFailed(
      try send(.request(.limit(name: "app/key", to: Limits(mode: .session, minutes: 5)))), "no program")
    XCTAssertEqual(try approve(allow(make)), .done)
    XCTAssertEqual(try programs(), [make])
  }

  func testWhatWasSetAsideKeepsItsPrograms() throws {
    try add("app/key")
    XCTAssertEqual(try send(.request(allow(make))), .done)
    try approve(.limit(name: "app/key", to: Limits(mode: .open)))
    let sealed = try XCTUnwrap(vault.sealed(alice.uid))
    try sealed.setAside(sealed.credential("app/key").id)
    XCTAssertEqual(try names(), [])
    try restart()
    XCTAssertEqual(try programs(), [make])
    assertDenied(try send(.request(read("app/key"))))
  }

  func testAReturnFromTheOldVersionKeepsWhatWasSavedWithTheValue() throws {
    try add("app/key")
    XCTAssertEqual(try send(.request(allow(make))), .done)
    XCTAssertEqual(try approve(allow(tool)), .done)
    let stored = try XCTUnwrap(vault.sealed(alice.uid)).credential("app/key").stored
    // As v0.7.0 has it after `downgrade`.
    try Disk.remove(root)
    let old = try Vault(root: root)
    try old.enroll(keys.record, uid: alice.uid)
    try old.enroll(bobKeys.record, uid: bob.uid)
    try old.write(stored, name: "app/key", uid: alice.uid, replacing: false)
    try restart()
    XCTAssertEqual(try programs(), [make, tool])
  }
}

/// The files of v0.7.0 have no place for this.
final class NoProgramsTests: ServiceTestCase {
  func testOlderFilesRefuseThem() throws {
    try add("app/key")
    let program = Program(path: "/bin/a", identity: "a")
    for request: ServiceRequest in [
      .allowPrograms(name: "app/key", programs: [program], only: false),
      .allowPrograms(name: "app/key", programs: [program], only: true),
      .allowPrograms(name: "app/key", programs: nil, only: false),
    ] { assertFailed(try send(.request(request)), "encrypted vault") }
    let limits = Limits(mode: .ask, programs: [program])
    let new = ServiceRequest.add(name: "b", value: "v", description: "", rule: "touch", limits: limits)
    assertFailed(try send(.request(new)), "encrypted vault")
    XCTAssertEqual(try names(), ["app/key"])
    let run = ServiceRequest.read(names: ["app/key"], purpose: .run(program: "make"))
    XCTAssertFalse(String(decoding: try Wire.encode(run), as: UTF8.self).contains("identity"))
    XCTAssertEqual(try approve(run), .values(["value-one"]))
  }
}
