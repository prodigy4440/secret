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
    service = Service(vault: vault, uptime: { 1000 })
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
    for file in Disk.files(under: root) where !file.path.contains("/vault") {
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
    // One more, so that the updater of v0.7.0 refuses to return to files that are out of date.
    XCTAssertEqual(try count(), 4)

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
    XCTAssertEqual(try count(), 4)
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
    XCTAssertEqual(try send(.request(.forgetOld)), .done)
    XCTAssertEqual(try Disk.list(file("")), ["vault"])
    XCTAssertEqual(try send(.request(.leftBehind)), .names([]))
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
    XCTAssertEqual(try plan().left, ["b", Vault.id("c"), "trap"].sorted())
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
    // One key of each, one entry, and one that stops v0.7.0's update.
    XCTAssertEqual(try count(), 4)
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
      try start()
      XCTAssertEqual(try plan().isPrepared, finished, "\(left)")
      XCTAssertEqual(try names(), ["a", "new"], "\(left)")
      XCTAssertEqual(try value("new"), "three", "\(left)")
    }
    XCTAssertTrue(finished)
  }

  // MARK: A new Touch ID key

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
