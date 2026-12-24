#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
#if canImport(LocalAuthentication)
  import LocalAuthentication
#endif
import XCTest

@testable import VaultCore
import VaultTesting
#if canImport(VaultMac)
  @testable import VaultMac
#endif

typealias JSON = [String: Any]

/// A service with two users and helpers to talk to it.
class ServiceTestCase: XCTestCase {
  let alice = Peer(uid: 501, connection: UUID())
  let bob = Peer(uid: 502, connection: UUID())
  let keys = SoftwareKeys(), bobKeys = SoftwareKeys()
  var root: URL!
  var vault: Vault!
  var service: Service!
  var now: TimeInterval = 1000
  /// Every test also runs with the encrypted vault, in a class that changes only this.
  var sealing: Bool { false }

  override func setUpWithError() throws {
    root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let old = try Vault(root: root)
    try old.enroll(keys.record, uid: alice.uid)
    try old.enroll(bobKeys.record, uid: bob.uid)
    vault = try openVault()
    service = Service(vault: vault, uptime: { self.now }, computer: PretendComputer())
  }
  override func tearDown() { try? Disk.remove(root) }

  // MARK: Helpers

  /// Like a new start of the service, after each user has connected once.
  func openVault(files: any Files = Disk.system) throws -> Vault {
    let vault = try Vault(root: root, files: files, cleaning: true, sealing: sealing)
    for (keys, peer) in [(keys, alice), (bobKeys, bob)] {
      let locks = try vault.locks(uid: peer.uid)
      if !locks.isEmpty {
        try vault.unlock(with: locks.map { try keys.open($0.lock, for: .index) }, uid: peer.uid)
      }
    }
    return vault
  }
  /// For thousands of requests, without the file that each one writes.
  func skipAlerts() throws {
    let files = FailingFiles(Disk.system)
    files.ignored = ["alerts"]
    vault = try openVault(files: files)
    service = Service(vault: vault, uptime: { self.now }, computer: PretendComputer())
  }
  /// For tests of the older files. The encrypted ones have their own.
  func plainOnly() throws { try XCTSkipIf(sealing, "Only for the files of v0.7.0") }

  func send(_ message: ClientMessage, from peer: Peer? = nil) throws -> ServiceMessage {
    try Wire.decode(
      ServiceMessage.self, from: service.handle(Wire.encode(message), from: peer ?? alice))
  }
  func challenge(_ request: ServiceRequest, from peer: Peer? = nil) throws -> Challenge {
    let reply = try send(.request(request), from: peer)
    guard case .challenge(let challenge) = reply else { throw Failure("No challenge: \(reply)") }
    return challenge
  }
  func proof(_ challenge: Challenge, _ request: ServiceRequest, uid: UserID? = nil) throws -> Proof {
    try keys.proof(
      challenge, request: Wire.encode(ClientMessage.request(request)), uid: uid ?? alice.uid)
  }
  @discardableResult
  func approve(_ request: ServiceRequest) throws -> ServiceMessage {
    try send(.proof(proof(challenge(request), request)))
  }
  func add(_ name: String, _ value: String = "value-one", rule: String = "touch", from peer: Peer? = nil)
    throws
  {
    let reply = try send(
      .request(.add(name: name, value: value, description: "note", rule: rule)), from: peer)
    XCTAssertEqual(reply, .done)
  }
  func read(_ names: String...) -> ServiceRequest { .read(names: names, purpose: .show) }
  func assertDenied(_ reply: ServiceMessage, _ text: String = "", line: UInt = #line) {
    guard case .failed(let message, denied: true) = reply else {
      return XCTFail("Expected a denial, got \(reply)", line: line)
    }
    if !text.isEmpty { XCTAssertTrue(message.contains(text), message, line: line) }
  }
  func assertFailed(_ reply: ServiceMessage, _ text: String = "", line: UInt = #line) {
    guard case .failed(let message, _) = reply else {
      return XCTFail("Expected a failure, got \(reply)", line: line)
    }
    if !text.isEmpty { XCTAssertTrue(message.contains(text), message, line: line) }
  }
  func names(_ peer: Peer? = nil) throws -> [String] {
    guard case .entries(let entries, _, _) = try send(.request(.list(after: "")), from: peer)
    else { return ["?"] }
    return entries.map(\.name)
  }
  func files() throws -> [URL] {
    let all = Disk.files(under: root)
    XCTAssertFalse(all.isEmpty)
    return all
  }
  func entryFile(_ name: String) -> URL {
    if let sealed = try? vault.sealed(alice.uid), let place = try? sealed.resolve(Vault.id(name)),
      case .record(let id) = place
    {
      return sealed.folder.appendingPathComponent("records/" + id)
    }
    return vault.file(name, uid: alice.uid)
  }
}

final class SealedServiceTests: ServiceTests {
  override var sealing: Bool { true }

  func testTheVaultIsEncrypted() { XCTAssertTrue(vault.sealing) }
}

class ServiceTests: ServiceTestCase {
  // MARK: Messages

  func testOnlyExactMessagesAreAccepted() throws {
    let good = try Wire.encode(ClientMessage.request(.delete(name: "a")))
    XCTAssertNoThrow(try Wire.decode(ClientMessage.self, from: good))
    let text = String(decoding: good, as: UTF8.self)
    for (old, new) in [
      ("\"version\":1", "\"version\":2"), ("\"version\":1", "\"uid\":502,\"version\":1"),
      ("\"name\":\"a\"", "\"name\":\"a\",\"uid\":502"), ("\"name\":\"a\"", "\"name\":1"),
      ("\"name\":\"a\"", "\"name\":\"a\",\"name\":\"b\""), ("delete", "erase"), ("{", "{ "),
      ("\"name\":\"a\"", ""),
    ] {
      let changed = text.replacingOccurrences(of: old, with: new)
      XCTAssertNotEqual(text, changed)
      XCTAssertThrowsError(try Wire.decode(ClientMessage.self, from: Data(changed.utf8)), changed)
      assertFailed(
        try Wire.decode(
          ServiceMessage.self, from: service.handle(Data(changed.utf8), from: alice)))
    }
    XCTAssertThrowsError(try Wire.decode(ClientMessage.self, from: Data()))
    let big = ClientMessage.request(.describe(name: "a", text: String(repeating: "a", count: Wire.limit)))
    XCTAssertThrowsError(try Wire.encode(big))
    let raw = Data(
      text.replacingOccurrences(of: "\"a\"", with: "\"\(String(repeating: "a", count: Wire.limit))\"").utf8)
    XCTAssertThrowsError(try Wire.decode(ClientMessage.self, from: raw))
  }

  func testInvisibleFirstCharacterSurvivesTheWire() throws {
    let request = ServiceRequest.rotate(name: "a", value: "\u{FEFF}value")
    guard case .rotate(_, let value) = try Wire.decode(ServiceRequest.self, from: Wire.encode(request))
    else { return XCTFail("Wrong request") }
    XCTAssertEqual(Data(value.utf8), Data("\u{FEFF}value".utf8))
  }

  // MARK: Storage

  func testStoresAndReturnsEveryRuleWithoutWritingValues() throws {
    try add("app/key", "välue-one")
    try add("github/token", "tok_123456", rule: "https://a.example/me")
    XCTAssertEqual(try approve(read("app/key")), .values(["välue-one"]))
    guard case .entries(let entries, damaged: [], more: false) = try send(.request(.list(after: "")))
    else {
      return XCTFail("No list")
    }
    XCTAssertEqual(entries.map(\.name), ["app/key", "github/token"])
    XCTAssertEqual(entries.map(\.rule), ["touch", "https://a.example/me"])
    XCTAssertEqual(entries.map(\.description), ["note", "note"])
    for file in try files() {
      let data = try Data(disk: file)
      for value in ["välue-one", "tok_123456"] {
        XCTAssertNil(data.range(of: Data(value.utf8)), file.lastPathComponent)
        XCTAssertNil(data.range(of: Data(Data(value.utf8).base64EncodedString().utf8)))
      }
      XCTAssertEqual(try Disk.mode(file), 0o600, file.path)
    }
  }

  func testInvalidEntriesAreRefused() throws {
    for (name, value, rule) in [
      ("../a", "v", "touch"), ("", "v", "touch"), ("a", "", "touch"), ("a", "a\0b", "touch"),
      ("a", String(repeating: "a", count: 8193), "touch"), ("a", "v", ""), ("a", "v", "other"),
      ("a", "v", "http://a.example/"), ("a", "two words", "https://a.example/"),
    ] {
      assertFailed(
        try send(.request(.add(name: name, value: value, description: "", rule: rule))))
    }
    assertFailed(
      try send(.request(.add(name: "a", value: "v", description: "a\u{202E}b", rule: "touch"))))
    XCTAssertEqual(try names(), [])
  }

  func testTamperedFilesAreRefusedAndOthersStillWork() throws {
    try plainOnly()
    try add("a", "value-a")
    try add("b", "value-b")
    let original = try Data(disk: entryFile("a"))
    let other = try Data(disk: entryFile("b"))
    func check(_ what: String, _ change: () throws -> Void) throws {
      try change()
      let reply = try send(.request(read("a")))
      if case .challenge(let challenge) = reply {
        assertFailed(try send(.proof(proof(challenge, read("a")))), "damaged")
      } else {
        // A rule changed to broker-only is refused for that reason first.
        assertFailed(reply, what == "changed rule" ? "Broker-only" : "damaged")
      }
      XCTAssertEqual(try approve(read("b")), .values(["value-b"]), what)
      now += 100  // Failed attempts must not pause the next check.
      try? Disk.remove(entryFile("a"))
      try original.save(to: entryFile("a"))
      Disk.setMode(entryFile("a"), 0o600)
      XCTAssertEqual(try approve(read("a")), .values(["value-a"]), what)
    }
    func replace(_ old: String, _ new: String) throws { try changeDetails("a", old, new) }
    try check("another entry's file") { try other.save(to: entryFile("a")) }
    try check("changed rule") { try replace("\"touch\"", "\"https://a.example/\"") }
    try check("changed description") { try replace("\"note\"", "\"nota\"") }
    try check("changed owner") { try replace("501", "502") }
    try check("cut short") { try original.dropLast(9).save(to: entryFile("a")) }
    try check("readable by others") { Disk.setMode(entryFile("a"), 0o644) }
    #if canImport(VaultMac) || canImport(VaultLinux)
      try check("symbolic link") {
        let moved = root.appendingPathComponent("moved")
        try? Disk.remove(moved)
        try FileManager.default.moveItem(at: entryFile("a"), to: moved)
        try FileManager.default.createSymbolicLink(at: entryFile("a"), withDestinationURL: moved)
      }
      try check("hard link") {
        let second = root.appendingPathComponent("second")
        try? Disk.remove(second)
        try FileManager.default.linkItem(at: entryFile("a"), to: second)
      }
    #endif
  }

  /// Edits an entry's readable details on disk, leaving its encrypted value alone.
  func changeDetails(_ name: String, _ old: String, _ new: String) throws {
    var json = try JSONSerialization.jsonObject(with: Data(disk: entryFile(name))) as! JSON
    let details = String(
      decoding: Data(base64Encoded: json["details"] as! String)!, as: UTF8.self)
    XCTAssertTrue(details.contains(old), old)
    json["details"] = Data(details.replacingOccurrences(of: old, with: new).utf8)
      .base64EncodedString()
    try JSONSerialization.data(withJSONObject: json).save(to: entryFile(name))
  }

  func testDamagedEntriesAreNamedAndCanBeDeleted() throws {
    try plainOnly()
    try add("a")
    try add("b")
    try add("c")
    Disk.setMode(entryFile("a"), 0o644)
    try changeDetails("b", "501", "502")
    try Data("junk".utf8).save(to: entryFile("c"))
    guard case .entries(let good, let damaged, more: false) = try send(.request(.list(after: "")))
    else { return XCTFail("No list") }
    XCTAssertEqual(good, [])
    XCTAssertEqual(Set(damaged.map(\.id)), Set(["a", "b", "c"].map(Vault.id)))
    XCTAssertEqual(damaged.compactMap(\.name), ["b"])
    // The approval covers one exact file. A file repaired or replaced meanwhile is kept.
    let request = ServiceRequest.delete(name: "c")
    let asked = try challenge(request)
    XCTAssertEqual(asked.text, "delete c, which is damaged")
    try Data("other".utf8).save(to: entryFile("c"))
    assertDenied(try send(.proof(proof(asked, request))), "changed")
    XCTAssertEqual(try approve(request), .done)
    let byID = ServiceRequest.deleteDamaged(id: Vault.id("b"))
    XCTAssertEqual(
      try challenge(byID).text, "delete the damaged entry \(Vault.id("b").prefix(12))")
    _ = try send(.cancel)
    XCTAssertEqual(try approve(byID), .done)
    Disk.setMode(entryFile("a"), 0o600)
    assertFailed(try send(.request(.deleteDamaged(id: Vault.id("a")))), "not damaged")
    assertFailed(try send(.request(.deleteDamaged(id: "../../keys"))), "Unknown")
    XCTAssertEqual(try names(), ["a"])
    try add("c", "new")
    XCTAssertEqual(try approve(read("c")), .values(["new"]))
  }

  /// The padded file would still be a correct entry, so only its size can be the reason.
  func testOversizedEntryIsDamaged() throws {
    try plainOnly()
    try add("a", "value-a")
    let file = try Data(disk: entryFile("a"))
    func pad(to size: Int) throws {
      try (file + Data(repeating: 32, count: size - file.count)).save(to: entryFile("a"))
    }
    try pad(to: Wire.limit)
    XCTAssertEqual(try approve(read("a")), .values(["value-a"]))
    try pad(to: Wire.limit + 1)
    assertFailed(try send(.request(read("a"))), "damaged")
  }

  func testHistoryThatOthersCanReadIsRefused() throws {
    try plainOnly()
    try add("a", "value-a")
    let log = root.appendingPathComponent("users/501/history.log")
    let before = try Data(disk: log)
    Disk.setMode(log, 0o644)
    assertFailed(try send(.request(read("a"))))
    XCTAssertEqual(try Data(disk: log), before)
    Disk.setMode(log, 0o600)
    XCTAssertEqual(try approve(read("a")), .values(["value-a"]))
  }

  func testRotateNoticesAChangedRule() throws {
    try plainOnly()
    try add("github/token", "tok_1", rule: "https://a.example/me")
    try changeDetails("github/token", #"https:\/\/a.example\/me"#, "touch")
    assertFailed(try approve(.rotate(name: "github/token", value: "tok_2")), "damaged")
  }

  func testStoredFormatStaysReadable() throws {
    try plainOnly()
    let mine = try P256.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: 1, count: 32))
    let once = try P256.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: 2, count: 32))
    let key = try Lock.key(mine.publicKey, lock: once.publicKey.x963Representation) {
      try mine.sharedSecretFromKeyAgreement(with: $0)
    }
    // Calculated separately in Python, without Apple's libraries.
    XCTAssertEqual(
      key.map { String(format: "%02x", $0) }.joined(),
      "0e1a6cdd206fce96595d44a8410aabd75987c13b3930a5df0d6ea9afce44990a")
    // Another JSON writer may order and space the same file differently.
    try add("a", "value-a")
    let json = try JSONSerialization.jsonObject(with: Data(disk: entryFile("a")))
    try JSONSerialization.data(withJSONObject: json, options: .prettyPrinted).save(to: entryFile("a"))
    XCTAssertEqual(try approve(read("a")), .values(["value-a"]))
  }

  func testNewTouchKeyKeepsEveryEntry() throws {
    try add("a", "value-a")
    XCTAssertThrowsError(try vault.enroll(SoftwareKeys().record, uid: alice.uid))
    let new = P256.Signing.PrivateKey()
    try vault.replaceSigning(
      new.publicKey.x963Representation, handle: Data("new".utf8), uid: alice.uid)
    let request = read("a")
    assertDenied(try approve(request))
    let asked = try challenge(request)
    let old = try proof(asked, request)
    XCTAssertEqual(asked.signingHandle, Data("new".utf8))
    let statement = try Approval.statement(
      asked, request: Wire.encode(ClientMessage.request(request)), uid: alice.uid)
    let signature = try new.signature(for: statement).rawRepresentation
    XCTAssertEqual(
      try send(.proof(Proof(id: asked.id, signature: signature, keys: old.keys))),
      .values(["value-a"]))
  }

  func testUnsafeFoldersAndHistoryAreRefused() throws {
    try add("a")
    let entries = entryFile("a").deletingLastPathComponent()
    let user = entries.deletingLastPathComponent()
    for folder in [entries, user] + (sealing ? [user.deletingLastPathComponent()] : []) {
      Disk.setMode(folder, 0o755)
      assertFailed(try send(.request(read("a"))), "Unsafe")
      Disk.setMode(folder, 0o700)
    }
    Disk.setMode(root, 0o755)
    XCTAssertThrowsError(try Vault(root: root))
    Disk.setMode(root, 0o700)
    if sealing { return }
    let log = user.appendingPathComponent("history.log")
    #if canImport(VaultMac) || canImport(VaultLinux)
      let other = root.appendingPathComponent("other")
      try Disk.remove(log)
      try Data().save(to: other)
      Disk.setMode(other, 0o600)
      try FileManager.default.createSymbolicLink(at: log, withDestinationURL: other)
      assertFailed(try send(.request(read("a"))))
      XCTAssertEqual(try Data(disk: other), Data())
    #endif
  }

  func testCrashLeavesTheOldOrNewEntry() throws {
    struct Crash: Error {}
    for step in Vault.Step.allCases {
      try add("old", "value-old")
      vault.reached = { if $0 == step { throw Crash() } }
      service = Service(vault: vault, uptime: { self.now }, computer: PretendComputer())
      _ = try send(.request(.add(name: "new", value: "value-new", description: "", rule: "touch")))
      _ = try approve(.rotate(name: "old", value: "value-two"))
      now += 100
      let folder = entryFile("old").deletingLastPathComponent()
      try Data("half".utf8).save(to: folder.appendingPathComponent(".tmp-left"))
      // A fresh service, as after a restart.
      vault = try openVault()
      service = Service(vault: vault, uptime: { self.now }, computer: PretendComputer())
      guard case .values(let values) = try approve(read("old")) else {
        return XCTFail("Entry lost after \(step)")
      }
      XCTAssertTrue([["value-old"], ["value-two"]].contains(values), "\(step)")
      vault.reached = { if $0 == step { throw Crash() } }
      service = Service(vault: vault, uptime: { self.now }, computer: PretendComputer())
      _ = try approve(.rename(name: "old", to: "moved"))
      vault = try openVault()
      service = Service(vault: vault, uptime: { self.now }, computer: PretendComputer())
      let left = try names()
      XCTAssertTrue(left.contains("old") || left.contains("moved"), "\(step): \(left)")
      for name in left {
        guard case .values(let values) = try approve(read(name)) else {
          return XCTFail("\(name) is unreadable after \(step)")
        }
        XCTAssertTrue(["value-new", "value-old", "value-two"].contains(values[0]))
      }
      let temporary = try files().map(\.lastPathComponent).filter { $0.hasPrefix(".tmp") }
      XCTAssertTrue(temporary.allSatisfy { $0 == PlainVault.canary }, "\(step)")
      for name in left { XCTAssertEqual(try approve(.delete(name: name)), .done) }
      now += 100
    }
  }

  func testUsersAreSeparate() throws {
    try add("shared", "value-alice")
    try add("shared", "value-bob", from: bob)
    try add("only-alice")
    XCTAssertEqual(try names(bob), ["shared"])
    assertFailed(try send(.request(read("only-alice")), from: bob), "Unknown")
    XCTAssertEqual(try approve(read("shared")), .values(["value-alice"]))
    let asked = try challenge(read("shared"), from: bob)
    // Alice's keys cannot approve Bob's request.
    assertDenied(try send(.proof(proof(asked, read("shared"), uid: bob.uid)), from: bob))
    let stranger = Peer(uid: 503, connection: UUID())
    assertFailed(
      try send(.request(.add(name: "a", value: "v", description: "", rule: "touch")), from: stranger))
  }

  // MARK: Approvals

  func testEveryPartOfAnApprovalIsBound() throws {
    try add("a")
    try add("b")
    let request = read("a")
    func refused(_ what: String, _ make: (Challenge) throws -> Proof) throws {
      let asked = try challenge(request)
      let reply = try send(.proof(make(asked)))
      guard case .failed(_, denied: true) = reply else { return XCTFail("\(what): \(reply)") }
      now += 100
    }
    func changed(
      _ c: Challenge, id: UUID? = nil, text: String? = nil, nonce: Data? = nil,
      expires: TimeInterval? = nil, locks: [Data]? = nil
    ) -> Challenge {
      Challenge(
        id: id ?? c.id, text: text ?? c.text, nonce: nonce ?? c.nonce, expires: expires ?? c.expires,
        signingHandle: c.signingHandle, unlockingHandle: c.unlockingHandle, locks: locks ?? c.locks)
    }
    /// A signature over something else, with otherwise correct keys.
    func swap(_ c: Challenge, _ other: Challenge, _ request: ServiceRequest? = nil, uid: UserID = 501)
      throws -> Proof
    {
      let good = try proof(c, self.read("a"))
      let bad = try proof(other, request ?? self.read("a"), uid: uid)
      return Proof(id: c.id, signature: bad.signature!, keys: good.keys)
    }
    try refused("text") { try swap($0, changed($0, text: "something harmless")) }
    try refused("number") { try swap($0, changed($0, nonce: Data(count: 32))) }
    try refused("expiry") { try swap($0, changed($0, expires: $0.expires + 1)) }
    try refused("id in signature") { try swap($0, changed($0, id: UUID())) }
    try refused("request") { try swap($0, $0, self.read("b")) }
    try refused("purpose") { try swap($0, $0, .read(names: ["a"], purpose: .copy)) }
    try refused("user") { try swap($0, $0, uid: 502) }
    try refused("id") {
      let good = try proof($0, request)
      return Proof(id: UUID(), signature: good.signature!, keys: good.keys)
    }
    try refused("someone else's key") {
      try self.bobKeys.proof(
        $0, request: Wire.encode(ClientMessage.request(request)), uid: 501)
    }
    try refused("locks") { try swap($0, changed($0, locks: [])) }
    try refused("empty signature") { Proof(id: $0.id, signature: Data(), keys: []) }
    try refused("missing entry key") {
      Proof(id: $0.id, signature: try proof($0, request).signature!, keys: [])
    }
    try refused("extra entry key") {
      let good = try proof($0, request)
      return Proof(id: $0.id, signature: good.signature!, keys: good.keys + good.keys)
    }
    XCTAssertEqual(try approve(request), .values(["value-one"]))
  }

  func testApprovalWorksOnceOnItsOwnConnection() throws {
    try add("a")
    let other = Peer(uid: alice.uid, connection: UUID())
    var asked = try challenge(read("a"))
    let good = try proof(asked, read("a"))
    assertDenied(try send(.proof(good), from: other))
    assertDenied(try send(.proof(good), from: Peer(uid: 502, connection: alice.connection)))
    XCTAssertEqual(try send(.proof(good)), .values(["value-one"]))
    assertDenied(try send(.proof(good)))
    // A wrong attempt uses up the approval.
    asked = try challenge(read("a"))
    assertDenied(try send(.proof(Proof(id: asked.id, signature: Data(count: 64), keys: []))))
    assertDenied(try send(.proof(proof(asked, read("a")))))
    now += 100
    // A disconnected client's approval is gone.
    asked = try challenge(read("a"))
    service.disconnected(alice)
    assertDenied(try send(.proof(proof(asked, read("a")))))
  }

  func testExpiredApprovalDoesNotKeepAConnectionBusy() throws {
    try add("a")
    XCTAssertFalse(service.isWaiting(alice))
    _ = try challenge(read("a"))
    now += 59
    XCTAssertTrue(service.isWaiting(alice))
    now += 2
    XCTAssertFalse(service.isWaiting(alice))
  }

  func testApprovalExpires() throws {
    try add("a")
    var asked = try challenge(read("a"))
    now += 59
    XCTAssertEqual(try send(.proof(proof(asked, read("a")))), .values(["value-one"]))
    asked = try challenge(read("a"))
    now += 61
    assertDenied(try send(.proof(proof(asked, read("a")))), "expired")
  }

  func testKeyForAnotherEntryIsRefused() throws {
    try add("a", "value-a")
    try add("b", "value-b")
    let asked = try challenge(read("a"))
    let lock = try vault.entry("b", uid: alice.uid).stored.lock
    let wrong = try Lock.key(keys.unlocking.publicKey, lock: lock) {
      try keys.unlocking.sharedSecretFromKeyAgreement(with: $0)
    }
    let good = try proof(asked, read("a"))
    assertFailed(try send(.proof(Proof(id: asked.id, signature: good.signature!, keys: [wrong]))))
  }

  func testRepeatedRefusalsPauseOnlyThatUser() throws {
    try add("a")
    try add("a", from: bob)
    for _ in 0..<2 {
      _ = try challenge(read("a"))
      _ = try send(.cancel)
    }
    // Disconnecting and letting a prompt expire count as well.
    _ = try challenge(read("a"))
    service.disconnected(alice)
    assertDenied(try send(.request(read("a"))), "Try again")
    let second = Peer(uid: alice.uid, connection: UUID())
    assertDenied(try send(.request(read("a")), from: second), "Try again")
    XCTAssertNoThrow(try challenge(read("a"), from: bob))
    now += 61
    _ = try challenge(read("a"))
    _ = try send(.cancel)
    now += 61  // Old refusals are forgotten.
    _ = try challenge(read("a"))
    _ = try send(.cancel)
    _ = try challenge(read("a"))
    now += 61
    XCTAssertNoThrow(try challenge(read("a")))
  }

  func testMovingOutDeletesOnlyWhatWasApproved() throws {
    try add("a", "value-a")
    try add("b", "value-b")
    try add("github/token", "tok_1", rule: "https://a.example/me")
    let move = ServiceRequest.read(names: ["a", "github/token"], purpose: .move)
    // Nothing can be removed before the move is approved.
    assertDenied(try send(.request(.finishMove(name: "a"))))
    XCTAssertEqual(
      try challenge(move).text, "move a, github/token to the login Keychain")
    _ = try send(.cancel)
    assertDenied(try send(.request(.finishMove(name: "a"))))
    // Moving is the one way to get a broker-only value back.
    XCTAssertEqual(try approve(move), .values(["value-a", "tok_1"]))
    assertDenied(try send(.request(.finishMove(name: "b"))))
    let other = Peer(uid: alice.uid, connection: UUID())
    assertDenied(try send(.request(.finishMove(name: "a")), from: other))
    XCTAssertEqual(try send(.request(.finishMove(name: "a"))), .done)
    assertDenied(try send(.request(.finishMove(name: "a"))))
    XCTAssertEqual(try names(), ["b", "github/token"])
    // A changed entry, a late request and a closed connection all end the approval.
    XCTAssertEqual(try approve(.rotate(name: "github/token", value: "tok_2")), .done)
    assertDenied(try send(.request(.finishMove(name: "github/token"))))
    try approve(read("b", move: true))
    now += 121
    assertDenied(try send(.request(.finishMove(name: "b"))))
    try approve(read("b", move: true))
    service.disconnected(alice)
    assertDenied(try send(.request(.finishMove(name: "b"))))
    XCTAssertEqual(try names(), ["b", "github/token"])
  }
  func read(_ name: String, move: Bool) -> ServiceRequest {
    .read(names: [name], purpose: .move)
  }

  func testNewEntryCanBeCheckedByItsOwnConnection() throws {
    try add("a", "value-a")
    guard case .lock(let lock, let handle) = try send(.request(.reopen(name: "a"))) else {
      return XCTFail("No lock")
    }
    XCTAssertEqual(handle, keys.record.unlockingHandle)
    let key = try Lock.key(keys.unlocking.publicKey, lock: lock) {
      try keys.unlocking.sharedSecretFromKeyAgreement(with: $0)
    }
    func verify(_ value: String, _ key: Data, from peer: Peer? = nil) throws -> ServiceMessage {
      try send(.request(.verify(name: "a", value: value, key: key)), from: peer)
    }
    XCTAssertEqual(try verify("value-a", key), .done)
    assertFailed(try verify("value-b", key))
    assertFailed(try verify("value-a", Data(count: 32)))
    let other = Peer(uid: alice.uid, connection: UUID())
    assertDenied(try send(.request(.reopen(name: "a")), from: other))
    assertDenied(try verify("value-a", key, from: other))
    service.disconnected(alice)
    assertDenied(try verify("value-a", key))
  }

  func testBackupOpensEachEntryOnceAfterOneApproval() throws {
    try add("app/a", "value-a")
    try add("app/prod/b", "value-b")
    try add("github/token", "tok_1", rule: "https://a.example/me")
    try add("bobs", "value-bob", from: bob)
    let client = Peer(uid: alice.uid, connection: UUID())
    let other = Peer(uid: alice.uid, connection: UUID())
    let export = ServiceRequest.export(login: 2, production: false, path: fullPath("/tmp/all.backup"))
    func start() throws {
      XCTAssertEqual(try send(.proof(proof(challenge(export, from: client), export)), from: client), .done)
    }
    func value(_ name: String, from peer: Peer? = nil) throws -> ServiceMessage {
      let peer = peer ?? client
      let reply = try send(.request(.reopen(name: name)), from: peer)
      guard case .lock(let lock, _) = reply else { return reply }
      let key = try Lock.key(keys.unlocking.publicKey, lock: lock) {
        try keys.unlocking.sharedSecretFromKeyAgreement(with: $0)
      }
      return try send(.request(.exportValue(name: name, key: key)), from: peer)
    }
    assertDenied(try value("app/a"))
    assertDenied(try send(.request(.exportValue(name: "app/a", key: Data(count: 32))), from: client))
    let asked = try challenge(export, from: client)
    XCTAssertEqual(
      asked.text,
      "Export all 5 credentials (3 isolated), including production, to \(fullPath("/tmp/all.backup"))")
    _ = try send(.cancel, from: client)
    assertDenied(try value("app/a"))
    try start()
    XCTAssertEqual(try value("app/a"), .values(["value-a"]))
    assertDenied(try value("app/a"))
    assertDenied(try value("app/prod/b", from: other))
    assertDenied(try value("bobs"))
    XCTAssertEqual(try value("github/token"), .values(["tok_1"]))
    // Changed by another command after the approval.
    XCTAssertEqual(try approve(.describe(name: "app/prod/b", text: "new")), .done)
    assertDenied(try value("app/prod/b"), "changed")
    // It ends with time, and with the connection.
    try start()
    now += 301
    assertDenied(try value("app/a"))
    // Reading many takes longer. Each value gives a little more time for the next one.
    for number in 0..<8 { try add("many/\(number)", "v") }
    try start()
    now += 290
    for number in 0..<7 {
      XCTAssertEqual(try value("many/\(number)"), .values(["v"]), "\(number)")
      now += 50
    }
    // Asking for something that is refused gives none, and neither does another connection.
    now += 5
    assertDenied(try value("many/0"))
    assertDenied(try value("app/a", from: other))
    now += 6
    assertDenied(try value("app/a"))
    // One value early does not take any time away, and adds none.
    try start()
    XCTAssertEqual(try value("app/a"), .values(["value-a"]))
    now += 299
    XCTAssertEqual(try value("many/0"), .values(["v"]))
    now += 61
    assertDenied(try value("many/1"))
    // `secret lock` ends it, and so does the total time, however slowly the values are read.
    try start()
    XCTAssertEqual(try value("app/a"), .values(["value-a"]))
    XCTAssertEqual(try send(.request(.lock), from: other), .done)
    assertDenied(try value("many/0"))
    for number in 8..<33 { try add("many/\(number)", "v") }
    try start()
    var read = 0
    while case .values = try value("many/\(read)") {
      read += 1
      now += 59
    }
    XCTAssertEqual(read, 31)
    try start()
    service.disconnected(client)
    assertDenied(try value("app/a"))
    let history = String(decoding: try vault.history(uid: alice.uid), as: UTF8.self)
    for line in ["backup service denied", "backup service success", "backup app/a success"] {
      XCTAssertTrue(history.contains(line), line)
    }
    XCTAssertFalse(history.contains("value-") || history.contains("all.backup"))
  }

  func testBackupPromptIsHonestAndComplete() throws {
    func export(_ login: Int = 0, _ path: String = fullPath("/tmp/x")) -> ServiceRequest {
      .export(login: login, production: false, path: path)
    }
    assertFailed(try send(.request(export())), "No isolated")
    try add("app/a")
    XCTAssertEqual(
      try challenge(export()).text, "Export all 1 credentials (1 isolated) to \(fullPath("/tmp/x"))")
    _ = try send(.cancel)
    for bad in [export(-1), export(1_000_001), export(1, fullPath("/tmp/a\nb")), export(1, "relative")] {
      assertFailed(try send(.request(bad)))
    }
    // Leaving one out could make the backup look complete.
    try Data("{".utf8).save(to: entryFile("app/a"))
    assertFailed(try send(.request(export())), "damaged")
  }

  func testComparingNeedsApprovalAndReleasesNothing() throws {
    try add("github/token", "tok_1", rule: "https://a.example/me")
    let same = ServiceRequest.compare(name: "github/token", value: "tok_1")
    XCTAssertEqual(
      try challenge(same).text, "compare github/token with its copy in the login Keychain")
    _ = try send(.cancel)
    XCTAssertEqual(try approve(same), .done)
    assertFailed(try approve(.compare(name: "github/token", value: "tok_2")), "differ")
    XCTAssertFalse(
      String(decoding: try vault.history(uid: alice.uid), as: UTF8.self).contains("tok_"))
  }

  func testRootSeesHowMuchIsReadable() throws {
    try plainOnly()
    try add("a")
    try add("b")
    try add("c", from: bob)
    let root = Peer(uid: 0, connection: UUID())
    func readable() throws -> ServiceMessage { try send(.status, from: root) }
    func count(_ number: Int) -> ServiceMessage {
      .status(version: VaultCore.version, enrolled: false, entries: number)
    }
    // Two key records and three entries.
    XCTAssertEqual(try readable(), count(5))
    try Data("junk".utf8).save(to: entryFile("a"))
    XCTAssertEqual(try readable(), count(4))
    let keys = entryFile("a").deletingLastPathComponent().deletingLastPathComponent()
      .appendingPathComponent("keys.json")
    try Data("junk".utf8).save(to: keys)
    XCTAssertEqual(try readable(), count(2))
  }

  /// After a restart, nobody has opened the vault yet. An update must still see that all is there.
  func testRootCountsALockedVault() throws {
    try plainOnly()
    try add("a")
    try add("c", from: bob)
    let folder = entryFile("a").deletingLastPathComponent().deletingLastPathComponent()
      .appendingPathComponent("vault")
    let sealed = SealedVault(folder: folder, files: Disk.system, uid: alice.uid)
    let own = SoftwareKeys().record
    try sealed.create(
      unlocking: own.unlocking, handle: own.unlockingHandle,
      settings: Settings(signing: own.signing, signingHandle: own.signingHandle))
    func details(_ name: String) -> StoredEntry.Details {
      StoredEntry.Details(
        uid: alice.uid, name: name, description: "", rule: "", created: 1, modified: 1, revision: UUID())
    }
    let first = try sealed.add("one", details: details("one"), for: own.unlocking)
    let second = try sealed.add("two", details: details("two"), for: own.unlocking)
    try sealed.remember("not a credential")
    func check(_ number: Int, line: UInt = #line) throws {
      XCTAssertEqual(
        try send(.status, from: Peer(uid: 0, connection: UUID())),
        .status(version: VaultCore.version, enrolled: false, entries: number), line: line)
    }
    // Bob's two. For Alice a key and two credentials, the two that v0.7.0 would still find, and one.
    try check(8)
    let file = folder.appendingPathComponent("records/\(first)")
    let good = try Disk.read(file)
    try Disk.write(Data("junk".utf8), to: file)
    try check(7)
    // A copy of another credential is not a second one.
    try Disk.write(Disk.read(folder.appendingPathComponent("records/\(second)")), to: file)
    try check(7)
    let newer = #"{"format":"secret-vault","id":"\#(first)","minimum":2,"type":"credential","version":2}"#
    try Disk.write(Data(newer.utf8) + [10], to: file)
    try check(7)
    try Disk.write(good, to: file)
    try Disk.write(Data(), to: folder.appendingPathComponent("key"))
    try check(8)
    try Disk.write(Data(), to: folder.appendingPathComponent("key.copy"))
    try check(5)
  }

  func testOnlyTheServiceItselfCleansUp() throws {
    try add("a")
    let file = entryFile("a").deletingLastPathComponent().appendingPathComponent(".tmp-one")
    try Data().save(to: file)
    _ = try Vault(root: root, cleaning: false)
    XCTAssertTrue(Disk.exists(file))
    _ = try openVault()
    XCTAssertFalse(Disk.exists(file))
  }

  func testStatusAndSetupCheck() throws {
    let stranger = Peer(uid: 503, connection: UUID())
    XCTAssertEqual(
      try send(.status, from: stranger), .status(version: VaultCore.version, enrolled: false, entries: 0))
    try add("a")
    XCTAssertEqual(try send(.status), .status(version: VaultCore.version, enrolled: true, entries: 1))
    let asked = try challenge(.check)
    // An encrypted vault can also be approved with a passphrase.
    XCTAssertEqual(
      asked.text, sealing ? "check that approving works with isolated credentials" : Words.check)
    assertDenied(try send(.proof(Proof(id: asked.id, signature: Data(count: 64), keys: []))))
    XCTAssertEqual(try approve(.check), .done)
    XCTAssertEqual(try names(), ["a"])
  }

  func testOneApprovalAtATime() throws {
    try add("a")
    _ = try challenge(read("a"))
    assertFailed(try send(.request(read("a"))), "waiting")
    XCTAssertEqual(try send(.cancel), .done)
    XCTAssertNoThrow(try challenge(read("a")))
  }

  func testPauseEndsPromptsQueuedInAdvance() throws {
    try add("a")
    let others = (0..<4).map { _ in Peer(uid: alice.uid, connection: UUID()) }
    let asked = try others.map { try challenge(read("a"), from: $0) }
    // Four waiting prompts at most, however many connections there are.
    assertFailed(try send(.request(read("a"))), "waiting")
    for peer in others.dropLast() { _ = try send(.cancel, from: peer) }
    assertDenied(try send(.proof(proof(asked[3], read("a"))), from: others[3]))
  }

  func testNameAddedDuringRenameIsKept() throws {
    try add("a", "value-a")
    let request = ServiceRequest.rename(name: "a", to: "b")
    let asked = try challenge(request)
    try send(
      .request(.add(name: "b", value: "value-b", description: "", rule: "touch")),
      from: Peer(uid: alice.uid, connection: UUID())) == .done ? () : XCTFail("Not added")
    assertFailed(try send(.proof(proof(asked, request))), "exists")
    XCTAssertEqual(try approve(read("a")), .values(["value-a"]))
    XCTAssertEqual(try approve(read("b")), .values(["value-b"]))
  }

  func testChangeDuringPromptCancels() throws {
    try add("a", "value-one")
    let other = Peer(uid: alice.uid, connection: UUID())
    let asked = try challenge(read("a"), from: other)
    try approve(.rotate(name: "a", value: "value-two"))
    assertDenied(try send(.proof(proof(asked, read("a"))), from: other), "changed")
    let again = try challenge(read("a"), from: other)
    let new = SoftwareKeys().record
    try vault.replaceSigning(new.signing, handle: new.signingHandle, uid: alice.uid)
    assertDenied(try send(.proof(proof(again, read("a"))), from: other), "changed")
  }

  func testShortApprovals() {
    let grant = UUID()
    let entry = UUID()
    let connection = UUID()
    var leases = Leases()
    func allow(_ name: String = "app/dev", minutes: Int = 5, changes: Bool = false) {
      leases.allow(
        name: name, grant: grant, limits: Data("v1".utf8), revision: entry, connection: connection,
        uid: 501, minutes: minutes, changes: changes, now: 0)
    }
    func active(
      limits: String = "v1", revision: UUID? = nil, on: UUID? = nil, now: TimeInterval = 299
    ) -> Bool {
      leases.isActive(
        grant: grant, limits: Data(limits.utf8), revision: revision ?? entry,
        connection: on ?? connection, now: now)
    }
    allow()
    XCTAssertTrue(active())
    XCTAssertFalse(active(now: 300))
    XCTAssertFalse(active(limits: "v2"))
    XCTAssertFalse(active(revision: UUID()))
    XCTAssertFalse(active(on: UUID()))
    leases.end(connection: connection)
    XCTAssertFalse(active())
    allow()
    leases.end(grant: grant)
    XCTAssertFalse(active())
    allow()
    leases.end(uid: 502)
    XCTAssertTrue(active())
    leases.end(uid: 501)
    XCTAssertFalse(active())
    allow("app/prod/key")
    XCTAssertFalse(active())
    allow(changes: true)
    XCTAssertFalse(active())
    allow(minutes: 0)
    XCTAssertFalse(active(now: 0))
    allow(minutes: 16)
    XCTAssertFalse(active(now: 0))
  }

  #if canImport(VaultMac)
    func testEnclaveNeedsAFingerprintToSignButNotToUnlock() throws {
      guard SecureEnclave.isAvailable, let record = try? EnclaveKeys.create() else {
        throw XCTSkip("No Secure Enclave or Touch ID")
      }
      try plainOnly()
      try vault.enroll(record, uid: alice.uid)
      try add("a", "value-one")
      let request = read("a")
      let asked = try challenge(request)
      let context = LAContext()
      context.interactionNotAllowed = true
      XCTAssertThrowsError(
        try EnclaveKeys.prove(
          asked, request: Wire.encode(ClientMessage.request(request)), uid: alice.uid,
          context: context)
      ) { XCTAssertTrue($0 is Denied) }
      let key = try EnclaveKeys.unlock(asked.locks[0], handle: asked.unlockingHandle)
      XCTAssertEqual(try vault.entry("a", uid: alice.uid).stored.open(with: key), "value-one")
      // Recovering the key without a signature is not an approval.
      assertDenied(try send(.proof(Proof(id: asked.id, signature: Data(count: 64), keys: [key]))))
    }
  #endif

  // MARK: Rules

  func testBrokerOnlyValuesAreNeverReleased() throws {
    try add("a")
    try add("github/token", "tok_1", rule: "https://a.example/me")
    for purpose in [ServiceRequest.Purpose.show, .copy, .run(program: "app")] {
      assertDenied(
        try send(.request(.read(names: ["a", "github/token"], purpose: purpose))), "Broker-only")
    }
    // Its rule cannot be loosened to get around that.
    assertDenied(try send(.request(.protect(name: "github/token", rule: "touch"))), "Broker-only")
    assertDenied(
      try send(.request(.protect(name: "github/token", rule: "https://b.example/"))), "Broker-only")
  }

  func testOnePromptNamesEverything() throws {
    try add("a", "value-a")
    try add("app/prod/key", "value-b")
    let run = ServiceRequest.read(names: ["app/prod/key", "a"], purpose: .run(program: "my-app"))
    let asked = try challenge(run)
    XCTAssertEqual(asked.text, "give app/prod/key, a to the program \"my-app\"")
    XCTAssertEqual(try send(.proof(proof(asked, run))), .values(["value-b", "value-a"]))
    let long = (0..<6).map { "app/\($0)/" + String(repeating: "n", count: 40) }
    for name in long { try add(name) }
    assertFailed(
      try send(.request(.read(names: long, purpose: .run(program: "x")))), "fewer")
    assertFailed(try send(.request(.read(names: ["a", "a"], purpose: .show))))
    assertFailed(try send(.request(.read(names: [], purpose: .show))))
    for program in [
      "", "a\nApprove", "nobody. This is only a test", "npm\u{301}", "n\u{440}m", "\u{2800}npm",
      String(repeating: "a", count: 65),
    ] {
      assertFailed(
        try send(.request(.read(names: ["a"], purpose: .run(program: program)))), "program")
    }
  }

  func testLimitsKeepEveryEntryManageable() throws {
    let name = String(repeating: "n", count: 80)
    let other = String(repeating: "m", count: 80)
    assertFailed(
      try send(.request(.add(name: name + "n", value: "v", description: "", rule: "touch"))),
      "80 characters")
    try add(name)
    let longText = String(repeating: "\u{65}\u{301}\u{302}", count: 150)
    let requests: [ServiceRequest] = [
      .read(names: [name], purpose: .show), .read(names: [name], purpose: .copy),
      .read(names: [name], purpose: .run(program: String(repeating: "p", count: 64))),
      .rotate(name: name, value: "v"), .describe(name: name, text: longText),
      .protect(name: name, rule: "touch"), .rename(name: name, to: other), .delete(name: other),
    ]
    for request in requests {
      let asked = try challenge(request)
      XCTAssertLessThanOrEqual(asked.text.utf8.count, 200)
      if case .failed(let message, _) = try send(.proof(proof(asked, request))) {
        XCTFail("\(request.action()): \(message)")
      }
    }
    // A hostile request is refused quickly, and leaves no history.
    let start = Date()
    let before = try vault.history(uid: alice.uid)
    assertFailed(
      try send(.request(.read(names: Array(repeating: "a", count: 50000), purpose: .show))))
    assertFailed(
      try send(.request(.read(names: (0..<65).map { "a\($0)" }, purpose: .show))), "64")
    XCTAssertLessThan(Date().timeIntervalSince(start), 1)
    XCTAssertEqual(try vault.history(uid: alice.uid), before)
  }

  func testLargeListsAndValuesStillArrive() throws {
    let description = String(repeating: "d", count: 1024)
    for index in 0..<600 {
      let details = StoredEntry.Details(
        uid: alice.uid, name: "app/\(index)", description: description, rule: "touch", created: 0,
        modified: 0, revision: UUID())
      let entry = try StoredEntry("v", details: details, for: keys.record.unlocking)
      if sealing {
        try vault.write(entry, name: details.name, uid: alice.uid, replacing: false)
        continue
      }
      let data = try JSONEncoder().encode(entry)
      try data.save(to: entryFile(details.name))
      Disk.setMode(entryFile(details.name), 0o600)
    }
    var found: [String] = []
    var more = true
    var pages = 0
    while more {
      guard case .entries(let page, _, let next) = try send(.request(.list(after: found.last ?? "")))
      else { return XCTFail("Page \(pages) failed") }
      found += page.map(\.name)
      (more, pages) = (next, pages + 1)
    }
    XCTAssertEqual(found.count, 600)
    XCTAssertEqual(Set(found).count, 600)
    XCTAssertGreaterThan(pages, 1)
    // The worst case for JSON: every byte becomes six.
    let value = String(repeating: "\u{1}", count: 8192)
    // Short names, so the size of the values is the only problem.
    let big = "abcdefghijklmnopqrstuvwx".map(String.init)
    for name in big { try add(name, value) }
    assertFailed(try send(.request(.read(names: big, purpose: .show))), "too large to send")
    let some = ServiceRequest.read(names: Array(big.prefix(15)), purpose: .show)
    XCTAssertEqual(try approve(some), .values(Array(repeating: value, count: 15)))
  }

  func testAddNeverReplacesAndChangesAlwaysPrompt() throws {
    try add("a", "value-one")
    assertFailed(
      try send(.request(.add(name: "a", value: "other", description: "", rule: "touch"))), "exists")
    XCTAssertEqual(try approve(read("a")), .values(["value-one"]))
    let changes: [(ServiceRequest, String)] = [
      (.rotate(name: "a", value: "value-two"), "replace the value of a"),
      (.describe(name: "a", text: "say \"hi\""), "describe a as \"say 'hi'\""),
      (.rename(name: "a", to: "b"), "rename a to b"),
      (.protect(name: "b", rule: "https://a.example/me"), "let b be used only for https://a.example/me"),
      (.delete(name: "b"), "delete b"),
    ]
    for (request, text) in changes {
      let before = try files().map { try Data(disk: $0) }.count
      let asked = try challenge(request)
      XCTAssertEqual(asked.text, text)
      XCTAssertEqual(try files().count, before)
      XCTAssertEqual(try send(.proof(proof(asked, request))), .done, text)
      if case .rename = request {
        XCTAssertEqual(try approve(read("b")), .values(["value-two"]))
        XCTAssertEqual(try names(), ["b"])
      }
    }
    XCTAssertEqual(try names(), [])
    try add("c")
    try add("d")
    assertFailed(try send(.request(.rename(name: "c", to: "d"))), "exists")
    assertFailed(try send(.request(.rename(name: "c", to: "../d"))))
    assertFailed(try send(.request(.rotate(name: "c", value: ""))))
    assertFailed(try send(.request(.protect(name: "c", rule: ""))))
    try add("spaces", "two words")
    let protect = ServiceRequest.protect(name: "spaces", rule: "https://a.example/")
    assertFailed(try approve(protect), "not a token")
    XCTAssertEqual(try approve(read("spaces")), .values(["two words"]))
  }

  func testEntryLimit() throws {
    service = Service(vault: vault, uptime: { self.now }, maximumEntries: 2, computer: PretendComputer())
    try add("a")
    try add("b")
    assertFailed(
      try send(.request(.add(name: "c", value: "v", description: "", rule: "touch"))), "full")
  }

  func testHistoryHasNamesAndOutcomesOnly() throws {
    try add("a", "value-one")
    try approve(read("a"))
    _ = try challenge(.rotate(name: "a", value: "value-two"))
    _ = try send(.cancel)
    _ = try send(.request(read("missing")))
    let history = String(decoding: try vault.history(uid: alice.uid), as: UTF8.self)
    let lines = history.split(separator: "\n").map {
      $0.split(separator: " ").dropFirst().joined(separator: " ")
    }
    XCTAssertEqual(
      lines,
      [
        "add a attempt", "add a success", "show a attempt", "show a success", "rotate a attempt",
        "rotate a denied", "show missing failed",
      ])
    let run = ServiceRequest.read(names: ["a"], purpose: .run(program: "npm"))
    try approve(run)
    XCTAssertTrue(
      String(decoding: try vault.history(uid: alice.uid), as: UTF8.self).contains(" run/npm a success\n"))
    XCTAssertEqual(try vault.history(uid: bob.uid), Data())
  }

  func testHistoryStaysSmall() throws {
    try plainOnly()
    for index in 0..<200 { _ = try send(.request(read("missing/\(index)"))) }
    var lines = String(decoding: try vault.history(uid: alice.uid), as: UTF8.self).split(separator: "\n")
    XCTAssertEqual(lines.count, 60)
    vault.historyLimit = 2000
    for index in 0..<200 { try vault.record("show", ["entry/\(index)"], "success", uid: alice.uid) }
    let history = try vault.history(uid: alice.uid)
    XCTAssertLessThanOrEqual(history.count, 4000)
    lines = String(decoding: history, as: UTF8.self).split(separator: "\n")
    XCTAssertTrue(lines.last!.hasSuffix("show entry/199 success"))
    XCTAssertGreaterThan(lines.count, 20)
  }

  func testRejectedRequestsCannotPushOutTheHistory() throws {
    try skipAlerts()
    _ = try send(.request(read("victim")))
    let names = (0..<64).map { "x\($0)/" + String(repeating: "n", count: 70) }
    let flood = ServiceRequest.read(names: names, purpose: .show)
    for _ in 0..<5 { _ = try send(.request(flood)) }
    func lines() throws -> [Substring] {
      String(decoding: try vault.history(uid: alice.uid), as: UTF8.self).split(separator: "\n")
    }
    XCTAssertEqual(try lines().count, 60)
    // One day, with every kind of request that can be rejected without a prompt.
    for _ in 0..<1440 {
      now += 60
      _ = try send(.request(flood))
      _ = try send(.request(.exportValue(name: "a", key: Data(count: 32))))
      _ = try send(.request(.finishMove(name: "a")))
    }
    XCTAssertLessThanOrEqual(try lines().count, 2000)
    XCTAssertTrue(try lines()[0].contains("show victim failed"))
  }

  func testListingReadsEachFileOnce() throws {
    for name in ["a", "b", "c"] { try add(name) }
    _ = try send(.request(.list(after: "")))
    let before = vault.filesRead
    for _ in 0..<5 { _ = try send(.request(.list(after: ""))) }
    XCTAssertEqual(vault.filesRead, before)
    // A change on disk is still noticed.
    try Data("{".utf8).save(to: entryFile("b"))
    guard case .entries(let entries, let damaged, _) = try send(.request(.list(after: ""))) else {
      return XCTFail("No list")
    }
    XCTAssertEqual(entries.map(\.name), ["a", "c"])
    XCTAssertEqual(damaged.count, 1)
  }

  func testPromptSaysWhenAValueLeavesTheTerminal() throws {
    try add("a")
    XCTAssertEqual(
      try challenge(.read(names: ["a"], purpose: .output)).text, "give a to another program or file")
  }

  func testErrorsHideInternalDetails() throws {
    struct Internal: Error, CustomStringConvertible { let description = "/private/path value-one" }
    vault.reached = { _ in throw Internal() }
    service = Service(vault: vault, uptime: { self.now }, computer: PretendComputer())
    let reply = try send(
      .request(.add(name: "a", value: "value-one", description: "", rule: "touch")))
    XCTAssertEqual(reply, .failed("The service could not finish this request", denied: false))
  }
}
