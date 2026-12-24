import Foundation
import XCTest

@testable import VaultCore
import VaultTesting
#if canImport(VaultMac)
  import VaultMac
#endif

/// A security key or Windows Hello as a way to approve, on a computer that offers them.
final class SecurityKeyServiceTests: ServiceTestCase {
  override var sealing: Bool { true }

  private let admin = Peer(uid: 0, connection: UUID())
  private let computer = PretendComputer()
  private let key = SoftwareAuthenticator()
  private let right = "a made-up passphrase"

  override func setUpWithError() throws {
    try super.setUpWithError()
    computer.usesTouchID = false
    computer.securityKeys = [.securityKey, .windowsHello]
    service = Service(vault: vault, uptime: { self.now }, computer: computer)
    service.costs = { _ in SavedPassphrase.Cost.minimum }
    try add("app/key")
  }

  private func proof(_ key: SoftwareAuthenticator, _ asked: Challenge, _ request: ServiceRequest) throws
    -> Proof
  {
    try key.proof(asked, request: Wire.encode(ClientMessage.request(request)), uid: alice.uid) {
      try keys.open($0)
    }
  }
  private func confirm(_ reply: ServiceMessage) throws -> ServiceMessage {
    guard case .proposed(let code) = reply else { return reply }
    guard case .change(let shown) = try send(.proposal(uid: alice.uid, code: code), from: admin) else {
      throw Failure("Not shown")
    }
    return try send(.confirm(uid: alice.uid, code: shown.code), from: admin)
  }
  /// The code that the service gives for a change without a passphrase.
  private func code(_ proposal: Proposal) throws -> String {
    Vault.id(try Wire.encode(proposal).base64EncodedString())
  }
  private func propose(_ key: SoftwareAuthenticator, from peer: Peer? = nil) throws -> String {
    let request = ServiceRequest.propose(key.proposal)
    let asked = try challenge(request, from: peer)
    guard case .proposed(let code) = try send(.proof(proof(key, asked, request)), from: peer) else {
      throw Failure("Not proposed")
    }
    return code
  }
  private func change(_ proposal: Proposal) throws -> ServiceMessage {
    try confirm(send(.request(.propose(proposal))))
  }
  private func setUp(_ key: SoftwareAuthenticator) throws {
    let request = ServiceRequest.propose(key.proposal)
    XCTAssertEqual(try confirm(send(.proof(proof(key, challenge(request), request)))), .done)
  }
  private func approve(_ request: ServiceRequest, with key: SoftwareAuthenticator) throws -> ServiceMessage {
    try send(.proof(proof(key, challenge(request), request)))
  }
  private func usePassphrase() throws {
    XCTAssertEqual(try change(.passphrase(Data(right.utf8))), .done)
  }
  private func type(_ asked: Challenge) throws -> ServiceMessage {
    let opened = try asked.locks.map { try keys.open($0) }
    return try send(.proof(Proof(id: asked.id, passphrase: Data(right.utf8), keys: opened)))
  }
  private func settings() throws -> Settings { try XCTUnwrap(vault.sealed(alice.uid)).settings() }

  // MARK: Setting one up

  func testFromSetupToUse() throws {
    for key in [key, SoftwareAuthenticator(.windowsHello)] {
      let request = ServiceRequest.propose(key.proposal)
      let asked = try challenge(request)
      XCTAssertEqual(asked.signingKind, key.kind)
      XCTAssertEqual(asked.signingHandle, key.credential)
      XCTAssertEqual(asked.locks, [])
      XCTAssertFalse(asked.takesPassphrase)
      XCTAssertEqual(try send(.waiting), .done)
      let reply = try send(.proof(proof(key, asked, request)))
      guard case .proposed = reply else { return XCTFail("\(reply)") }
      XCTAssertNotEqual(try settings().signing, key.publicKey, "an administrator has to confirm it")
      XCTAssertEqual(try confirm(reply), .done)
      XCTAssertEqual(try settings().signingKind, key.kind)
      XCTAssertEqual(try send(.request(.ways)), .waysWithKey(key.kind, passphrase: false))

      let use = try challenge(read("app/key"))
      XCTAssertEqual(use.signingKind, key.kind)
      XCTAssertEqual(use.signingHandle, key.credential)
      XCTAssertEqual(try send(.proof(proof(key, use, read("app/key")))), .values(["value-one"]))
      // The Touch ID key from before no longer counts.
      assertDenied(try approve(read("app/key")))
    }
  }

  func testItIsNotSavedWithoutItsOwnFirstSignature() throws {
    let before = try settings()
    let request = ServiceRequest.propose(key.proposal)
    let other = SoftwareAuthenticator()
    func refused(_ what: String, _ make: (Challenge) throws -> Proof) throws {
      let asked = try challenge(request)
      let bad = try make(asked)
      assertDenied(try send(.proof(bad)))
      // Nor a second try with the right one.
      assertDenied(try send(.proof(proof(key, asked, request))))
      let real = try code(key.proposal)
      assertDenied(try send(.proposal(uid: alice.uid, code: real), from: admin), "not prepared")
      assertDenied(try send(.confirm(uid: alice.uid, code: real), from: admin), "not prepared")
      XCTAssertNotEqual(try settings().signing, key.publicKey, what)
      now += 100
    }
    try refused("another key") { try proof(other, $0, request) }
    try refused("the old key") { try self.proof($0, request) }
    try refused("another request") { try proof(key, $0, .propose(other.proposal)) }
    try refused("a passphrase") { Proof(id: $0.id, passphrase: Data("x".utf8), keys: []) }
    try refused("too many keys") {
      let good = try proof(key, $0, request)
      return Proof(
        id: $0.id, signature: good.signature!, authenticatorData: good.authenticatorData, keys: [Data()])
    }
    key.flags = 0
    try refused("no touch") { try proof(key, $0, request) }
    // One that can be copied to other devices.
    key.flags = 0x09
    try refused("a synced key") { try proof(key, $0, request) }
    XCTAssertEqual(try settings(), before)
    key.flags = SoftwareAuthenticator.touched
    XCTAssertEqual(try propose(key), try code(key.proposal), "the code tried above")
    try setUp(key)
  }

  func testTheFirstSignatureExpiresAndBelongsToItsConnection() throws {
    let request = ServiceRequest.propose(key.proposal)
    let asked = try challenge(request)
    let good = try proof(key, asked, request)
    assertDenied(try send(.proof(good), from: Peer(uid: alice.uid, connection: UUID())))
    now += Approval.seconds
    assertDenied(try send(.proof(good)))
    // An answer to an earlier challenge does not fit the next one.
    _ = try challenge(request)
    assertDenied(try send(.proof(good)))
    let again = try challenge(request)
    XCTAssertEqual(try send(.cancel), .done)
    assertDenied(try send(.proof(proof(key, again, request))))
  }

  func testANewKeyDoesNotReplaceAnOpenPrompt() throws {
    try setUp(key)
    let asked = try challenge(read("app/key"))
    let new = SoftwareAuthenticator()
    assertFailed(try send(.request(.propose(new.proposal))), "still waiting")
    XCTAssertEqual(try send(.proof(proof(key, asked, read("app/key")))), .values(["value-one"]))
  }

  /// From then on, nothing may change that v0.7.0 would not see.
  func testGettingReadyForV070EndsANewKey() throws {
    computer.usesTouchID = true
    let second = Peer(uid: alice.uid, connection: UUID())
    let request = ServiceRequest.propose(key.proposal)
    let asked = try challenge(request, from: second)
    XCTAssertEqual(try change(.downgrade), .done)
    assertDenied(try send(.proof(proof(key, asked, request)), from: second), "No approval is waiting")
    assertFailed(try send(.request(request), from: second), "ready to go back")
  }

  // MARK: What the administrator confirms

  func testTheAdministratorSeesWhatTheyConfirm() throws {
    let hello = SoftwareAuthenticator(.windowsHello)
    for (key, replaced) in [(key, nil), (hello, .securityKey)] as [(_, SecurityKey.Kind?)] {
      let code = try propose(key)
      guard case .change(let shown) = try send(.proposal(uid: alice.uid, code: code), from: admin) else {
        return XCTFail("Not shown")
      }
      XCTAssertEqual(shown, ProposedChange(action: .newKey(key.kind), code: code, replaced: replaced))
      XCTAssertTrue(shown.text.contains(ProposedChange.fingerprint(of: code)), shown.text)
      XCTAssertEqual(try send(.confirm(uid: alice.uid, code: shown.code), from: admin), .done)
    }
    func shown(_ proposal: Proposal) throws -> ProposedChange.Action? {
      guard case .proposed(let code) = try send(.request(.propose(proposal))),
        case .change(let change) = try send(.proposal(uid: alice.uid, code: code), from: admin)
      else { return nil }
      return change.action
    }
    XCTAssertEqual(try shown(.passphrase(Data(right.utf8))), .newPassphrase)
    try usePassphrase()
    XCTAssertEqual(try shown(.removeSigning), .removeKey)
    XCTAssertEqual(try shown(.removePassphrase), .removePassphrase)
  }

  func testNothingIsConfirmedThatWasNotShown() throws {
    let before = try settings()
    let confirm = ClientMessage.confirm(uid: alice.uid, code: try propose(key))
    let show = ClientMessage.proposal(uid: alice.uid, code: try code(key.proposal))
    assertDenied(try send(confirm, from: admin), "not shown")
    // Only for an administrator, for this user, and for the right code.
    assertDenied(try send(show), "Only an administrator")
    assertDenied(try send(.proposal(uid: bob.uid, code: code(key.proposal)), from: admin), "not prepared")
    assertDenied(try send(.proposal(uid: alice.uid, code: Vault.id("x")), from: admin), "not prepared")
    assertDenied(try send(confirm, from: admin), "not shown")
    // Another connection has not seen it.
    guard case .change = try send(show, from: Peer(uid: 0, connection: UUID())) else {
      return XCTFail("Not shown")
    }
    assertDenied(try send(confirm, from: admin), "not shown")

    // Somebody proposes another key while the administrator reads.
    guard case .change = try send(show, from: admin) else { return XCTFail("Not shown") }
    let other = SoftwareAuthenticator()
    let second = Peer(uid: alice.uid, connection: UUID())
    let replaced = try propose(other, from: second)
    assertDenied(try send(confirm, from: admin), "not prepared")
    assertDenied(try send(.confirm(uid: alice.uid, code: replaced), from: admin), "not shown")
    now += 300
    assertDenied(try send(.proposal(uid: alice.uid, code: replaced), from: admin), "expired")
    XCTAssertEqual(try settings(), before)
  }

  /// Every part of a new key changes the code, and with it the fingerprint.
  func testTheCodeCoversEveryPartOfAKey() throws {
    let other = SoftwareAuthenticator()
    func signed(_ key: SoftwareAuthenticator, _ asked: Challenge, _ request: ServiceRequest) throws -> String
    {
      key.flags = SoftwareAuthenticator.touched | SoftwareAuthenticator.verified
      guard case .proposed(let code) = try send(.proof(proof(key, asked, request))) else {
        throw Failure("Not proposed")
      }
      return code
    }
    let codes = try [
      key.proposal,
      .signing(key: key.publicKey, handle: key.credential, kind: .windowsHello),
      .signing(key: key.publicKey, handle: other.credential, kind: .securityKey),
      .signing(key: other.publicKey, handle: key.credential, kind: .securityKey),
    ].map { proposal -> String in
      let request = ServiceRequest.propose(proposal)
      let asked = try challenge(request)
      guard case .signing(other.publicKey, _, _) = proposal else {
        return try signed(key, asked, request)
      }
      return try signed(other, asked, request)
    }
    XCTAssertEqual(Set(codes).count, 4)
    XCTAssertEqual(Set(codes.map(ProposedChange.fingerprint)).count, 4)
    XCTAssertEqual(
      ProposedChange.fingerprint(of: "0123456789abcdef0123456789"), "0123 4567 89ab cdef 0123")
  }

  /// As `cancel` does.
  func testAnAnswerWithoutAnApprovalCountsAsARefusal() throws {
    try setUp(key)
    for request in [read("app/key"), .propose(SoftwareAuthenticator().proposal)] {
      now += 100
      for _ in 0..<3 {
        let asked = try challenge(request)
        assertDenied(try send(.unlocked(id: asked.id, keys: [])), "needs an approval first")
        assertDenied(try send(.unlocked(id: asked.id, keys: [])), "No approval is waiting")
      }
      assertDenied(try send(.request(request)), "Too many refused approvals")
    }
  }

  func testAKeyMustBeAPointAndItsNameShort() throws {
    var off = key.publicKey
    off[64] ^= 1
    for (point, handle) in [
      (off, key.credential), (Data(count: 65), key.credential), (Data(), key.credential),
      (key.signing.publicKey.compressedRepresentation, key.credential), (key.publicKey, Data()),
      (key.publicKey, Data(count: 1024)),
    ] {
      let proposal = Proposal.signing(key: point, handle: handle, kind: .securityKey)
      assertFailed(try send(.request(.propose(proposal))), "Unsupported message")
    }
  }

  func testSettingUpAsksOnlyAFewTimes() throws {
    let request = ServiceRequest.propose(key.proposal)
    for _ in 0..<3 {
      _ = try challenge(request)
      _ = try send(.cancel)
    }
    assertDenied(try send(.request(request)), "Too many refused approvals")
  }

  func testAnotherKeyReplacesIt() throws {
    try setUp(key)
    let before = try challenge(read("app/key"))
    let new = SoftwareAuthenticator()
    let second = Peer(uid: alice.uid, connection: UUID())
    let request = ServiceRequest.propose(new.proposal)
    let asked = try challenge(request, from: second)
    XCTAssertEqual(try confirm(send(.proof(proof(new, asked, request)), from: second)), .done)
    assertDenied(try send(.proof(proof(key, before, read("app/key")))))
    assertDenied(try approve(read("app/key"), with: key))
    XCTAssertEqual(try approve(read("app/key"), with: new), .values(["value-one"]))
  }

  func testDamagedSettingsCanBeRepairedWithAKey() throws {
    let file = try XCTUnwrap(vault.sealed(alice.uid)).folder.appendingPathComponent("settings")
    try Data("damaged".utf8).save(to: file)
    try setUp(key)
    XCTAssertEqual(try approve(read("app/key"), with: key), .values(["value-one"]))
  }

  func testOneWayAlwaysStays() throws {
    try setUp(key)
    assertFailed(try change(.removeSigning), "passphrase")
    assertFailed(try change(.removePassphrase))
    try usePassphrase()
    XCTAssertEqual(try send(.request(.ways)), .waysWithKey(.securityKey, passphrase: true))
    XCTAssertEqual(try approve(read("app/key"), with: key), .values(["value-one"]))
    XCTAssertEqual(try type(challenge(read("app/key"))), .values(["value-one"]))
    XCTAssertEqual(try change(.removeSigning), .done)
    XCTAssertNil(try settings().signingKind)
    XCTAssertEqual(try send(.request(.ways)), .ways(touchID: false, passphrase: true))
    assertDenied(try approve(read("app/key"), with: key))
    assertFailed(try change(.removePassphrase))
  }

  // MARK: Using it

  func testEveryPartOfAnApprovalIsBound() throws {
    try setUp(key)
    let request = read("app/key")
    var last: Proof?
    func refused(_ what: String, line: UInt = #line, _ make: (Challenge) throws -> Proof) throws {
      let asked = try challenge(request)
      assertDenied(try send(.proof(make(asked))), "could not be verified", line: line)
      XCTAssertNil(service.pending[alice], what)
      now += 100
    }
    func copy(_ proof: Proof, id: UUID, data: Data? = nil) -> Proof {
      Proof(
        id: id, signature: proof.signature!, authenticatorData: data ?? proof.authenticatorData,
        keys: proof.keys)
    }
    try refused("another request") { try proof(key, $0, .read(names: ["app/key"], purpose: .copy)) }
    try refused("another user") {
      try key.proof($0, request: Wire.encode(ClientMessage.request(request)), uid: 502) { try keys.open($0) }
    }
    try refused("another text") {
      let changed = Challenge(
        id: $0.id, text: "something harmless", nonce: $0.nonce, expires: $0.expires,
        signingHandle: $0.signingHandle, signingKind: $0.signingKind, unlockingHandle: $0.unlockingHandle,
        locks: $0.locks)
      return try proof(key, changed, request)
    }
    try refused("first") {
      last = try proof(key, $0, request)
      return copy(last!, id: UUID())
    }
    try refused("an earlier challenge") { copy(last!, id: $0.id) }
    try refused("another key") { try proof(SoftwareAuthenticator(), $0, request) }
    try refused("Touch ID") { try self.proof($0, request) }
    try refused("no data") {
      Proof(id: $0.id, signature: try proof(key, $0, request).signature!, keys: last!.keys)
    }
    try refused("a changed counter") {
      let good = try proof(key, $0, request)
      return copy(good, id: $0.id, data: good.authenticatorData!.dropLast() + [99])
    }
    key.relyingParty = "example.com"
    try refused("another relying party") { try proof(key, $0, request) }
    key.relyingParty = SecurityKey.relyingParty
    key.flags = 0
    try refused("no touch") { try proof(key, $0, request) }
    key.flags = SoftwareAuthenticator.touched

    let asked = try challenge(request)
    let good = try proof(key, asked, request)
    assertDenied(try send(.proof(good), from: Peer(uid: alice.uid, connection: UUID())))
    XCTAssertEqual(try send(.proof(good)), .values(["value-one"]))
    assertDenied(try send(.proof(good)), "No approval is waiting")
    let late = try challenge(request)
    now = late.expires
    assertDenied(try send(.proof(proof(key, late, request))), "expired")
  }

  func testWindowsHelloMustVerifyTheUser() throws {
    let hello = SoftwareAuthenticator(.windowsHello)
    try setUp(hello)
    hello.flags = SoftwareAuthenticator.touched
    assertDenied(try approve(read("app/key"), with: hello))
  }

  func testItIsOneOrTheOther() throws {
    try usePassphrase()
    try setUp(key)
    var both = try proof(key, challenge(read("app/key")), read("app/key"))
    both.passphrase = Data(right.utf8)
    assertDenied(try send(.proof(both)))
    var mixed = Proof(id: try challenge(read("app/key")).id, passphrase: Data(right.utf8), keys: both.keys)
    mixed.authenticatorData = both.authenticatorData
    assertDenied(try send(.proof(mixed)))
  }

  /// The kind is part of what was approved.
  func testAnotherKindOfTheSameKeyEndsAnApproval() throws {
    try setUp(key)
    let asked = try challenge(read("app/key"))
    try vault.replaceSigning(key.publicKey, handle: key.credential, kind: .windowsHello, uid: alice.uid)
    assertDenied(try send(.proof(proof(key, asked, read("app/key")))), "changed")
  }

  // MARK: Where it is not possible

  func testAMacOffersNone() throws {
    #if canImport(VaultMac)
      XCTAssertEqual(MacComputer().securityKeys, [])
      XCTAssertTrue(MacComputer().usesTouchID)
    #endif
    let before = try settings()
    computer.usesTouchID = true
    computer.securityKeys = []
    for kind in SecurityKey.Kind.allCases {
      assertFailed(
        try send(.request(.propose(SoftwareAuthenticator(kind).proposal))), "This computer cannot use")
    }
    XCTAssertNil(service.pending[alice])
    XCTAssertEqual(try settings(), before)

    // Even if one is in the files, it approves nothing.
    try vault.replaceSigning(key.publicKey, handle: key.credential, kind: .securityKey, uid: alice.uid)
    assertFailed(try send(.request(read("app/key"))), "no way to approve")
    try usePassphrase()
    let asked = try challenge(read("app/key"))
    XCTAssertTrue(asked.signingHandle.isEmpty)
    XCTAssertNil(asked.signingKind)
    assertDenied(try send(.proof(proof(key, asked, read("app/key")))))
    XCTAssertEqual(try type(challenge(read("app/key"))), .values(["value-one"]))
  }

  func testOnlyWhatThisComputerOffers() throws {
    computer.securityKeys = [.securityKey]
    assertFailed(
      try send(.request(.propose(SoftwareAuthenticator(.windowsHello).proposal))), "This computer cannot use")
    let touchID = Proposal.signing(key: keys.record.signing, handle: keys.record.signingHandle)
    assertFailed(try send(.request(.propose(touchID))), "no Touch ID")
  }

  /// Otherwise a key made by any program would count as one from a security chip.
  func testAComputerThatOffersNothingHasNoTouchID() throws {
    XCTAssertFalse(UnknownComputer().usesTouchID)
    XCTAssertEqual(UnknownComputer().securityKeys, [])
    computer.securityKeys = []
    let touchID = Proposal.signing(key: keys.record.signing, handle: keys.record.signingHandle)
    assertFailed(try send(.request(.propose(touchID))), "no Touch ID")
    assertFailed(try send(.request(read("app/key"))), "no way to approve")
  }

  /// A key counts as a way that stays only if it can be used here.
  func testTheLastUsableWayStays() throws {
    try setUp(key)
    try usePassphrase()
    computer.securityKeys = [.windowsHello]
    assertFailed(try change(.removePassphrase), "only way to approve. Set up another way first")
    computer.securityKeys = [.securityKey]
    let code = try code(.removePassphrase)
    XCTAssertEqual(try send(.request(.propose(.removePassphrase))), .proposed(code: code))
    guard case .change = try send(.proposal(uid: alice.uid, code: code), from: admin) else {
      return XCTFail("Not shown")
    }
    // Also if that changes before the administrator confirms it.
    computer.securityKeys = []
    assertFailed(try send(.confirm(uid: alice.uid, code: code), from: admin), "only way")
    XCTAssertNotNil(try settings().passphrase)
    // One that cannot be used can go.
    XCTAssertEqual(try change(.removeSigning), .done)
    assertFailed(try change(.removeSigning), "No key is set up")
    XCTAssertEqual(try type(challenge(read("app/key"))), .values(["value-one"]))
  }

  func testV070CannotHaveIt() throws {
    try setUp(key)
    assertFailed(try send(.request(.propose(.downgrade))), "Touch ID")
    assertFailed(try send(.request(.downgradePlan)), "Touch ID")
    let plain = try Vault(root: root, files: Disk.system, cleaning: false).plain
    XCTAssertThrowsError(
      try plain.replaceSigning(key.publicKey, handle: key.credential, kind: .securityKey, uid: alice.uid))
    XCTAssertEqual(try plain.keys(uid: alice.uid), keys.record)
    let record = UserKeys(
      signing: key.publicKey, signingHandle: key.credential, signingKind: .securityKey,
      unlocking: keys.record.unlocking, unlockingHandle: Data())
    XCTAssertThrowsError(try plain.enroll(record, uid: 503))
  }

  // MARK: The saved form

  func testTheSettingsSayWhichKindItIs() throws {
    var settings = Settings(signing: Data([1]), signingHandle: Data([2]))
    settings.signingKind = .securityKey
    let content = try Record.encode(settings)
    let text = String(decoding: content, as: UTF8.self)
    XCTAssertEqual(
      text, #"{"mode":"ask","signing":"AQ==","signingHandle":"Ag==","signingKind":"security-key"}"#)
    XCTAssertEqual(try Settings.decode(content), settings)
    // v0.8.0 and v0.8.1 know every field but these, and refuse such a file.
    let old = Settings.fields.subtracting(["finger", "signingKind"])
    XCTAssertEqual(old, ["minutes", "mode", "moved", "passphrase", "signing", "signingHandle"])
    XCTAssertThrowsError(try Record.decode(Settings.self, from: content, fields: old)) {
      XCTAssertTrue($0 is NeedsNewerVersion)
    }
    // As this one does with a kind that it does not know.
    let later = Data(text.replacingOccurrences(of: "security-key", with: "later").utf8)
    XCTAssertThrowsError(try Settings.decode(later)) { XCTAssertTrue($0 is NeedsNewerVersion) }
    let empty = Data(#"{"mode":"ask","signingKind":"security-key"}"#.utf8)
    XCTAssertThrowsError(try Settings.decode(empty)) { XCTAssertTrue($0 is Damaged) }
  }
}
