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
  /// What an administrator sends for the user has its own wrapper.
  override func send(_ message: ClientMessage, from peer: Peer? = nil) throws -> ServiceMessage {
    let isSetup = peer?.uid == 0 && !computer.usesTouchID
    switch message {
    case .asUser, .proposal, .confirm: return try super.send(message, from: peer)
    default: return try super.send(isSetup ? .asUser(alice.uid, message) : message, from: peer)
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
  /// Who sets up: the user's own verified `secret` on a Mac, and an administrator elsewhere.
  private var setter: Peer { computer.usesTouchID ? alice : admin }
  private func proposeReply(_ change: Proposal, from peer: Peer? = nil) throws -> ServiceMessage {
    try send(.request(.propose(change)), from: peer ?? setter)
  }
  /// The challenge for whatever request, routed the way the system routes it.
  private func challengeFor(_ request: ServiceRequest, from peer: Peer? = nil) throws -> Challenge {
    if case .propose(let change) = request {
      guard case .challenge(let c) = try proposeReply(change, from: peer) else {
        throw Failure("No challenge")
      }
      return c
    }
    return try challenge(request, from: peer)
  }
  private func propose(_ key: SoftwareAuthenticator, from peer: Peer? = nil) throws -> String {
    let request = ServiceRequest.propose(key.proposal)
    let on = peer ?? setter
    let asked = try challengeFor(request, from: on)
    guard case .proposed(let code) = try send(.proof(proof(key, asked, request)), from: on) else {
      throw Failure("Not proposed")
    }
    return code
  }
  private func change(_ proposal: Proposal) throws -> ServiceMessage {
    try confirm(proposeReply(proposal))
  }
  private func setUp(_ key: SoftwareAuthenticator) throws {
    let request = ServiceRequest.propose(key.proposal)
    XCTAssertEqual(
      try confirm(send(.proof(proof(key, challengeFor(request), request)), from: setter)), .done)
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
      let asked = try challengeFor(request)
      XCTAssertEqual(asked.signingKind, key.kind)
      XCTAssertEqual(asked.signingHandle, key.credential)
      XCTAssertEqual(asked.locks, [])
      XCTAssertFalse(asked.takesPassphrase)
      XCTAssertEqual(try send(.waiting, from: setter), .done)
      let reply = try send(.proof(proof(key, asked, request)), from: setter)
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
      let asked = try challengeFor(request)
      let bad = try make(asked)
      assertDenied(try send(.proof(bad), from: setter))
      // Nor a second try with the right one.
      assertDenied(try send(.proof(proof(key, asked, request)), from: setter))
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
    let asked = try challengeFor(request)
    let good = try proof(key, asked, request)
    assertDenied(try send(.proof(good), from: Peer(uid: 0, connection: UUID())))
    now += Approval.seconds
    assertDenied(try send(.proof(good), from: setter))
    // An answer to an earlier challenge does not fit the next one.
    _ = try challengeFor(request)
    assertDenied(try send(.proof(good), from: setter))
    let again = try challengeFor(request)
    XCTAssertEqual(try send(.cancel, from: setter), .done)
    assertDenied(try send(.proof(proof(key, again, request)), from: setter))
  }

  func testANewKeyDoesNotReplaceAnOpenPrompt() throws {
    try setUp(key)
    let asked = try challenge(read("app/key"))
    let new = SoftwareAuthenticator()
    // The administrator proposes on its own connection, so the user's open prompt is untouched.
    _ = try proposeReply(new.proposal)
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
      XCTAssertFalse(shown.summary.contains("ingerprint"))
      XCTAssertEqual(try send(.confirm(uid: alice.uid, code: shown.code), from: admin), .done)
    }
    func shown(_ proposal: Proposal) throws -> ProposedChange.Action? {
      guard case .proposed(let code) = try proposeReply(proposal),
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
    let prepared = try propose(key)
    let confirm = ClientMessage.confirm(uid: alice.uid, code: prepared)
    let show = ClientMessage.proposal(uid: alice.uid, code: prepared)
    assertDenied(try send(confirm, from: admin), "not shown")
    // Only for an administrator, for this user, and for the right code.
    assertDenied(try send(show, from: alice), "Only an administrator")
    assertDenied(try send(.proposal(uid: bob.uid, code: code(key.proposal)), from: admin), "not prepared")
    assertDenied(try send(.proposal(uid: alice.uid, code: Vault.id("x")), from: admin), "not prepared")
    assertDenied(try send(confirm, from: admin), "not shown")
    // Another administrator's connection did not prepare it, so it neither sees nor confirms it.
    let other = Peer(uid: 0, connection: UUID())
    assertDenied(try send(show, from: other), "not prepared")
    assertDenied(try send(confirm, from: other), "not prepared")

    // Another change takes the place of the one that was shown.
    guard case .change = try send(show, from: admin) else { return XCTFail("Not shown") }
    let replaced = try propose(SoftwareAuthenticator())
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
      guard case .proposed(let code) = try send(.proof(proof(key, asked, request)), from: setter)
      else { throw Failure("Not proposed") }
      return code
    }
    let codes = try [
      key.proposal,
      .signing(key: key.publicKey, handle: key.credential, kind: .windowsHello),
      .signing(key: key.publicKey, handle: other.credential, kind: .securityKey),
      .signing(key: other.publicKey, handle: key.credential, kind: .securityKey),
    ].map { proposal -> String in
      let request = ServiceRequest.propose(proposal)
      let asked = try challengeFor(request)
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
    for _ in 0..<3 {
      let asked = try challenge(read("app/key"))
      assertDenied(try send(.unlocked(id: asked.id, keys: [])), "needs an approval first")
      assertDenied(try send(.unlocked(id: asked.id, keys: [])), "No approval is waiting")
    }
    assertDenied(try send(.request(read("app/key"))), "Too many refused approvals")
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
      assertFailed(try proposeReply(proposal), "Unsupported message")
    }
  }

  /// Nor can they end one that has begun, and what an administrator cancels is not held against the user.
  func testTheUsersProgramsCannotStopASetup() throws {
    try setUp(key)
    let new = SoftwareAuthenticator()
    let request = ServiceRequest.propose(new.proposal)
    let asked = try challengeFor(request)
    for _ in 0..<3 {
      _ = try challenge(read("app/key"))
      _ = try send(.cancel)
    }
    assertDenied(try send(.request(read("app/key"))), "Too many refused approvals")
    XCTAssertEqual(try confirm(send(.proof(proof(new, asked, request)), from: admin)), .done)
    now += 100
    for _ in 0..<5 {
      _ = try challengeFor(request)
      _ = try send(.cancel, from: admin)
    }
    XCTAssertNoThrow(try challenge(read("app/key")))
  }

  /// Off a Mac, the user's `secret` is an ordinary process, which another program of the user can control.
  func testOnlyAnAdministratorSetsUp() throws {
    let before = try settings()
    let request = ClientMessage.request(.propose(key.proposal))
    assertDenied(try send(request, from: alice), "Only an administrator")
    for peer in [alice, bob] {
      for message in [request, .request(.ways), .confirm(uid: alice.uid, code: "x"), .unlock(Data())] {
        assertDenied(try send(.asUser(alice.uid, message), from: peer), "Only an administrator")
      }
    }
    assertDenied(try send(.asUser(0, request), from: admin), "Only an administrator")
    // An administrator gets nothing else of the user's this way, and cannot approve in the user's place.
    let asked = try { () -> Challenge in
      try setUp(key)
      return try challenge(read("app/key"))
    }()
    let sameConnection = Peer(uid: 0, connection: alice.connection)
    let good = try proof(key, asked, read("app/key"))
    for message: ClientMessage in [
      .request(read("app/key")), .request(.list(after: "")), .request(.delete(name: "app/key")),
      .unlocked(id: asked.id, keys: []), .open(keys: []), .proposal(uid: bob.uid, code: "x"),
      .asUser(alice.uid, .request(.ways)),
    ] {
      assertFailed(try send(.asUser(alice.uid, message), from: sameConnection), "Unsupported message")
    }
    assertDenied(try send(.asUser(alice.uid, .proof(good)), from: sameConnection), "No approval is waiting")
    XCTAssertEqual(try send(.proof(good)), .values(["value-one"]))
    XCTAssertNotEqual(try settings(), before)
    guard case .status(_, true, _) = try send(.asUser(alice.uid, .status), from: admin),
      case .status(_, false, _) = try send(.asUser(4242, .status), from: admin)
    else { return XCTFail("An administrator has to know whether there is a vault") }
    // On a Mac, all this stays as it was.
    computer.usesTouchID = true
    assertFailed(try send(.asUser(alice.uid, .request(.ways)), from: admin), "Unsupported message")
  }

  func testASetupEndsWithItsConnection() throws {
    let asked = try challengeFor(.propose(key.proposal))
    XCTAssertTrue(service.isWaiting(admin))
    XCTAssertFalse(service.isWaiting(Peer(uid: 0, connection: UUID())))
    service.disconnected(admin)
    XCTAssertFalse(service.isWaiting(admin))
    assertDenied(
      try send(.proof(proof(key, asked, .propose(key.proposal))), from: admin), "")
  }

  func testAnotherKeyReplacesIt() throws {
    try setUp(key)
    let before = try challenge(read("app/key"))
    let new = SoftwareAuthenticator()
    let request = ServiceRequest.propose(new.proposal)
    let asked = try challengeFor(request)
    XCTAssertEqual(try confirm(send(.proof(proof(new, asked, request)), from: setter)), .done)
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
      try proposeReply(SoftwareAuthenticator(.windowsHello).proposal), "This computer cannot use")
    let touchID = Proposal.signing(key: keys.record.signing, handle: keys.record.signingHandle)
    assertFailed(try proposeReply(touchID), "no Touch ID")
  }

  /// Otherwise a key made by any program would count as one from a security chip.
  func testAComputerThatOffersNothingHasNoTouchID() throws {
    XCTAssertFalse(UnknownComputer().usesTouchID)
    XCTAssertEqual(UnknownComputer().securityKeys, [])
    computer.securityKeys = []
    let touchID = Proposal.signing(key: keys.record.signing, handle: keys.record.signingHandle)
    assertFailed(try proposeReply(touchID), "no Touch ID")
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
    XCTAssertEqual(try proposeReply(.removePassphrase), .proposed(code: code))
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
    assertFailed(try proposeReply(.downgrade), "Touch ID")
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
