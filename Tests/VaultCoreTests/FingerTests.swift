import Foundation
import XCTest

@testable import VaultCore
import VaultTesting

/// A fingerprint reader that the service asks itself, as on Linux.
final class FingerTests: ServiceTestCase {
  override var sealing: Bool { true }

  private let admin = Peer(uid: 0, connection: UUID())
  private let computer = PretendComputer()
  private let reader = PretendReader()
  private let key = SoftwareAuthenticator()
  private let right = "a made-up passphrase"
  private var use: ServiceRequest { read("app/key") }

  override func setUpWithError() throws {
    try super.setUpWithError()
    computer.usesTouchID = false
    computer.securityKeys = [.securityKey]
    computer.fingerReader = reader
    service = Service(vault: vault, uptime: { self.now }, computer: computer)
    service.costs = { _ in SavedPassphrase.Cost.minimum }
    try add("app/key")
  }

  private func touch(_ asked: Challenge, from peer: Peer? = nil) throws -> ServiceMessage {
    try send(
      .proof(Proof(id: asked.id, finger: true, keys: asked.locks.map { try keys.open($0) })), from: peer)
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
    guard case .change = try send(.proposal(uid: alice.uid, code: code), from: admin) else {
      throw Failure("Not shown")
    }
    return try send(.confirm(uid: alice.uid, code: code), from: admin)
  }
  /// Who sets up: the user's own verified `secret` on a Mac, and an administrator elsewhere.
  private var setter: Peer { computer.usesTouchID ? alice : admin }
  private func proposeChallenge(_ change: Proposal, from peer: Peer? = nil) throws -> Challenge {
    guard case .challenge(let asked) = try send(.request(.propose(change)), from: peer ?? setter) else {
      throw Failure("No challenge")
    }
    return asked
  }
  private func change(_ proposal: Proposal) throws -> ServiceMessage {
    try confirm(send(.request(.propose(proposal)), from: setter))
  }
  private func setUpFinger() throws {
    XCTAssertEqual(try confirm(touch(proposeChallenge(.finger), from: setter)), .done)
  }
  private func setUpPassphrase() throws {
    XCTAssertEqual(try change(.passphrase(Data(right.utf8))), .done)
  }
  private func setUpKey() throws {
    let request = ServiceRequest.propose(key.proposal)
    let proof = try key.proof(
      proposeChallenge(key.proposal), request: Wire.encode(ClientMessage.request(request)),
      uid: alice.uid)
    XCTAssertEqual(try confirm(send(.proof(proof), from: setter)), .done)
  }
  private func settings() throws -> Settings { try XCTUnwrap(vault.sealed(alice.uid)).settings() }

  func testFromSetupToUse() throws {
    let asked = try proposeChallenge(.finger)
    XCTAssertEqual(asked.takesFinger, true)
    XCTAssertFalse(asked.takesPassphrase)
    XCTAssertTrue(asked.signingHandle.isEmpty)
    let reply = try touch(asked, from: setter)
    guard case .proposed(let code) = reply else { return XCTFail("\(reply)") }
    XCTAssertNil(try settings().finger, "an administrator has to confirm it")
    guard case .change(let shown) = try send(.proposal(uid: alice.uid, code: code), from: admin) else {
      return XCTFail("Not shown")
    }
    XCTAssertEqual(shown.action, .newFinger)
    XCTAssertTrue(shown.text.contains("login password"), shown.text)
    XCTAssertEqual(try send(.confirm(uid: alice.uid, code: code), from: admin), .done)
    XCTAssertEqual(
      try send(.request(.ways)), .waysWithFinger(nil, passphrase: false),
      "the Touch ID key from before cannot be used here")

    let later = try challenge(use)
    XCTAssertEqual(later.takesFinger, true)
    XCTAssertEqual(try touch(later), .values(["value-one"]))
    assertDenied(try touch(later), "could not be verified")
    XCTAssertEqual(reader.asked, [alice.uid, alice.uid])
  }

  func testNothingChangesForThoseWhoDoNotUseIt() throws {
    try setUpKey()
    let asked = try challenge(use)
    XCTAssertNil(asked.takesFinger)
    let message = String(decoding: try Wire.encode(ServiceMessage.challenge(asked)), as: UTF8.self)
    XCTAssertFalse(message.contains("inger"), message)
    let saved = String(decoding: try JSONEncoder().encode(settings()), as: UTF8.self)
    XCTAssertFalse(saved.contains("inger"), saved)
    assertDenied(try touch(asked), "could not be verified")
    XCTAssertEqual(reader.asked, [])
  }

  /// Even if a program claims that there is one.
  func testNeverOnAMac() throws {
    try setUpFinger()
    computer.usesTouchID = true
    XCTAssertNil(try challenge(use).takesFinger)
    assertFailed(
      try send(.request(.propose(.finger)), from: Peer(uid: alice.uid, connection: UUID())), "reader")
    XCTAssertNil(MemoryComputer().fingerReader)
  }

  func testAWrongFingerIsARefusal() throws {
    try setUpFinger()
    reader.answer = .success(false)
    for _ in 0..<3 {
      let asked = try challenge(use)
      assertDenied(try touch(asked), "not recognised")
      assertDenied(try touch(asked), "could not be verified")
    }
    assertDenied(try send(.request(use)), "Too many refused approvals")
    XCTAssertEqual(reader.asked.count, 4)
  }

  func testAReaderThatCannotBeUsedIsARefusalToo() throws {
    try setUpFinger()
    reader.answer = .failure(Failure("The fingerprint reader was removed"))
    for _ in 0..<3 { assertFailed(try touch(challenge(use)), "was removed") }
    assertDenied(try send(.request(use)), "Too many refused approvals")
  }

  /// The touch approves the request that waited when the reader was asked, and no other.
  func testItIsBoundToOneRequest() throws {
    try setUpFinger()
    try add("app/other", "value-two")
    let second = Peer(uid: alice.uid, connection: UUID())
    let asked = try challenge(use), other = try challenge(read("app/other"), from: second)
    assertDenied(try touch(other), "could not be verified")
    assertDenied(try touch(asked), "could not be verified")
    XCTAssertEqual(reader.asked.count, 1, "only for the setup")

    // During the touch, the client cancels and asks for something else.
    let third = try challenge(use)
    reader.during = { [self] in
      _ = try? send(.cancel)
      _ = try? challenge(read("app/other"))
    }
    assertDenied(try touch(third), "No approval is waiting")
    reader.during = {}
    XCTAssertEqual(try touch(other, from: second), .values(["value-two"]))
  }

  func testAnotherProofCannotCarryIt() throws {
    try setUpFinger()
    for spoil: (inout Proof) -> Void in [
      { $0.signature = Data(count: 64) }, { $0.passphrase = Data("x".utf8) },
      { $0.authenticatorData = Data(count: 37) }, { $0.finger = false },
    ] {
      var proof = Proof(id: try challenge(use).id, finger: true, keys: [Data()])
      spoil(&proof)
      assertDenied(try send(.proof(proof)), "could not be verified")
      now += 100
    }
    XCTAssertEqual(reader.asked.count, 1)
  }

  func testItEndsWithTheRequest() throws {
    try setUpFinger()
    reader.isIgnored = true
    let ends: [(String, () throws -> Void)] = [
      ("cancelled", { _ = try self.send(.cancel) }),
      ("the client is gone", { self.service.disconnected(self.alice) }),
      ("expired", { self.now += 61 }),
      ("the ways changed", { try self.setUpPassphraseFromElsewhere() }),
    ]
    for (what, end) in ends {
      now += 100
      let asked = try challenge(use)
      reader.during = { try? end() }
      assertDenied(try touch(asked), "")
      XCTAssertFalse(service.isWaiting(alice), what)
    }
  }
  private func setUpPassphraseFromElsewhere() throws {
    let elsewhere = computer.usesTouchID ? Peer(uid: alice.uid, connection: UUID()) : admin
    XCTAssertEqual(
      try confirm(send(.request(.propose(.passphrase(Data(right.utf8)))), from: elsewhere)), .done)
  }

  /// There is only one reader, for all users together.
  func testOnlyOneRequestAtATime() throws {
    try setUpFinger()
    let asked = try challenge(use)
    let second = Peer(uid: alice.uid, connection: UUID())
    let other = try challenge(use, from: second)
    var reply: ServiceMessage?
    reader.during = { [self] in
      reader.during = {}
      reply = try? touch(other, from: second)
    }
    XCTAssertEqual(try touch(asked), .values(["value-one"]))
    assertFailed(try XCTUnwrap(reply), "in use")
    XCTAssertEqual(try touch(other, from: second), .values(["value-one"]), "it still waits")
  }

  /// The one reader is shared fairly: nobody reads twice in a row while somebody else wants it.
  func testOneUserDoesNotKeepTheReader() throws {
    try setUpFinger()
    try setUpFingerForBob()
    try add("app/key", from: bob)
    let theirs = try challenge(use, from: bob)
    func bobTouches() throws -> ServiceMessage {
      let keys = try theirs.locks.map { try bobKeys.open($0) }
      return try send(.proof(Proof(id: theirs.id, finger: true, keys: keys)), from: bob)
    }
    // A prompt alone is not a wish for the reader. Otherwise an open one would block everybody else.
    for _ in 0..<3 { XCTAssertEqual(try touch(challenge(use)), .values(["value-one"])) }

    var busy: ServiceMessage?
    reader.during = { busy = try? bobTouches() }
    XCTAssertEqual(try touch(challenge(use)), .values(["value-one"]))
    reader.during = {}
    assertFailed(try XCTUnwrap(busy), "in use")
    let mine = try challenge(use)
    assertFailed(try touch(mine), "in use")
    XCTAssertEqual(try bobTouches(), .values(["value-one"]))
    XCTAssertEqual(try touch(mine), .values(["value-one"]))

    // Whoever does not come back loses the turn.
    let last = try challenge(use, from: bob)
    reader.during = {
      _ = try? self.send(
        .proof(Proof(id: last.id, finger: true, keys: last.locks.map { _ in Data() })), from: self.bob)
    }
    XCTAssertEqual(try touch(challenge(use)), .values(["value-one"]))
    reader.during = {}
    let again = try challenge(use)
    assertFailed(try touch(again), "in use")
    now += 11
    XCTAssertEqual(try touch(again), .values(["value-one"]))
  }
  private func setUpFingerForBob() throws {
    guard
      case .challenge(let asked) = try send(.asUser(bob.uid, .request(.propose(.finger))), from: admin),
      case .proposed(let code) = try send(
        .asUser(bob.uid, .proof(Proof(id: asked.id, finger: true, keys: []))), from: admin)
    else { return XCTFail("Not proposed") }
    _ = try send(.proposal(uid: bob.uid, code: code), from: admin)
    XCTAssertEqual(try send(.confirm(uid: bob.uid, code: code), from: admin), .done)
  }

  /// The service answers others while it waits for a finger.
  func testItHoldsUpNobody() throws {
    try setUpFinger()
    var list: ServiceMessage?
    reader.during = { [self] in list = try? send(.request(.list(after: "")), from: bob) }
    XCTAssertEqual(try touch(challenge(use)), .values(["value-one"]))
    guard case .entries = list else { return XCTFail("\(String(describing: list))") }
  }

  func testOneWayAlwaysStays() throws {
    // The Touch ID key from the setup of these tests cannot be used here, so it does not count.
    try setUpFinger()
    assertFailed(try change(.removeFinger), "only way to approve")
    try setUpPassphrase()
    XCTAssertEqual(try change(.removeFinger), .done)
    XCTAssertNil(try settings().finger)
    assertFailed(try change(.removeFinger), "No fingerprint")
    assertFailed(try change(.removePassphrase), "only way to approve")
    try setUpFinger()
    XCTAssertEqual(try send(.request(.ways)), .waysWithFinger(nil, passphrase: true))
    XCTAssertEqual(try change(.removePassphrase), .done)
    assertFailed(try change(.removeFinger), "only way to approve")
    try setUpKey()
    XCTAssertEqual(try send(.request(.ways)), .waysWithFinger(.securityKey, passphrase: false))
    XCTAssertEqual(try change(.removeSigning), .done)
    XCTAssertEqual(try touch(challenge(use)), .values(["value-one"]))
    try setUpKey()
    // A reader that is gone does not count.
    computer.fingerReader = nil
    assertFailed(try change(.removeSigning), "only way to approve")
    XCTAssertEqual(try change(.removeFinger), .done)
  }

  func testTheAdministratorSeesThatAKeyIsReplaced() throws {
    func text(_ key: SoftwareAuthenticator) throws -> String {
      let request = ServiceRequest.propose(key.proposal)
      let proof = try key.proof(
        proposeChallenge(key.proposal), request: Wire.encode(ClientMessage.request(request)),
        uid: alice.uid)
      guard case .proposed(let code) = try send(.proof(proof), from: setter),
        case .change(let change) = try send(.proposal(uid: alice.uid, code: code), from: admin)
      else { throw Failure("Not shown") }
      return change.text
    }
    XCTAssertFalse(try text(key).contains("no longer"), "a Touch ID key does not count here")
    try setUpKey()
    let new = SoftwareAuthenticator()
    XCTAssertTrue(try text(new).contains("The security key from before will no longer work"))
    computer.usesTouchID = true
    XCTAssertFalse(try text(new).contains("no longer"), "nothing changes on a Mac")
  }

  func testAnOlderVersionRefusesIt() throws {
    try setUpFinger()
    let saved = try JSONEncoder().encode(settings())
    let json = try XCTUnwrap(JSONSerialization.jsonObject(with: saved) as? [String: Any])
    XCTAssertEqual(json["finger"] as? Bool, true)
    var fields = Settings.fields
    fields.remove("finger")
    XCTAssertThrowsError(try Record.decode(Settings.self, from: saved, fields: fields)) {
      XCTAssertTrue($0 is NeedsNewerVersion, "\($0)")
    }
  }
}

/// Says nothing about a reader, as the one for a Mac.
private struct MemoryComputer: Computer {
  func terminal(of process: Int32) -> Terminal? { nil }
  func isPresent(_ uid: UserID) -> Bool? { nil }
  func secondsAsleep() -> Double { 0 }
  var hasChip: Bool { true }
}
