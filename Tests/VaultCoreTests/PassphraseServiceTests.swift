import Foundation
import XCTest

@testable import VaultCore
import VaultTesting

/// A passphrase as a way to approve, on a Mac with a chip.
final class PassphraseServiceTests: ServiceTestCase {
  override var sealing: Bool { true }

  private let right = "a made-up passphrase"
  private func file(_ name: String) throws -> URL {
    try XCTUnwrap(vault.sealed(alice.uid)).folder.appendingPathComponent(name)
  }
  private let admin = Peer(uid: 0, connection: UUID())

  override func setUpWithError() throws {
    try super.setUpWithError()
    try restart()
    try add("app/key")
  }
  private func restart(_ files: any Files = Disk.system) throws {
    vault = try Vault(root: root, files: files, cleaning: true, sealing: true, isUpdating: { false })
    for (keys, peer) in [(keys, alice), (bobKeys, bob)] {
      let locks = try vault.locks(uid: peer.uid)
      try vault.unlock(with: locks.map { try keys.open($0.lock, for: .index) }, uid: peer.uid)
    }
    service = Service(vault: vault, uptime: { self.now }, computer: PretendComputer())
    service.costs = { _ in SavedPassphrase.Cost.minimum }
  }
  private func bytes(_ text: String) -> Data { Data(text.utf8) }
  @discardableResult
  private func change(_ proposal: Proposal) throws -> ServiceMessage {
    let reply = try send(.request(.propose(proposal)))
    guard case .proposed(let code) = reply else { return reply }
    return try send(.confirm(uid: alice.uid, code: code), from: admin)
  }
  private func usePassphrase() throws { XCTAssertEqual(try change(.passphrase(bytes(right))), .done) }
  private func typed(_ text: String, _ challenge: Challenge, uid: UserID = 501) throws -> ClientMessage {
    let opened = try challenge.locks.map { try keys.open($0) }
    return .proof(Proof(id: challenge.id, passphrase: bytes(text), keys: opened))
  }
  private func type(_ text: String) throws -> ServiceMessage {
    try send(typed(text, challenge(read("app/key"))))
  }
  /// Whether a passphrase could approve something now. Closes the prompt with Touch ID.
  private func takes() throws -> Bool {
    let request = read("app/key")
    let asked = try challenge(request)
    XCTAssertEqual(try send(.proof(proof(asked, request))), .values(["value-one"]))
    return asked.takesPassphrase
  }
  private func history() throws -> String {
    String(decoding: try vault.history(uid: alice.uid), as: UTF8.self)
  }

  func testARightPassphraseApprovesOneRequest() throws {
    XCTAssertFalse(try takes())
    try usePassphrase()
    let asked = try challenge(read("app/key"))
    XCTAssertTrue(asked.takesPassphrase)
    XCTAssertFalse(asked.signingHandle.isEmpty, "Touch ID still works")
    let message = try typed(right, asked)
    XCTAssertEqual(try send(message), .values(["value-one"]))
    assertDenied(try send(message))
    // Not for another connection, and not for another prompt.
    let other = try challenge(read("app/key"))
    assertDenied(try send(typed(right, other), from: Peer(uid: 501, connection: UUID())))
    assertDenied(try send(message))
    _ = try send(.cancel)
    XCTAssertEqual(try approve(read("app/key")), .values(["value-one"]))
  }

  func testAPassphraseApprovesPrograms() throws {
    try usePassphrase()
    let make = Program(path: "/opt/bin/make", identity: "m"), tool = Program(path: "/opt/tool", identity: "t")
    XCTAssertEqual(try send(.request(.allowPrograms(name: "app/key", programs: [make], only: false))), .done)
    let run = ServiceRequest.read(names: ["app/key"], purpose: .run(program: "tool", identity: "t"))
    assertDenied(try send(.request(run)), "/opt/bin/make")
    XCTAssertEqual(
      try send(typed(right, challenge(.allowPrograms(name: "app/key", programs: [tool], only: false)))), .done
    )
    XCTAssertEqual(try send(typed(right, challenge(run))), .values(["value-one"]))
  }

  func testWithoutAPassphraseNoneIsAccepted() throws {
    assertDenied(try type(right))
    assertDenied(try type(""))
  }

  func testAnApprovalIsOneOrTheOther() throws {
    try usePassphrase()
    let asked = try challenge(read("app/key"))
    var both = try proof(asked, read("app/key"))
    both.passphrase = bytes(right)
    assertDenied(try send(.proof(both)))
    let again = try challenge(read("app/key"))
    var none = try proof(again, read("app/key"))
    none.signature = nil
    assertDenied(try send(.proof(none)))
  }

  func testAWrongPassphraseCanBeCorrected() throws {
    try usePassphrase()
    let request = read("app/key")
    let asked = try challenge(request)
    guard case .challenge(let again) = try send(typed("a wrong passphrase", asked)) else {
      return XCTFail("Not asked again")
    }
    XCTAssertEqual(again.text, asked.text)
    XCTAssertEqual(again.expires, asked.expires, "no more time")
    XCTAssertNotNil(again.note)
    XCTAssertEqual(try send(typed(right, again)), .values(["value-one"]))
    // Or approved with Touch ID after all.
    guard case .challenge(let other) = try send(typed("a wrong passphrase", challenge(request))) else {
      return XCTFail("Not asked again")
    }
    XCTAssertEqual(try send(.proof(proof(other, request))), .values(["value-one"]))
    XCTAssertTrue(try history().contains("passphrase service wrong"))
  }

  private func wrong(_ times: Int) throws {
    let request = read("app/key")
    for _ in 0..<times {
      if case .challenge(let again) = try type("a wrong passphrase") {
        _ = try send(.proof(proof(again, request)))
      }
    }
  }

  func testThreeWrongTriesMakeEachFurtherOneWait() throws {
    try usePassphrase()
    try wrong(2)
    for seconds in [60.0, 120, 240, 480, 900, 900] {
      assertDenied(try type("a wrong passphrase"), "Try again in")
      // Touch ID is not affected.
      XCTAssertFalse(try takes())
      assertDenied(try type(right))
      now += seconds - 1
      XCTAssertFalse(try takes())
      now += 1
    }
    XCTAssertEqual(try type(right), .values(["value-one"]))
    // It starts again.
    try wrong(2)
    XCTAssertTrue(try takes())
  }

  func testARestartStartsTheFullWaitAgain() throws {
    try usePassphrase()
    try wrong(2)
    try restart()
    assertDenied(try type("a wrong passphrase"), "Try again in 1 minute")
    now += 59
    try restart()
    now += 59
    XCTAssertFalse(try takes())
    now += 1
    XCTAssertEqual(try type(right), .values(["value-one"]))
    try restart()
    XCTAssertTrue(try takes())
  }

  /// Stopping the service in the middle of a check must not give more tries.
  func testATryCountsBeforeItIsChecked() throws {
    try usePassphrase()
    let asked = try challenge(read("app/key"))
    let second = Peer(uid: 501, connection: UUID())
    guard case .challenge(let other) = try send(.request(read("app/key")), from: second) else {
      return XCTFail("Not asked")
    }
    var checks = 0
    service.checking = { [self] in
      checks += 1
      XCTAssertEqual(try? vault.sealed(alice.uid)?.wrongTries(), 1)
      // Nobody else waits, and the same user cannot try two at once.
      XCTAssertEqual(try? names(bob), [])
      XCTAssertEqual(try? names(), ["app/key"])
      if let message = try? typed(right, other), let reply = try? send(message, from: second) {
        assertFailed(reply, "being checked")
      }
    }
    XCTAssertEqual(try send(typed(right, asked)), .values(["value-one"]))
    XCTAssertEqual(checks, 1)
    XCTAssertEqual(try vault.sealed(alice.uid)?.wrongTries(), 0)
    service.checking = {}
    XCTAssertEqual(try send(typed(right, other), from: second), .values(["value-one"]))
  }

  func testNothingIsCheckedIfTheTryCannotBeCounted() throws {
    try usePassphrase()
    let files = FailingFiles(Disk.system)
    try restart(files)
    let asked = try challenge(read("app/key"))
    var checks = 0
    service.checking = { checks += 1 }
    files.left = 0
    assertFailed(try send(typed(right, asked)), "cannot be checked now")
    XCTAssertEqual(checks, 0)
  }

  func testAPassphraseApprovesOnlyThePromptItWasTypedFor() throws {
    try usePassphrase()
    let asked = try challenge(read("app/key"))
    service.checking = { [self] in
      service.checking = {}
      XCTAssertEqual(try? send(.cancel), .done)
      XCTAssertNotNil(try? challenge(.delete(name: "app/key")))
    }
    assertDenied(try send(typed(right, asked)))
    XCTAssertEqual(try names(), ["app/key"])
  }

  func testAPassphraseThatIsReplacedDuringTheCheck() throws {
    try usePassphrase()
    let asked = try challenge(read("app/key"))
    service.checking = { [self] in
      service.checking = {}
      let sealed = try! vault.sealed(alice.uid)!
      var settings = try! sealed.settings()
      settings.passphrase = nil
      try! sealed.save(settings)
    }
    assertDenied(try send(typed(right, asked)), "changed")
  }

  func testADamagedCountIsTheLongestWait() throws {
    try usePassphrase()
    try wrong(1)
    try Data("damaged".utf8).save(to: file("tries"))
    try restart()
    XCTAssertFalse(try takes())
    now += 899
    XCTAssertFalse(try takes())
    now += 1
    XCTAssertEqual(try type(right), .values(["value-one"]))
  }

  func testOnlyAnAdministratorChangesIt() throws {
    guard case .proposed(let code) = try send(.request(.propose(.passphrase(bytes(right))))) else {
      return XCTFail("Not proposed")
    }
    XCTAssertFalse(try takes())
    assertDenied(try send(.confirm(uid: 501, code: code)))
    assertDenied(try send(.confirm(uid: 502, code: code), from: admin))
    now += 301
    assertDenied(try send(.confirm(uid: 501, code: code), from: admin))
    XCTAssertFalse(try takes())
    for text in ["too short", String(repeating: "x", count: 1025)] {
      assertFailed(try change(.passphrase(bytes(text))))
    }
    // Two proposals of the same passphrase have different codes, so a code says nothing about it.
    guard case .proposed(let one) = try send(.request(.propose(.passphrase(bytes(right))))),
      case .proposed(let two) = try send(.request(.propose(.passphrase(bytes(right)))))
    else { return XCTFail("Not proposed") }
    XCTAssertNotEqual(one, two)
  }

  func testAnotherPassphraseReplacesTheOldOne() throws {
    try usePassphrase()
    try wrong(3)
    let request = read("app/key")
    let open = try challenge(request)
    XCTAssertEqual(try change(.passphrase(bytes("another made-up one"))), .done)
    // A prompt from before ends, and so does the wait.
    assertDenied(try send(.proof(proof(open, request))))
    guard case .challenge = try type(right) else { return XCTFail("Not wrong") }
    _ = try send(.cancel)
    XCTAssertEqual(try type("another made-up one"), .values(["value-one"]))
  }

  func testOneWayAlwaysStays() throws {
    assertFailed(try change(.removeSigning), "passphrase")
    assertFailed(try change(.removePassphrase))
    try usePassphrase()
    XCTAssertEqual(try change(.removePassphrase), .done)
    XCTAssertFalse(try takes())
    try usePassphrase()
    let request = read("app/key")
    let before = try challenge(request)
    XCTAssertEqual(try change(.removeSigning), .done)
    assertDenied(try send(.proof(proof(before, request))))
    assertFailed(try change(.removePassphrase))
    let after = try challenge(request)
    XCTAssertTrue(after.signingHandle.isEmpty)
    XCTAssertEqual(try send(typed(right, after)), .values(["value-one"]))
    // Back to both.
    XCTAssertEqual(
      try change(.signing(key: keys.record.signing, handle: keys.record.signingHandle)), .done)
    XCTAssertEqual(try approve(request), .values(["value-one"]))
    XCTAssertEqual(try type(right), .values(["value-one"]))
  }

  /// The proposals can cross each other.
  func testTheLastWayCannotBeRemovedByTwoProposals() throws {
    try usePassphrase()
    guard case .proposed(let code) = try send(.request(.propose(.removeSigning))) else {
      return XCTFail("Not proposed")
    }
    let sealed = try XCTUnwrap(vault.sealed(alice.uid))
    var settings = try sealed.settings()
    settings.passphrase = nil
    try sealed.save(settings)
    assertFailed(try send(.confirm(uid: 501, code: code), from: admin))
    XCTAssertEqual(try approve(read("app/key")), .values(["value-one"]))
  }

  func testWithOnlyAPassphrase() throws {
    try usePassphrase()
    try wrong(2)
    XCTAssertEqual(try change(.removeSigning), .done)
    assertDenied(try type("a wrong passphrase"), "Try again in 1 minute")
    assertDenied(try send(.request(read("app/key"))), "Try again in 1 minute")
    now += 60
    XCTAssertEqual(try type(right), .values(["value-one"]))
    let moving = ServiceRequest.moveIn(
      names: ["app/key", "app/new"], limits: [.strictest, .strictest])
    XCTAssertEqual(try send(typed(right, challenge(moving))), .done)
    // v0.7.0 knows only Touch ID.
    assertFailed(try send(.request(.propose(.downgrade))), "Touch ID")
    // Said before anything is asked.
    assertFailed(try send(.request(.downgradePlan)), "v0.7.0 needs Touch ID")
    guard case .status(_, enrolled: true, entries: 1) = try send(.status) else {
      return XCTFail("Not enrolled")
    }
  }

  /// A new user of a Mac without Touch ID has no way to approve until an administrator confirms one.
  func testAnAccountWithoutTouchID() throws {
    let sealed = try XCTUnwrap(vault.sealed(alice.uid))
    var settings = try sealed.settings()
    settings.signing = nil
    settings.signingHandle = nil
    try sealed.save(settings)
    assertFailed(try send(.request(read("app/key"))), "secret service enroll")
    try usePassphrase()
    XCTAssertEqual(try type(right), .values(["value-one"]))
  }

  func testDamagedSettingsCanBeRepairedWithAPassphrase() throws {
    try Data("damaged".utf8).save(to: file("settings"))
    try restart()
    try usePassphrase()
    let asked = try challenge(read("app/key"))
    XCTAssertTrue(asked.signingHandle.isEmpty)
    XCTAssertEqual(try send(typed(right, asked)), .values(["value-one"]))
  }

  func testAnUnlockNeedsNoPassphrase() throws {
    try usePassphrase()
    let request = ServiceRequest.limit(name: "app/key", to: Limits(mode: .open))
    XCTAssertEqual(try send(typed(right, challenge(request))), .done)
    guard case .unlock(let id, _, _) = try send(.request(read("app/key"))) else {
      return XCTFail("Not open")
    }
    assertDenied(try send(.proof(Proof(id: id, passphrase: bytes(right), keys: []))))
  }

  func testAPassphraseCountsEvenIfTheCountCannotBeReset() throws {
    try usePassphrase()
    let files = FailingFiles(Disk.system)
    try restart(files)
    let request = read("app/key")
    let before = try challenge(request)
    guard case .proposed(let code) = try send(.request(.propose(.passphrase(bytes("another made-up one")))))
    else { return XCTFail("Not proposed") }
    files.left = 1
    XCTAssertEqual(try send(.confirm(uid: alice.uid, code: code), from: admin), .done)
    files.left = nil
    assertDenied(try send(.proof(proof(before, request))))
    XCTAssertEqual(try type("another made-up one"), .values(["value-one"]))
  }

  func testAnUnreadableCountDoesNotStopTouchID() throws {
    try usePassphrase()
    let files = FailingFiles(Disk.system)
    try restart(files)
    files.unreadable = ["tries"]
    XCTAssertFalse(try takes())
    files.unreadable = []
    XCTAssertTrue(try takes())
    XCTAssertEqual(try change(.removeSigning), .done)
    try restart(files)
    files.unreadable = ["tries"]
    assertFailed(try send(.request(read("app/key"))))
  }

  func testAnotherRequestDuringTheThirdTry() throws {
    try usePassphrase()
    try wrong(2)
    XCTAssertEqual(try change(.removeSigning), .done)
    let second = Peer(uid: 501, connection: UUID())
    service.checking = { [self] in
      guard case .challenge? = try? send(.request(read("app/key")), from: second) else {
        return XCTFail("Told to wait")
      }
    }
    XCTAssertEqual(try type(right), .values(["value-one"]))
  }

  func testTheOldFilesNeedAKey() throws {
    let plain = try Vault(root: root, files: Disk.system, cleaning: false).plain
    XCTAssertThrowsError(try plain.replaceSigning(Data(), handle: Data(), uid: alice.uid))
  }

  func testAgentsAndSessionsWorkWithIt() throws {
    try usePassphrase()
    let asked = try challenge(.check)
    XCTAssertEqual(try send(typed(right, asked)), .done)
  }

  func testItIsNeverSaved() throws {
    try usePassphrase()
    try wrong(1)
    XCTAssertEqual(try type(right), .values(["value-one"]))
    // The encrypted parts would hide it, so look at their content.
    let settings = try Record.encode(XCTUnwrap(vault.sealed(alice.uid)).settings())
    let contents = try files().map { ($0.path, try Disk.read($0)) } + [("settings", settings)]
    for (path, data) in contents {
      XCTAssertNil(data.range(of: bytes(right)), path)
      XCTAssertNil(data.range(of: bytes(Data(right.utf8).base64EncodedString())), path)
    }
    XCTAssertFalse(try history().contains("made-up"))
  }
}
