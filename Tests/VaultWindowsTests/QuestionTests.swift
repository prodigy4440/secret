import Crypto
import Foundation
import VaultTesting
import XCTest

@testable import VaultCore
@testable import VaultWindows

enum SecurityKeyHash {
  static func of(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }
}

/// What the service asks on the separate screen, and what it accepts from there and from a client.
final class QuestionTests: HostTestCase {
  private let read = ClientMessage.request(.read(names: ["app/key"], purpose: .show))
  private let passphrase = "made-up words for tests"

  /// The person approves whatever they are asked, in the way that is offered.
  private func approve(typing text: String = "made-up words for tests") {
    screen.answer = {
      if $0.ways.contains(.confirm) { return .confirmed }
      if $0.ways.contains(.hello) { return .hello }
      if $0.ways.contains(.key) { return .key }
      return .typed(Data(text.utf8))
    }
  }
  private func useKey() throws {
    try vault.replaceSigning(
      screen.key.publicKey, handle: screen.key.credential, kind: screen.key.kind, uid: 1000)
  }
  private func setUp(_ change: SetupRequest.Change, for user: String? = nil) throws -> ServiceMessage {
    try ServiceClient.setUp(
      SetupRequest(user: user ?? me, change: change), name: pipeName + "Setup", owner: me)
  }

  // MARK: Requests

  func testARequestIsShownAndApprovedWithAKey() throws {
    try add("app/key")
    try useKey()
    approve()
    XCTAssertEqual(try client().send(read), .values(["made-up"]))
    let question = try XCTUnwrap(screen.questions.first)
    XCTAssertTrue(question.text.contains("app/key"), question.text)
    XCTAssertEqual(question.ways, .key)
    XCTAssertEqual(screen.clientData.count, 1)
    XCTAssertTrue(eventually { screen.open == 0 })
    XCTAssertEqual(try client().send(read), .values(["made-up"]))
    XCTAssertEqual(Set(screen.clientData).count, 2, "each request has another challenge")
  }

  /// The client gets the answer and nothing before it: no question, no challenge and no way to sign.
  func testAClientSeesOnlyTheAnswer() throws {
    try add("app/key")
    try useKey()
    approve()
    let pipe = try raw()
    try pipe.send(Wire.encode(read), seconds: 1)
    let reply = try pipe.receive(limit: 100_000, seconds: 10)
    XCTAssertEqual(try Wire.decode(ServiceMessage.self, from: reply), .values(["made-up"]))
    XCTAssertThrowsError(try pipe.receive(limit: 100_000, seconds: 1))
    screen.answer = { _ in throw Denied("Cancelled") }
    XCTAssertEqual(try client().send(read), .failed("Cancelled", denied: true))
  }

  /// What another program got from the same key, for a prompt of its own.
  func testAnAnswerToAnotherPromptIsRefused() throws {
    try add("app/key")
    try useKey()
    approve()
    XCTAssertEqual(try client().send(read), .values(["made-up"]))
    let earlier = try XCTUnwrap(screen.clientData.first)
    for other in [Data(#"{"type":"webauthn.get"}"#.utf8), earlier] {
      screen.foreign = try screen.key.sign(clientDataHash: SecurityKeyHash.of(other))
      XCTAssertEqual(
        try client().send(read), .failed("Approval could not be verified", denied: true))
    }
  }

  func testAClientMayOnlyAsk() throws {
    try add("app/key")
    try useKey()
    let id = UUID()
    let messages: [ClientMessage] = [
      .proof(Proof(id: id, passphrase: Data(passphrase.utf8), keys: [])), .unlocked(id: id, keys: []),
      .open(keys: []), .unlock(Data(passphrase.utf8)), .askingForPassphrase, .notTyped,
      .agentRequests, .forAgent(id, .waiting), .forAgent(id, .cancel), .proposal(uid: 1000, code: "a"),
      .confirm(uid: 1000, code: "a"),
      .asUser(1000, .request(.propose(.removeSigning))),
    ]
    for message in messages {
      XCTAssertEqual(try client().send(message), .failed("Unsupported message", denied: false), "\(message)")
    }
    guard case .failed(let text, true) = try client().send(.request(.propose(.removeSigning))) else {
      return XCTFail("A user proposed a change")
    }
    XCTAssertTrue(text.hasPrefix("Only an administrator"), text)
    XCTAssertEqual(screen.questions, [])
  }

  /// Such as tab completion, or the notes at the end of a command.
  func testWhoeverDoesNotWantAQuestionGetsNone() throws {
    try add("app/key")
    try useKey()
    approve()
    let locked = ServiceMessage.failed("This needs an approval", denied: false)
    // The chip opens the vault again without any question.
    try start()
    let quick = try ServiceClient.installed(name: pipeName, owner: me, seconds: 2)
    XCTAssertEqual(try quick.send(read), locked)
    XCTAssertEqual(names(try quick.send(list)), ["app/key"])
    let other = try ServiceClient.installed(name: pipeName, owner: me)
    other.asks = false
    XCTAssertEqual(try other.send(read), locked)
    XCTAssertEqual(screen.questions, [])
    XCTAssertTrue(service.pending.isEmpty)
    other.asks = true
    XCTAssertEqual(try other.send(read), .values(["made-up"]))
  }

  func testAClosedConnectionEndsItsQuestion() throws {
    try add("app/key")
    try useKey()
    var pipe: VaultWindows.Pipe? = try raw()
    try pipe!.send(Wire.encode(read), seconds: 1)
    XCTAssertTrue(eventually { screen.questions.count == 1 })
    XCTAssertEqual(service.pending.count, 1)
    pipe = nil
    XCTAssertTrue(
      eventually {
        service.pending.isEmpty && host.connections(uid: 1000) == 0 && screen.open == 0 && host.busy == 0
      })
  }

  func testStoppingEndsAQuestion() throws {
    try add("app/key")
    try useKey()
    let pipe = try raw()
    try pipe.send(Wire.encode(read), seconds: 1)
    XCTAssertTrue(eventually { screen.questions.count == 1 })
    let start = Date()
    host.stop()
    XCTAssertLessThan(Date().timeIntervalSince(start), 5)
    XCTAssertEqual(host.busy, 0)
    try self.start()
  }

  func testQuestionsTakeTurns() throws {
    try add("app/key")
    try useKey()
    host.patience = 1
    let first = try raw(), second = try raw()
    try first.send(Wire.encode(read), seconds: 1)
    XCTAssertTrue(eventually { screen.questions.count == 1 })
    try second.send(Wire.encode(read), seconds: 1)
    let reply = try Wire.decode(ServiceMessage.self, from: second.receive(limit: 10_000, seconds: 10))
    XCTAssertEqual(
      reply, .failed("Another question is on the screen. Answer it first", denied: false))
    XCTAssertEqual(screen.questions.count, 1)
    // Lists do not wait for anybody.
    XCTAssertEqual(names(try client().send(list)), ["app/key"])
  }

  // MARK: Setup

  func testSetupMakesAKeyThatWorks() throws {
    try add("app/key")
    approve()
    XCTAssertEqual(try setUp(.securityKey), .done)
    let texts = screen.questions.map(\.text)
    XCTAssertEqual(screen.questions.map(\.ways), [.key, .key, .confirm])
    for text in texts { XCTAssertTrue(text.contains("\\"), "says for which account: \(text)") }
    XCTAssertTrue(texts[0].contains("This is weaker than on a Mac."), texts[0])
    XCTAssertTrue(texts[0].contains("have not been tested"), texts[0])
    XCTAssertTrue(texts.last!.contains("a new security key will approve requests"), texts.last!)
    XCTAssertEqual(try setUp(.show), .waysWithKey(.securityKey, passphrase: false))
    XCTAssertEqual(try client().send(read), .values(["made-up"]))
    XCTAssertEqual(try setUp(.passphrase), .done)
    XCTAssertEqual(try setUp(.removeKey), .done)
    XCTAssertEqual(try setUp(.show), .ways(touchID: false, passphrase: true))
    XCTAssertEqual(try client().send(read), .values(["made-up"]), "with the passphrase")
    guard case .failed = try setUp(.removePassphrase) else { return XCTFail("The last way was removed") }
  }

  func testNothingChangesWithoutTheLastConfirmation() throws {
    // Opens the vault.
    XCTAssertEqual(names(try client().send(list)), [])
    let before = try vault.ways(uid: 1000)
    screen.answer = {
      if $0.ways.contains(.confirm) { throw Denied("Cancelled") }
      return $0.ways.contains(.key) ? .key : .typed(Data("made-up words for tests".utf8))
    }
    for change in [SetupRequest.Change.securityKey, .passphrase] {
      XCTAssertEqual(try setUp(change), .failed("Cancelled", denied: true))
    }
    let after = try vault.ways(uid: 1000)
    XCTAssertTrue(before == after)
    XCTAssertEqual(try vault.keys(uid: 1000).signing, user.signing.publicKey.x963Representation)
  }

  func testANewKeyMustSign() throws {
    approve()
    let other = SoftwareAuthenticator()
    screen.foreign = try other.sign(clientDataHash: SecurityKeyHash.of(Data("something else".utf8)))
    XCTAssertEqual(try setUp(.securityKey), .failed("Approval could not be verified", denied: true))
    XCTAssertEqual(try vault.keys(uid: 1000).signing, user.signing.publicKey.x963Representation)
  }

  func testKeysThatCanBeCopiedAreRefused() throws {
    approve()
    for flags: UInt8 in [0x08, 0x18] {
      screen.key.flags = SoftwareAuthenticator.touched | flags
      guard case .failed(let text, _) = try setUp(.securityKey) else { return XCTFail("Accepted") }
      XCTAssertTrue(text.contains("copied to other devices"), text)
    }
    XCTAssertEqual(screen.clientData, [])
  }

  func testOnlyES256IsAccepted() throws {
    approve()
    var other = screen.key.create()
    // The number of the kind of signature: -8 in place of -7.
    let place = other.count - 77 + 4
    XCTAssertEqual(other[place], 0x26)
    other[place] = 0x27
    screen.made = other
    guard case .failed(let text, _) = try setUp(.securityKey) else { return XCTFail("Accepted") }
    XCTAssertTrue(text.contains("cannot check"), text)
    // Windows itself refuses to make one of another kind.
    for code: UInt32 in [0x8009_0027, 0x8009_0029, 0x8007_0032] {
      let data = Data((0..<4).map { UInt8(truncatingIfNeeded: code >> ($0 * 8)) })
      let text = "\(InstalledScreen.problem(.keyFailed, data))"
      XCTAssertTrue(text.contains("ES256") && text.contains("RS256"), text)
    }
  }

  func testOnlyAPassphraseIsOffered() throws {
    XCTAssertEqual(WindowsComputer(keys: keys) { _ in nil }.securityKeys, [])
    try add("app/key")
    try useKey()
    approve()
    try start(securityKeys: OfferedKeys.all)
    // Not even one that was set up before.
    guard case .failed(let text, _) = try client().send(read) else { return XCTFail("Accepted") }
    XCTAssertTrue(text.contains("no way to approve"), text)
    for change in [SetupRequest.Change.securityKey, .windowsHello] {
      XCTAssertEqual(
        try setUp(change), .failed("On Windows, only a passphrase can approve requests", denied: false))
    }
    XCTAssertEqual(screen.questions, [])
    XCTAssertEqual(try setUp(.passphrase), .done)
    XCTAssertEqual(try setUp(.removeKey), .done)
    XCTAssertEqual(try client().send(read), .values(["made-up"]))
  }

  func testHelloBelongsToTheUsersOwnAccount() throws {
    approve()
    // Another account of this computer. Windows itself made it.
    let guest = me.split(separator: "-").dropLast().joined(separator: "-") + "-501"
    guard case .failed(let text, true) = try setUp(.windowsHello, for: guest) else {
      return XCTFail("Accepted")
    }
    XCTAssertTrue(text.hasPrefix("Another account does this setup"), text)
    XCTAssertEqual(screen.questions, [])
    screen.key = SoftwareAuthenticator(.windowsHello)
    XCTAssertEqual(try setUp(.windowsHello), .done)
    XCTAssertTrue(screen.questions[0].text.contains("is an administrator of this computer"))
    XCTAssertTrue(screen.questions[0].text.contains("This is weaker than on a Mac."))
    XCTAssertEqual(try setUp(.show), .waysWithKey(.windowsHello, passphrase: false))
    // Nobody can be set up who is not a person.
    for user in ["S-1-5-18", "S-1-5-32-544", "S-1-1-0", "nobody", ServiceAccount.sid] {
      XCTAssertEqual(try setUp(.show, for: user), .failed("This computer has no such user", denied: false))
    }
  }

  func testTheFirstSetupMakesTheVault() throws {
    approve()
    let guest = me.split(separator: "-").dropLast().joined(separator: "-") + "-501"
    XCTAssertEqual(try setUp(.show, for: guest), .ways(touchID: false, passphrase: false))
    XCTAssertEqual(
      try setUp(.removePassphrase, for: guest), .failed("Nothing is set up for this user", denied: false))
    XCTAssertEqual(try setUp(.securityKey, for: guest), .done)
    XCTAssertEqual(try setUp(.show, for: guest), .waysWithKey(.securityKey, passphrase: false))
    XCTAssertEqual(names(try client().send(list)), [], "this user's vault is another one")
  }

  func testWithoutAChipThePassphraseLocksTheVault() throws {
    try start(ChipKeys(provider: "No Such Provider"), hasChip: false)
    approve()
    let guest = me.split(separator: "-").dropLast().joined(separator: "-") + "-501"
    guard case .failed(let text, _) = try setUp(.securityKey, for: guest) else { return XCTFail("Accepted") }
    XCTAssertTrue(text.contains("set up a passphrase first"), text)
    XCTAssertEqual(try setUp(.passphrase, for: guest), .done)
    XCTAssertTrue(screen.questions.contains { $0.text.contains("only a backup helps") })
    // A new start knows nothing, so it asks.
    try start(ChipKeys(provider: "No Such Provider"), hasChip: false)
    let asked = screen.questions.count
    XCTAssertEqual(try setUp(.show, for: guest), .ways(touchID: false, passphrase: true))
    XCTAssertTrue(screen.questions[asked].text.contains("Your vault is locked"))
  }

  /// Everything a command does with a vault that only a passphrase opens, also after a restart.
  func testAPassphraseVaultAfterARestart() throws {
    let none = ChipKeys(provider: "No Such Provider")
    // Not the vault of `setUpWithError`, which a chip locks.
    host.stop()
    try FileManager.default.removeItem(at: root.appendingPathComponent("users/1000"))
    try start(none, hasChip: false, securityKeys: [])
    approve()
    XCTAssertEqual(try setUp(.passphrase), .done)
    try add("app/key")
    XCTAssertEqual(try client().send(read), .values(["made-up"]))
    for message in [list, read] {
      try start(none, hasChip: false, securityKeys: [])
      let quick = try ServiceClient.installed(name: pipeName, owner: me, seconds: 2)
      let before = screen.questions.count
      XCTAssertThrowsError(try quick.send(message)) { XCTAssertTrue("\($0)".contains("is locked"), "\($0)") }
      XCTAssertEqual(screen.questions.count, before)
      // Not on this thread, so that a command that never ends does not stop all tests.
      let answer = Answer(), client = try client()
      Thread { answer.set(Result { try client.send(message) }) }.start()
      XCTAssertTrue(eventually { answer.get() != nil }, "\(message) never ended")
      guard let reply = try answer.get()?.get() else { return }
      if message == list {
        XCTAssertEqual(names(reply), ["app/key"])
      } else {
        XCTAssertEqual(reply, .values(["made-up"]))
      }
      XCTAssertTrue(screen.questions[before].text.contains("Your vault is locked"))
    }
  }

  /// Every command looks for alerts at its end, and takes a failure for alerts that cannot be read.
  func testALockedVaultIsNoFailureForWhoeverWantsNoQuestion() throws {
    host.stop()
    try FileManager.default.removeItem(at: root.appendingPathComponent("users/1000"))
    try start(ChipKeys(provider: "No Such Provider"), hasChip: false, securityKeys: [])
    approve()
    XCTAssertEqual(try setUp(.passphrase), .done)
    try add("app/key")
    let alerts = ClientMessage.request(.alerts)
    let quick = try client()
    quick.asks = false
    XCTAssertEqual(try quick.send(alerts), .alerts([], dropped: 0, lost: false, unreadable: false))
    XCTAssertEqual(try client().send(.request(.lock)), .done)
    let before = screen.questions.count
    XCTAssertThrowsError(try quick.send(alerts)) { XCTAssertTrue("\($0)".contains("is locked"), "\($0)") }
    // Without what locks it, which is not for clients here.
    let pipe = try raw()
    try pipe.send(Data([PipeConnection.quiet]) + Wire.encode(alerts), seconds: 1)
    let reply = try pipe.receive(limit: 100_000, seconds: 10)
    XCTAssertEqual(try Wire.decode(ServiceMessage.self, from: reply), .locked([]))
    XCTAssertEqual(screen.questions.count, before)
  }
  private final class Answer: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Result<ServiceMessage, any Error>?
    func set(_ new: Result<ServiceMessage, any Error>) { lock.withLock { value = new } }
    func get() -> Result<ServiceMessage, any Error>? { lock.withLock { value } }
  }

  func testAWrongPassphraseIsAskedAgain() throws {
    try add("app/key")
    approve()
    XCTAssertEqual(try setUp(.passphrase), .done)
    XCTAssertEqual(try setUp(.removeKey), .done)
    let tries = Tries()
    screen.answer = { _ in .typed(Data((tries.next() == 1 ? "short" : "made-up words for tests").utf8)) }
    let asked = screen.questions.count
    XCTAssertEqual(try client().send(read), .values(["made-up"]))
    XCTAssertEqual(screen.questions.count, asked + 2)
    XCTAssertNil(screen.questions[asked].note)
    XCTAssertNotNil(screen.questions[asked + 1].note)
  }
  private final class Tries: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    func next() -> Int {
      lock.withLock {
        count += 1
        return count
      }
    }
  }

  /// Two administrators, or a program that starts a second setup while the person looks at the first.
  func testASecondSetupCannotReplaceTheFirst() throws {
    let first = try VaultWindows.Pipe.connect(pipeName + "Setup", owner: me, seconds: 5)
    try first.send(Wire.encode(SetupRequest(user: me, change: .securityKey)), seconds: 1)
    XCTAssertTrue(eventually { screen.questions.count == 1 })
    XCTAssertEqual(
      try setUp(.passphrase), .failed("Another setup is still open. Finish it first", denied: false))
    XCTAssertEqual(screen.questions.count, 1)
    // The first one goes away, and so does its question.
    first.cancel()
  }

  // MARK: What the screen is sent

  func testATextShowsWhatIsHidden() throws {
    func sent(_ text: String) throws -> String {
      let data = try InstalledScreen.message(Question(text: text, ways: .key, seconds: 60))
      XCTAssertEqual([UInt8](data.prefix(4)), [1, 1, 60, 0])
      let count = Int(data[4]) | Int(data[5]) << 8
      let units = (0..<count).map { UInt16(data[6 + 2 * $0]) | UInt16(data[7 + 2 * $0]) << 8 }
      return String(decoding: units, as: UTF16.self)
    }
    XCTAssertEqual(try sent("Use app/key?\nNow"), "Use app/key?\r\nNow")
    XCTAssertEqual(
      try sent("a\u{202e}b\u{0}c\u{200b}d\re\tf"), "a\u{fffd}b\u{fffd}c\u{fffd}d\u{fffd}e\u{fffd}f")
    XCTAssertThrowsError(try sent(String(repeating: "a", count: 40_000)))
  }

  func testAnswersOfTheScreen() {
    func text(_ kind: InstalledScreen.Kind) -> String { "\(InstalledScreen.problem(kind, Data()))" }
    XCTAssertTrue(text(.remote).contains("not over Remote Desktop"))
    XCTAssertTrue(text(.locked).contains("locked"))
    XCTAssertTrue(text(.switchedAway).contains("another screen"))
    XCTAssertTrue(InstalledScreen.problem(.timeIsUp, Data()) is Denied)
  }
}
