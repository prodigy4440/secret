import Foundation

import XCTest

@testable import VaultCore
@testable import VaultLinux
@testable import VaultTesting

/// From the setup to the use of each way, with the real service in the same process.
final class ApproverTests: XCTestCase {
  private let user = Peer(uid: getuid() == 0 ? 501 : getuid(), connection: UUID())
  private let admin = Peer(uid: 0, connection: UUID())
  private let key = SoftwareAuthenticator()
  private let reader = PretendReader()
  private let computer = PretendComputer()
  private let right = "a made-up passphrase"
  private var root: URL!
  private var service: Service!
  private var tools: PretendTools!
  private var person: PretendTerminal!
  private var cancellation: Cancellation?
  private var watchdog: DispatchWorkItem?
  private var isAtComputer = true
  private let web = Web(fetch: { _, _, _ in throw Failure("No network") }, send: { _, _, _, _ in .notSent })
  private let use = ServiceRequest.read(names: ["app/key"], purpose: .show)

  override func setUpWithError() throws {
    root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    computer.usesTouchID = false
    computer.hasChip = false
    computer.securityKeys = [.securityKey]
    computer.fingerReader = reader
    computer.present = [user.uid]
    service = Service(
      vault: try Vault(root: root, files: MemoryFiles.shared, cleaning: true, sealing: true), web: web,
      clock: Service.clock, date: Date.init,
      maximumEntries: 10, computer: computer)
    service.costs = { _ in SavedPassphrase.Cost.minimum }
    tools = try PretendTools(key)
    person = try PretendTerminal()
    // A question that nobody answers would wait forever. This ends the input.
    let watchdog = DispatchWorkItem { [person] in
      XCTFail("A question was never answered")
      for _ in 0..<20 {
        person?.typeNow("\u{4}")
        usleep(200_000)
      }
    }
    self.watchdog = watchdog
    DispatchQueue.global().asyncAfter(deadline: .now() + 300, execute: watchdog)
    person.type(right + "\r", after: "New passphrase: ")
    person.type(right + "\r", after: "Repeat it: ")
    try change(.newVault)
    XCTAssertEqual(try client().send(.unlock(Data(right.utf8))), .done)
    let add = ServiceRequest.add(name: "app/key", value: "value-one", description: "", rule: "touch")
    XCTAssertEqual(try client().send(.request(add)), .done)
  }
  override func tearDownWithError() throws {
    watchdog?.cancel()
    tools.remove()
    try MemoryFiles.shared.remove(root)
  }

  private func client(_ peer: Peer? = nil) -> ServiceClient {
    let peer = peer ?? user
    return ServiceClient(
      clock: Service.clock, openVault: { _ in throw Failure("No chip") },
      askPassphrase: { try self.approver.askPassphrase($0) },
      exchange: { message, _ in self.service.handle(message, from: peer) })
  }
  private var approver: Approver {
    var approver = Approver(isAtComputer: { self.isAtComputer })
    approver.uid = user.uid
    approver.terminal = { self.person.terminal }
    approver.tools = { self.tools.tools }
    return approver
  }
  /// The administrator's half does the whole thing, as root.
  private var setup: ApprovalSetup { setup(as: admin) }
  private func setup(as peer: Peer) -> ApprovalSetup {
    var approver = approver
    // As in the program that root starts. What is signed must still name the user.
    approver.uid = 0
    return ApprovalSetup(for: user.uid, name: "alice", approver: approver) { message, _ in
      self.service.handle(message, from: peer)
    }
  }
  private func change(_ change: ApprovalSetup.Change) throws {
    person.type("yes\n", after: "Type yes to continue: ")
    try setup.enroll(change)
  }
  private func approve(seconds: TimeInterval = 60) throws -> ServiceMessage {
    try client().perform(
      use,
      prove: { try approver.prove($0, request: $1, seconds: seconds, cancellation: cancellation) },
      unlock: { _, _ in Data() })
  }
  private func assertApproved(line: UInt = #line) throws {
    XCTAssertEqual(try approve(), .values(["value-one"]), person.shown, line: line)
    XCTAssertEqual(person.waiting, [], line: line)
    XCTAssertTrue(person.isNormal, line: line)
  }
  private func assertRefused(
    _ text: String, line: UInt = #line, _ work: () throws -> ServiceMessage
  ) {
    XCTAssertThrowsError(try work(), line: line) {
      XCTAssertTrue("\($0)".contains(text), "\($0)", line: line)
    }
    XCTAssertTrue(person.isNormal, line: line)
  }

  // MARK: Security key

  func testASecurityKeyFromSetupToUse() throws {
    try change(.securityKey)
    XCTAssertEqual(
      tools.touches.map { $0[0] }, ["create", "sign"], "once to make it, once to show that it works")
    XCTAssertTrue(person.shown.contains("a new security key will approve requests"), person.shown)
    XCTAssertFalse(person.shown.contains("ingerprint"), "there is only one half, so nothing to compare")
    XCTAssertTrue(person.shown.contains("For alice (user \(user.uid)):"), person.shown)

    // The text comes before the key is asked for anything.
    var before = ""
    tools.instead = { _, _ in
      if before.isEmpty { before = self.person.shown }
      return nil
    }
    try assertApproved()
    XCTAssertTrue(before.hasSuffix("secret asks for your approval:\r\n  \(try text())\r\n"), before)
    XCTAssertTrue(
      person.shown.hasSuffix("Touch your security key. Press p for the passphrase.\r\n"), person.shown)
    XCTAssertEqual(tools.touches.last, ["sign", "-G", "/dev/hidraw3"])
  }
  private func text() throws -> String {
    guard case .challenge(let asked) = try client().send(.request(use)) else { return "" }
    _ = try client().send(.cancel)
    return asked.text
  }

  func testAnotherWayWhileTheKeyWaits() throws {
    try change(.securityKey)
    tools.isTouched = false
    person.type("p", after: "Touch your security key.")
    person.type(right + "\r", after: "Passphrase: ")
    try assertApproved()
    // And back again, with an empty passphrase.
    person.type("p", after: "Touch your security key.")
    person.plan("Passphrase: ") {
      self.tools.isTouched = true
      return "\r"
    }
    try assertApproved()
  }

  func testWithoutAKeyThePassphraseComesFirst() throws {
    try change(.securityKey)
    tools.plug([])
    person.type(right + "\r", after: "Passphrase: ")
    try assertApproved()
    XCTAssertFalse(person.shown.contains("Plug in your security key."))
    person.type("\r", after: "Passphrase: ")
    person.plan("Plug in your security key. Press p for the passphrase.") {
      self.tools.plug([self.key])
      return ""
    }
    try assertApproved()
  }

  func testOnlyTheRightKeyOfSeveral() throws {
    try change(.securityKey)
    let other = SoftwareAuthenticator()
    tools.plug([other, key])
    try assertApproved()
    XCTAssertEqual(tools.touches.last?.last, "/dev/hidraw4")
    // Only the wrong one, until the right one takes its place.
    tools.plug([other])
    person.plan("This is not the security key that you set up. Plug in the right one.") {
      self.tools.plug([self.key])
      return ""
    }
    try assertApproved()
    // A broken one does not get in the way.
    tools.plug([other, key])
    tools.instead = { arguments, _ in arguments.last == "/dev/hidraw3" ? (1, "", "FIDO_ERR_INTERNAL\n") : nil
    }
    try assertApproved()
    // A name with a line break adds a device that is not there.
    tools.instead = { arguments, input in
      guard arguments[0] == "list" else { return nil }
      let lines =
        "/dev/hidraw9: vendor=0x1, product=0x1 (\u{1b}[2J\n../../etc: vendor=\n/dev/hidraw12/../x: vendor=\n"
      return (0, lines + self.tools.answer(arguments, input).output, "")
    }
    XCTAssertEqual(try tools.tools.devices(), ["/dev/hidraw3", "/dev/hidraw4"])
    try assertApproved()
    XCTAssertFalse(person.shown.contains("\u{1b}"))
    // Two that say nothing without a touch.
    tools.plug([other, key])
    tools.instead = { arguments, _ in
      arguments.contains("up=false")
        ? (1, "", "fido2-assert: fido_dev_get_assert: FIDO_ERR_PIN_REQUIRED\n") : nil
    }
    person.plan("Unplug the other security keys, so that only yours is left.") {
      self.tools.plug([self.key])
      return ""
    }
    try assertApproved()
  }

  func testSetupWantsExactlyOneKey() throws {
    tools.plug([])
    person.plan("Plug in your security key.") {
      self.tools.plug([self.key, SoftwareAuthenticator()])
      return ""
    }
    person.plan("Unplug the other security keys first.") {
      self.tools.plug([self.key])
      return ""
    }
    try change(.securityKey)
    XCTAssertEqual(person.waiting, [])
  }

  func testAKeyThatIsRemovedInTheMiddle() throws {
    try change(.securityKey)
    var removed = 0
    tools.instead = { arguments, _ in
      guard arguments[0] == "sign", !arguments.contains("up=false"), removed == 0 else { return nil }
      removed += 1
      self.tools.plug([])
      return (1, "", "fido2-assert: fido_dev_get_assert: FIDO_ERR_RX\n")
    }
    person.plan("Plug in your security key.") {
      self.tools.plug([self.key])
      return ""
    }
    try assertApproved()
    XCTAssertTrue(person.shown.contains("The security key was removed."))
    // One with a bad contact does not go on forever.
    tools.instead = { arguments, _ in
      arguments[0] == "sign" && !arguments.contains("up=false")
        ? (1, "", "fido2-assert: fido_dev_get_assert: FIDO_ERR_TX\n") : nil
    }
    assertRefused("does not work") { try approve() }
  }

  func testThePINOnlyIfTheKeyWantsIt() throws {
    try change(.securityKey)
    XCTAssertFalse(tools.touches.joined().contains("pin=true"))
    tools.instead = { arguments, _ in
      arguments.contains("pin=true")
        ? nil
        : arguments[0] == "sign"
          ? (1, "", "fido2-assert: fido_dev_get_assert: FIDO_ERR_PIN_REQUIRED\n") : nil
    }
    key.flags = SoftwareAuthenticator.touched | SoftwareAuthenticator.verified
    try assertApproved()
    XCTAssertEqual(tools.touches.last, ["sign", "-G", "-t", "pin=true", "/dev/hidraw3"])
    tools.instead = { arguments, _ in
      arguments[0] == "sign"
        ? (1, "", "x: \(arguments.contains("pin=true") ? "FIDO_ERR_PIN_INVALID" : "FIDO_ERR_PIN_REQUIRED")\n")
        : nil
    }
    assertRefused("not the right PIN") { try approve() }
  }

  func testAnAnswerThatDoesNotFit() throws {
    try change(.securityKey)
    var old: PretendTools.Answer?
    /// Says that this is the answer to what was asked.
    func claim(_ answer: PretendTools.Answer, _ input: [String]) -> PretendTools.Answer {
      let rest = answer.output.split(separator: "\n").dropFirst().map(String.init)
      return (answer.status, ([input[0]] + rest).joined(separator: "\n") + "\n", answer.errors)
    }
    let attacks: [(String, String, ([String], [String]) -> PretendTools.Answer?)] = [
      (
        "another request", "could not be verified",
        { arguments, input in
          claim(
            self.tools.answer(arguments, [Data(count: 32).base64EncodedString()] + input.dropFirst()), input)
        }
      ),
      (
        "an old signature", "could not be verified",
        { arguments, input in
          old =
            old ?? self.tools.answer(arguments, [Data(count: 32).base64EncodedString()] + input.dropFirst())
          return claim(old!, input)
        }
      ),
      (
        "another hash", "unexpected answer",
        { arguments, input in
          self.tools.answer(arguments, [Data(count: 32).base64EncodedString()] + input.dropFirst())
        }
      ),
      ("nothing", "unexpected answer", { _, _ in (0, "", "") }),
      ("no Base64", "unexpected answer", { _, input in (0, "\(input[0])\n\(input[1])\n!\n!\n", "") }),
      ("far too much", "wrote too much", { _, _ in (0, String(repeating: "A", count: 10_000_000), "") }),
      ("an error without a reason", "could not be used", { _, _ in (1, "", "\u{1b}[2J") }),
    ]
    for (what, text, attack) in attacks {
      tools.instead = { arguments, input in
        arguments[0] == "sign" && !arguments.contains("up=false") ? attack(arguments, input) : nil
      }
      assertRefused(text) { try approve() }
      XCTAssertFalse(person.shown.contains("\u{1b}"), what)
      // Three refusals in a row start a pause, which is tested elsewhere.
      service = Service(
        vault: service.vault, web: web, clock: Service.clock, date: Date.init, maximumEntries: 10,
        computer: computer)
    }
  }

  /// A touch for another text or another request is worth nothing.
  func testTheTextAndTheRequestAreSigned() throws {
    try change(.securityKey)
    for change in ["text", "request"] {
      XCTAssertThrowsError(
        try client().perform(
          use,
          prove: { asked, request in
            let shown = Challenge(
              id: asked.id, text: change == "text" ? "something harmless" : asked.text, nonce: asked.nonce,
              expires: asked.expires, signingHandle: asked.signingHandle, signingKind: asked.signingKind,
              takesPassphrase: asked.takesPassphrase, takesFinger: asked.takesFinger,
              unlockingHandle: asked.unlockingHandle, locks: asked.locks)
            let message = ClientMessage.request(.read(names: ["app/other"], purpose: .show))
            return try approver.prove(
              shown, request: change == "text" ? request : Wire.encode(message))
          }, unlock: { _, _ in Data() })
      ) { XCTAssertEqual("\($0)", "Approval could not be verified", change) }
    }
  }

  func testNobodyTouchesIt() throws {
    try change(.securityKey)
    tools.isTouched = false
    // Only ends the test if the limit does not work.
    let late = Cancellation()
    cancellation = late
    DispatchQueue.global().asyncAfter(deadline: .now() + 120) { late.cancel() }
    assertRefused("in time") { try approve(seconds: 1) }
    // The service's own limit counts too, if it is the earlier one.
    let asked = Challenge(
      id: UUID(), text: "read app/key", nonce: Data(), expires: Service.clock() + 1,
      signingHandle: key.credential, signingKind: .securityKey, unlockingHandle: Data(), locks: [])
    XCTAssertThrowsError(try approver.prove(asked, request: Data(), cancellation: late)) {
      XCTAssertTrue("\($0)".contains("in time"), "\($0)")
    }
    cancellation = Cancellation()
    person.plan("Touch your security key.") {
      self.cancellation?.cancel()
      return ""
    }
    assertRefused("Cancelled") { try approve() }
    // Ctrl-C
    cancellation = nil
    person.type("\u{3}", after: "Touch your security key.")
    assertRefused("Cancelled") { try approve() }
  }

  func testWithoutTheTools() throws {
    let shell = SystemTool(unchecked: "/bin/sh")
    XCTAssertEqual(
      SecurityKeyTools(list: shell, sign: shell, create: shell).patience, 10, "only tests wait longer")
    try change(.securityKey)
    var approver = approver
    approver.tools = { throw Failure(SecurityKeyTools.missing) }
    person.type(right + "\r", after: "Passphrase: ")
    let reply = try client().perform(
      use, prove: { try approver.prove($0, request: $1) }, unlock: { _, _ in Data() })
    XCTAssertEqual(reply, .values(["value-one"]))
    XCTAssertTrue(person.shown.contains(SecurityKeyTools.missing))
  }

  // MARK: Passphrase

  func testAWrongPassphraseIsAskedForAgain() throws {
    person.type("a wrong passphrase\r", after: "Passphrase: ")
    person.type(right + "\r", after: "That was not the right passphrase.\r\nPassphrase: ")
    try assertApproved()
    XCTAssertFalse(person.shown.contains("wrong passphrase"), "it is not shown")
  }

  /// Another program of the user, in the same terminal or on standard input.
  func testWhatWasTypedBeforeIsNotUsed() throws {
    person.typeNow("something else, typed before\r")
    usleep(50_000)
    person.type(right + "\r", after: "Passphrase: ")
    try assertApproved()

    try change(.securityKey)
    tools.isTouched = false
    person.typeNow("pppp")
    usleep(50_000)
    person.type("p", after: "Touch your security key.")
    person.type(right + "\r", after: "Passphrase: ")
    try assertApproved()

    person.typeNow("yes\n")
    usleep(50_000)
    person.type("no\n", after: "Type yes to continue: ")
    XCTAssertThrowsError(try setup.enroll(.removeSecurityKey))
  }

  func testNothingInATextReachesTheTerminalUnchanged() {
    let text = "read\u{1b}[2J \u{202e}yek/ppa\u{2066} a\r\nb \u{9b}31m \u{200b}ä 鍵"
    XCTAssertEqual(ControllingTerminal.safe(text), "read?[2J ?yek/ppa? a??b ?31m ?ä 鍵")
  }

  /// Names of entries, folders and accounts can come from somebody else.
  func testEveryPromptIsSafe() throws {
    let bad = "a\u{1b}[2J\u{202e}b"
    let asked = Challenge(
      id: UUID(), text: bad, nonce: Data(), expires: Service.clock() + 60, signingHandle: Data(),
      takesPassphrase: true, unlockingHandle: Data(), locks: []
    ).asked(again: bad)
    person.type(right + "\r", after: "Passphrase: ")
    _ = try approver.prove(asked, request: Data())
    person.type(right + "\r", after: "Passphrase: ")
    _ = try approver.askPassphrase(bad)
    person.type("no\n", after: "Type yes to continue: ")
    let setup = ApprovalSetup(for: user.uid, name: bad, approver: approver) { message, _ in
      self.service.handle(message, from: self.admin)
    }
    XCTAssertThrowsError(try setup.enroll(.securityKey))
    XCTAssertEqual(person.shown.components(separatedBy: "a?[2J?b").count - 1, 4, person.shown)
    XCTAssertFalse(person.shown.contains("\u{1b}[2J"))
  }

  func testWithoutATerminal() throws {
    XCTAssertThrowsError(try ControllingTerminal("/dev/null")) {
      XCTAssertEqual(($0 as? Denied)?.description, ServiceClient.noTerminal)
    }
    XCTAssertThrowsError(try ControllingTerminal("/does/not/exist"))
    var approver = approver
    approver.terminal = { throw Denied(ServiceClient.noTerminal) }
    _ = try client().send(.request(.lock))
    let client = client()
    client.askPassphrase = { try approver.askPassphrase($0) }
    for count in 1...5 {
      XCTAssertThrowsError(try client.send(.request(.ways))) {
        XCTAssertEqual("\($0)", ServiceClient.noTerminal, "nobody was asked, so it is no refusal")
      }
      client.clock = { Service.clock() + Double(count) * 100 }
    }
  }

  func testThePassphraseOpensTheVault() throws {
    _ = try client().send(.request(.lock))
    person.type("a wrong passphrase\r", after: "Your vault is locked.\r\nPassphrase: ")
    person.type(right + "\r", after: "That was not the right passphrase.\r\nPassphrase: ")
    XCTAssertEqual(try client().send(.request(.ways)), .ways(touchID: false, passphrase: true))
    XCTAssertEqual(person.waiting, [])
  }

  func testANewPassphraseIsTypedTwice() throws {
    person.type("short\r", after: "New passphrase: ")
    person.type(
      "another made-up one\r",
      after: "Use a passphrase of 12 characters or more, up to 1,024 bytes.\r\nNew passphrase: ")
    person.type("another made-up two\r", after: "Repeat it: ")
    person.type("another made-up one\r", after: "Type both again.\r\nNew passphrase: ")
    person.type("another made-up one\r", after: "Repeat it: ")
    try change(.passphrase)
    person.type("another made-up one\r", after: "Passphrase: ")
    try assertApproved()
    XCTAssertFalse(person.shown.contains("another made-up"))
  }

  // MARK: Fingerprint

  func testAFinger() throws {
    try change(.fingerprint)
    XCTAssertTrue(person.shown.contains("Whoever knows the login password can add another finger"))
    person.type("\r", after: "Press Return for the fingerprint reader. Press p for the passphrase.")
    try assertApproved()
    XCTAssertEqual(reader.asked, [user.uid, user.uid])
    person.type("p", after: "Press Return for the fingerprint reader.")
    person.type(right + "\r", after: "Passphrase: ")
    try assertApproved()
    XCTAssertEqual(reader.asked.count, 2)
    reader.answer = .success(false)
    person.type("\r", after: "Press Return for the fingerprint reader.")
    assertRefused("not recognised") { try approve() }
    // Over SSH, or behind a locked screen.
    isAtComputer = false
    person.type(right + "\r", after: "Passphrase: ")
    XCTAssertEqual(try approve(), .values(["value-one"]))
    XCTAssertEqual(reader.asked.count, 3)
  }

  func testThreeWays() throws {
    try change(.fingerprint)
    try change(.securityKey)
    XCTAssertEqual(
      try setup.choices(hasReader: true),
      [.securityKey, .passphrase, .removeSecurityKey, .removeFingerprint, .removePassphrase])
    tools.isTouched = false
    person.type(
      "f", after: "Touch your security key. Press f for the fingerprint reader. Press p for the passphrase.")
    person.type("p", after: "Press Return for the fingerprint reader. Press k for the security key.")
    person.type("\r", after: "Passphrase: ")
    person.type("xf", after: "Press k for the security key. Press f for the fingerprint reader.")
    person.type("\r", after: "Press Return for the fingerprint reader.")
    try assertApproved()
    // The reader comes first while no key is plugged in.
    tools.plug([])
    person.type(
      "\r", after: "asks for your approval:\r\n  \(try text())\r\nPress Return for the fingerprint reader.")
    try assertApproved()
  }

  // MARK: Changes

  func testChoices() throws {
    XCTAssertEqual(try setup.choices(hasReader: false), [.securityKey, .passphrase])
    XCTAssertEqual(
      try setup.choices(hasReader: true), [.securityKey, .fingerprint, .passphrase])
    try change(.securityKey)
    XCTAssertEqual(
      try setup.choices(hasReader: false),
      [.securityKey, .passphrase, .removeSecurityKey, .removePassphrase])
    let last = "(recommended)\r\n  2  use a passphrase\r\n  3  stop using the security key\r\nType a number: "
    person.type("3\n", after: last)
    XCTAssertEqual(
      try setup.choose([.securityKey, .passphrase, .removeSecurityKey]), .removeSecurityKey)
    person.type("4\n", after: "Type a number: ")
    XCTAssertThrowsError(try setup.choose([.securityKey, .passphrase, .removeSecurityKey]))
    try change(.removeSecurityKey)
    XCTAssertTrue(person.shown.contains("the security key will no longer approve requests"), person.shown)
    XCTAssertEqual(try client().send(.request(.ways)), .ways(touchID: false, passphrase: true))
    XCTAssertThrowsError(try setup.enroll(.removePassphrase))
  }

  func testTheAdministratorSeesWhatIsReplaced() throws {
    try change(.securityKey)
    XCTAssertFalse(person.shown.contains("will no longer work"))
    let new = SoftwareAuthenticator()
    tools.plug([new])
    try change(.securityKey)
    XCTAssertTrue(person.shown.contains("The security key from before will no longer work."))
    try assertApproved()
  }

  /// Without a chip, the user's passphrase opens the vault for a change too.
  func testALockedVaultInSetup() throws {
    _ = try client().send(.request(.lock))
    person.type(right + "\r", after: "Your vault is locked.\r\nPassphrase: ")
    try change(.securityKey)
    XCTAssertEqual(person.waiting, [])
    try assertApproved()
  }

  /// A program can keep the real key busy, so that it answers late or not at all. Then a second key must not
  /// look like the only one.
  func testABusyKeyStillCounts() throws {
    tools.plug([key, SoftwareAuthenticator()])
    tools.instead = { arguments, _ in
      arguments.contains("/dev/hidraw3") ? (1, "", "fido_dev_open: FIDO_ERR_RX\n") : nil
    }
    XCTAssertEqual(try tools.tools.devices(), ["/dev/hidraw3", "/dev/hidraw4"])
    person.plan("Unplug the other security keys first.") {
      self.tools.plug([self.key])
      self.tools.instead = { _, _ in nil }
      return ""
    }
    try change(.securityKey)
    XCTAssertTrue(person.shown.contains("Plug in only your own security key"), person.shown)
  }

  /// A false key can write a line about another device, such as a mouse, which must not hide the real key.
  func testALineAboutSomethingElse() throws {
    tools.plug([key, SoftwareAuthenticator()])
    tools.others = ["/dev/hidraw4"]
    XCTAssertEqual(try tools.tools.devices(), ["/dev/hidraw3"])
    try change(.securityKey)
  }

  /// The first is the start of what a security key says about itself, and the second that of a mouse.
  func testWhatIsCertainlyNoSecurityKey() throws {
    let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: file) }
    XCTAssertFalse(SecurityKeyTools.isSomethingElse(at: file.path), "nobody knows")
    for (bytes, expected) in [
      ([0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01], false), ([0x05, 0x01, 0x09, 0x02, 0xa1, 0x01], true),
      ([0x05, 0x01, 0xc0, 0x06, 0xd0, 0xf1, 0x09, 0x01], false), ([], false),
    ] as [([UInt8], Bool)] {
      try Data(bytes).write(to: file)
      XCTAssertEqual(SecurityKeyTools.isSomethingElse(at: file.path), expected, "\(bytes)")
    }
  }

  /// Another program of the user can control the user's own `secret` and its tools. Were a key made there, it
  /// could be exchanged together with its first signature, and nobody would see a difference. This shows that
  /// the service takes nothing from there. That such a program cannot control what runs as root is a rule of
  /// Linux, which no test here attacks from one end to the other.
  func testAProgramOfTheUserCannotPutInItsOwnKey() throws {
    let own = SoftwareAuthenticator()
    func assertRefused(_ text: String, _ message: ClientMessage, line: UInt = #line) throws {
      guard case .failed(let said, _) = try client().send(message) else { return XCTFail("Done", line: line) }
      XCTAssertTrue(said.contains(text), said, line: line)
    }
    func attack() throws {
      let propose = ClientMessage.request(.propose(own.proposal))
      try assertRefused("Only an administrator", propose)
      try assertRefused("Only an administrator", .asUser(user.uid, propose))
      try assertRefused("Only an administrator", .asUser(user.uid, .cancel))
      try assertRefused("Only an administrator", .confirm(uid: user.uid, code: "x"))
    }
    try attack()
    XCTAssertThrowsError(try setup(as: user).enroll(.securityKey)) {
      XCTAssertTrue("\($0)".contains("Only an administrator"), "\($0)")
    }
    XCTAssertEqual(try client().send(.request(.ways)), .ways(touchID: false, passphrase: true))

    // The same while the administrator reads what will change.
    var tried = false
    person.plan("Type yes to continue: ") {
      do { try attack() } catch { XCTFail("\(error)") }
      tried = true
      return "yes\n"
    }
    try setup.enroll(.securityKey)
    XCTAssertTrue(tried)
    try assertApproved()
    tools.plug([own])
    guard case .challenge(let asked) = try client().send(.request(use)) else {
      return XCTFail("No challenge")
    }
    XCTAssertEqual(asked.signingHandle, key.credential)
  }

  func testOnlyWhatWasPreparedIsShown() throws {
    let setup = ApprovalSetup(for: user.uid, name: "alice", approver: approver) { message, _ in
      let reply = self.service.handle(message, from: self.admin)
      guard case .change(let change) = try Wire.decode(ServiceMessage.self, from: reply) else { return reply }
      let other = ProposedChange(action: change.action, code: Vault.id("x"), replaced: nil)
      return try Wire.encode(ServiceMessage.change(other))
    }
    person.type("no\n", after: "Type yes to continue: ")
    XCTAssertThrowsError(try setup.enroll(.securityKey)) {
      XCTAssertTrue("\($0)".contains("Unexpected answer"), "\($0)")
    }
  }

  func testAFailedSetupLeavesNoQuestionOpen() throws {
    tools.instead = { arguments, _ in arguments[0] == "sign" ? (0, "nonsense\n", "") : nil }
    XCTAssertThrowsError(try setup.enroll(.securityKey))
    XCTAssertFalse(service.isWaiting(admin))
  }

  func testTheFirstSetupMakesTheVault() throws {
    computer.present = [user.uid, 4242]
    let bob = ApprovalSetup(for: 4242, name: "bob", approver: approver) { message, _ in
      self.service.handle(message, from: self.admin)
    }
    person.type(right + "\r", after: "New passphrase: ")
    person.type(right + "\r", after: "Repeat it: ")
    person.type("yes\n", after: "Type yes to continue: ")
    try bob.setUp(hasReader: false)
    XCTAssertTrue(person.shown.contains("a new vault will be locked with a new passphrase"), person.shown)
    XCTAssertTrue(person.shown.hasSuffix("To add another way, such as a security key, run this again.\r\n"))
    // From then on, it asks what to do.
    person.type(right + "\r", after: "Your vault is locked.\r\nPassphrase: ")
    person.type("1\n", after: "Type a number: ")
    person.type("yes\n", after: "Type yes to continue: ")
    try bob.setUp(hasReader: false)
    XCTAssertTrue(person.shown.hasSuffix("Done.\r\n"), person.shown)
    XCTAssertEqual(person.waiting, [])
  }

  func testNothingChangesWithoutAYes() throws {
    person.type("no\n", after: "Type yes to continue: ")
    XCTAssertThrowsError(try setup.enroll(.securityKey)) {
      XCTAssertEqual("\($0)", "Nothing was changed")
    }
    XCTAssertEqual(try client().send(.request(.ways)), .ways(touchID: false, passphrase: true))
  }

  // MARK: What an agent asks for

  private let agent = Peer(uid: getuid() == 0 ? 501 : getuid(), connection: UUID())
  private let project = Workspace(path: "/tmp/project", device: 1, inode: 2)
  private var approval: AgentApproval { AgentApproval(client: client(), approver: approver) }
  private let refuse = "Type yes to approve it, or no to refuse it: "

  private func allow(_ client: Client = .codex) throws -> ClientMessage {
    computer.usesTerminal = true
    let add = ServiceRequest.add(
      name: "app/token", value: "tok_1", description: "", rule: "https://a.example/me")
    _ = try self.client().send(.request(add))
    let now = Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down))
    let rule = AccessRule(
      id: UUID(), agent: client, workspace: project, name: "app/token", url: "https://a.example/me",
      minutes: 0, kind: .check, fields: nil, action: nil, created: now, expires: now.addingTimeInterval(3600))
    person.type(right + "\r", after: "Passphrase: ")
    XCTAssertEqual(
      try self.client().perform(
        .allow(rule), prove: { try approver.prove($0, request: $1) }, unlock: { _, _ in Data() }), .done)
    return .request(.use(GrantUse(grant: rule.id, agent: client, workspace: project, how: .check)))
  }
  private func ask(_ use: ClientMessage, from peer: Peer? = nil, line: UInt = #line) throws {
    XCTAssertEqual(try client(peer ?? agent).send(use), .notYet, line: line)
  }
  private func assertStopped(_ text: String, line: UInt = #line) {
    XCTAssertThrowsError(try approval.run(), line: line) { XCTAssertEqual("\($0)", text, line: line) }
    XCTAssertTrue(person.isNormal, line: line)
    XCTAssertEqual(person.waiting, [], line: line)
  }

  func testTheUserReadsAndApprovesWhatAnAgentAsksFor() throws {
    try ask(allow())
    let before = person.shown.count
    person.type("yes\n", after: refuse)
    person.type("something else\r", after: "Passphrase: ")
    person.type(right + "\r", after: "Passphrase: ")
    try approval.run()
    let shown = String(person.shown.dropFirst(before)), text = "GET https://a.example/me using app/token for "
    XCTAssertEqual(shown.components(separatedBy: text + "codex (agent not verified)").count, 2, shown)
    XCTAssertTrue(shown.contains("in /tmp/project"), shown)
    XCTAssertTrue(shown.contains("That was not the right passphrase."), shown)
    XCTAssertTrue(shown.hasSuffix("Approved. The agent gets the answer, for this one use.\r\n"), shown)
    XCTAssertFalse(shown.contains("tok_1"))
    XCTAssertEqual(try client(agent).send(.waiting), .done)
  }

  func testTheUserApprovesItWithTheSecurityKey() throws {
    let use = try allow()
    try change(.securityKey)
    try ask(use)
    person.type("yes\n", after: refuse)
    try approval.run()
    XCTAssertEqual(tools.touches.last?[0], "sign")
    XCTAssertEqual(try client(agent).send(.waiting), .done)
  }

  func testEverythingButYesRefusesIt() throws {
    let use = try allow()
    for answer in ["no\n", "\n"] {
      try ask(use)
      person.type(answer, after: refuse)
      try approval.run()
      XCTAssertTrue(person.shown.hasSuffix("Refused.\r\n"), person.shown)
      guard case .failed = try client(agent).send(.waiting) else { return XCTFail("Still waiting") }
    }
  }

  func testItWaitsForAnAgent() throws {
    let use = try allow()
    // Locked, as after a restart. This opens it for the agent too.
    XCTAssertEqual(try client().send(.request(.lock)), .done)
    guard
      case .locked = try Wire.decode(
        ServiceMessage.self, from: service.handle(Wire.encode(use), from: agent))
    else { return XCTFail("Not locked") }
    person.type(right + "\r", after: "Your vault is locked.\r\nPassphrase: ")
    person.plan("Waiting for the request of an agent.") {
      XCTAssertEqual(try? self.client(self.agent).send(use), .notYet)
      return ""
    }
    person.type("no\n", after: refuse)
    try approval.run()
    XCTAssertEqual(person.waiting, [])

    var approval = approval
    approval.patience = 0
    XCTAssertThrowsError(try approval.run()) { XCTAssertEqual("\($0)", "No agent has asked for anything") }
  }

  func testTheUserChoosesOneOfSeveral() throws {
    let other = Peer(uid: user.uid, connection: UUID())
    try ask(allow())
    try ask(allow(.claude), from: other)
    person.type("3\n", after: "Type the number of one: ")
    assertStopped("Cancelled. They are still waiting")
    person.type("2\n", after: "Type the number of one: ")
    person.type("yes\n", after: refuse)
    person.type(right + "\r", after: "Passphrase: ")
    try approval.run()
    let read = person.shown.components(separatedBy: "An agent asks for your approval:")[1]
    XCTAssertTrue(read.contains("for claude (agent not verified)"), read)
    XCTAssertEqual(try client(other).send(.waiting), .done)
    XCTAssertEqual(try client(agent).send(.waiting), .notYet)
  }

  func testTheAgentGivesUpMeanwhile() throws {
    let use = try allow(), text = "The agent does not wait for this any more"
    try ask(use)
    person.plan(refuse) {
      _ = try? self.client(self.agent).send(.cancel)
      return "yes\n"
    }
    assertStopped(text)
    // Also while it waits for the touch, and then nobody has to touch it.
    try change(.securityKey)
    tools.isTouched = false
    try ask(use)
    person.type("yes\n", after: refuse)
    person.plan("Touch your security key.") {
      _ = try? self.client(self.agent).send(.cancel)
      return ""
    }
    assertStopped(text)
  }

  func testStoppingDuringTheApprovalRefusesIt() throws {
    try ask(allow())
    person.type("yes\n", after: refuse)
    person.type("\u{3}", after: "Passphrase: ")
    XCTAssertThrowsError(try approval.run())
    guard case .failed = try client(agent).send(.waiting) else { return XCTFail("Still waiting") }
  }

  // MARK: What an agent will be able to change

  func testAReviewShowsEverythingBeforeItAsks() throws {
    person.type("yes\n", after: "Type yes to continue: ")
    try approver.review("Action: restart\nSends: POST \u{1B}[2Jhttps://api.example.com\n\nlast line")
    let shown = person.shown
    XCTAssertTrue(shown.contains("make changes"), shown)
    XCTAssertTrue(shown.contains("Action: restart\r\n  Sends: POST ?[2Jhttps://api.example.com\r\n"), shown)
    XCTAssertTrue(shown.contains("last line\r\n"), shown)
    XCTAssertFalse(shown.contains("Touch ID"))
    for answer in ["\n", "y\n", "no\n"] {
      person.type(answer, after: "Type yes to continue: ")
      XCTAssertThrowsError(try approver.review("Action: restart"), answer) {
        XCTAssertTrue($0 is Denied, "\($0)")
      }
    }
  }

  /// Its terminal belongs to the agent, which could answer, read along, or show another text.
  func testNothingIsAskedInTheTerminalOfAnAgent() throws {
    var approver = approver
    approver.terminal = Approver.terminal(for: ["mcp"])
    for ask in [
      { _ = try approver.askPassphrase(nil) }, { try approver.review("x") },
      {
        _ = try self.client().perform(
          self.use, prove: { try approver.prove($0, request: $1) }, unlock: { _, _ in Data() })
      },
    ] {
      XCTAssertThrowsError(try ask()) {
        XCTAssertEqual(($0 as? Denied)?.description, ServiceClient.lockedForAgent)
      }
    }
    XCTAssertFalse(person.shown.contains("asks for your approval"))
  }
}
