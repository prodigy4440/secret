#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
import Foundation
import XCTest

@testable import VaultCore
import VaultTesting

/// The same where another program has to say who is there, as on Linux.
final class SlowNoChipTests: NoChipTests {
  override var takesLongToAsk: Bool { true }

  /// Checking a passphrase takes a while, in which the user can leave. Outside a Mac, the tests of the class
  /// below only run here because this class has one of its own.
  func testTheUserIsLookedForAgainAfterThePassphrase() throws {
    try setUpVault()
    try restart()
    var asked = 0
    computer.whenAsked = { _ in asked += 1 }
    service.checking = { asked = 0 }
    XCTAssertEqual(try send(.unlock(bytes(right))), .done)
    XCTAssertEqual(asked, 1)
  }
}

/// A computer without a security chip. The passphrase locks the vault itself.
class NoChipTests: XCTestCase {
  var takesLongToAsk: Bool { false }
  fileprivate let right = "a made-up passphrase"
  private let user = Peer(uid: 501, connection: UUID(), process: 101)
  private let admin = Peer(uid: 0, connection: UUID())
  fileprivate let computer = PretendComputer()
  private var root: URL!
  private var vault: Vault!
  fileprivate var service: Service!
  private var now: TimeInterval = 1000

  override func setUpWithError() throws {
    root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    computer.hasChip = false
    computer.takesLongToAsk = takesLongToAsk
    computer.terminals = [101: .init(leader: 100, started: "1", device: 7)]
    computer.terminals[100] = computer.terminals[101]
    try restart()
  }
  override func tearDown() { try? Disk.remove(root) }

  fileprivate func restart(_ files: any Files = Disk.system) throws {
    vault = try Vault(root: root, files: files, cleaning: true, sealing: true, isUpdating: { false })
    service = Service(vault: vault, uptime: { self.now }, computer: computer)
    service.costs = { _ in SavedPassphrase.Cost.minimum }
  }
  fileprivate func send(_ message: ClientMessage, from peer: Peer? = nil) throws -> ServiceMessage {
    var message = message
    switch message {
    case .proposal, .confirm: break
    // What an administrator sends for the user has its own wrapper.
    default: if peer?.uid == 0, !computer.usesTouchID { message = .asUser(user.uid, message) }
    }
    return try Wire.decode(
      ServiceMessage.self, from: service.handle(Wire.encode(message), from: peer ?? user))
  }
  fileprivate func bytes(_ text: String) -> Data { Data(text.utf8) }
  /// Who sets up: the user's own verified `secret` on a Mac, and an administrator elsewhere.
  private var setter: Peer { computer.usesTouchID ? user : admin }
  @discardableResult
  private func change(_ proposal: Proposal) throws -> ServiceMessage {
    let reply = try send(.request(.propose(proposal)), from: setter)
    guard case .proposed(let code) = reply else { return reply }
    return try confirm(code)
  }
  private func confirm(_ code: String) throws -> ServiceMessage {
    if !computer.usesTouchID { _ = try send(.proposal(uid: user.uid, code: code), from: admin) }
    return try send(.confirm(uid: user.uid, code: code), from: admin)
  }
  private func isLocked() throws -> Bool {
    if case .locked = try send(.request(.list(after: ""))) { return true }
    return false
  }
  fileprivate func setUpVault() throws {
    XCTAssertEqual(try change(.create(bytes(right))), .done)
    XCTAssertTrue(try isLocked(), "the user types it once more")
    XCTAssertEqual(try send(.unlock(bytes(right))), .done)
    XCTAssertEqual(
      try send(.request(.add(name: "app/key", value: "value-one", description: "", rule: "touch"))), .done)
  }
  private var read: ServiceRequest { .read(names: ["app/key"], purpose: .show) }
  private func approve(_ request: ServiceRequest, _ text: String? = nil) throws -> ServiceMessage {
    let reply = try send(.request(request))
    guard case .challenge(let asked) = reply else { return reply }
    XCTAssertTrue(asked.takesPassphrase)
    XCTAssertTrue(asked.signingHandle.isEmpty)
    XCTAssertTrue(asked.unlockingHandle.isEmpty)
    return try send(
      .proof(Proof(id: asked.id, passphrase: bytes(text ?? right), keys: asked.locks.map { _ in Data() })))
  }
  private func isFailure(_ reply: ServiceMessage, _ text: String = "") -> Bool {
    if case .failed(let found, _) = reply { return text.isEmpty || found.contains(text) }
    return false
  }
  private func file(_ name: String) -> URL {
    root.appendingPathComponent("users/501/vault").appendingPathComponent(name)
  }

  /// As the service writes it. It refuses files that others could read.
  private func put(_ data: Data, _ name: String) throws {
    try Disk.system.write(data, to: file(name), replacing: true) { _ in }
  }

  func testFromSetupToUse() throws {
    XCTAssertEqual(try approve(read), .failed("The service is not set up for this user", denied: false))
    try setUpVault()
    XCTAssertEqual(try approve(read), .values(["value-one"]))
    guard case .challenge = try approve(read, "a wrong passphrase") else { return XCTFail("Accepted") }
    try restart()
    XCTAssertTrue(try isLocked())
    XCTAssertEqual(try send(.unlock(bytes(right))), .done)
    XCTAssertEqual(try approve(read), .values(["value-one"]))
  }

  func testOnlyWithoutAChipAndOnlyByAnAdministrator() throws {
    computer.hasChip = true
    XCTAssertTrue(isFailure(try change(.create(bytes(right))), "chip"))
    computer.hasChip = false
    guard case .proposed(let code) = try send(.request(.propose(.create(bytes(right))))) else {
      return XCTFail("Not proposed")
    }
    XCTAssertTrue(isFailure(try send(.confirm(uid: 501, code: code))))
    XCTAssertFalse(vault.isEnrolled(uid: 501))
    // It may not replace anything.
    try setUpVault()
    XCTAssertTrue(isFailure(try change(.create(bytes(right)))))
    XCTAssertTrue(isFailure(try send(.confirm(uid: 501, code: code), from: admin)))
    XCTAssertEqual(try approve(read), .values(["value-one"]))
  }

  func testWrongTriesAreLimitedWhileLocked() throws {
    try setUpVault()
    try restart()
    for _ in 0..<2 {
      XCTAssertEqual(try send(.unlock(bytes("a wrong passphrase"))), .wrongPassphrase)
    }
    try restart()
    XCTAssertTrue(isFailure(try send(.unlock(bytes("a wrong passphrase"))), "Try again in 1 minute"))
    XCTAssertTrue(isFailure(try send(.unlock(bytes(right))), "Try again in"))
    XCTAssertTrue(try isLocked())
    try restart()
    now += 59
    XCTAssertTrue(isFailure(try send(.unlock(bytes(right))), "Try again in"))
    now += 1
    XCTAssertEqual(try send(.unlock(bytes(right))), .done)
    XCTAssertFalse(try isLocked())
  }

  func testLeavingLocksIt() throws {
    try setUpVault()
    XCTAssertTrue(service.checkPresence())
    computer.present = []
    XCTAssertFalse(service.checkPresence())
    computer.present = [501]
    XCTAssertTrue(try isLocked())
    XCTAssertEqual(try send(.unlock(bytes(right))), .done)
    computer.slept += 60
    XCTAssertTrue(try isLocked())
    XCTAssertEqual(try send(.unlock(bytes(right))), .done)
    XCTAssertEqual(try send(.request(.lock)), .done)
    XCTAssertTrue(try isLocked())
  }

  /// As on a Mac.
  func testNotKnowingLocksItToo() throws {
    try setUpVault()
    XCTAssertFalse(UnknownComputer().staysOpenIfUnknown)
    computer.present = nil
    XCTAssertFalse(service.checkPresence())
    XCTAssertTrue(try isLocked())
    XCTAssertTrue(isFailure(try send(.unlock(bytes(right))), "locked again"))
  }

  /// Linux cannot always tell whether the screen is locked.
  func testItMayStayOpenForAWhileIfNobodyKnows() throws {
    computer.staysOpenIfUnknown = true
    computer.present = nil
    try setUpVault()
    let events: [() throws -> Void] = [
      { [self] in now += 1 },
      { [self] in computer.present = [] },
      { [self] in computer.slept += 60 },
      { [self] in XCTAssertEqual(try send(.request(.lock)), .done) },
      { [self] in try restart() },
    ]
    for event in events {
      now += 899
      XCTAssertTrue(service.checkPresence())
      // Uses do not make it longer, and each one still needs its approval.
      XCTAssertEqual(try approve(read), .values(["value-one"]))
      try event()
      XCTAssertFalse(service.checkPresence(), "also if nobody asks for anything")
      computer.present = nil
      XCTAssertTrue(try isLocked())
      XCTAssertEqual(try send(.unlock(bytes(right))), .done)
    }
  }

  func testAKnownUserIsNotLimitedUntilNobodyKnows() throws {
    computer.staysOpenIfUnknown = true
    try setUpVault()
    now += 3600
    XCTAssertFalse(try isLocked())
    computer.present = nil
    // Where asking takes long, a list may use an answer from two seconds ago.
    now += 3
    XCTAssertTrue(try isLocked())
  }

  func testSessionsStillAskIfNobodyKnows() throws {
    computer.staysOpenIfUnknown = true
    try setUpVault()
    XCTAssertEqual(try approve(.limit(name: "app/key", to: Limits(mode: .session, minutes: 5))), .done)
    XCTAssertEqual(try approve(read), .values(["value-one"]))
    guard case .unlock = try send(.request(read)) else { return XCTFail("Asked during a session") }
    _ = try send(.cancel)
    computer.present = nil
    XCTAssertFalse(try isLocked())
    for _ in 0..<2 {
      guard case .challenge = try send(.request(read)) else { return XCTFail("Not asked") }
      XCTAssertEqual(try send(.cancel), .done)
      XCTAssertEqual(try approve(read), .values(["value-one"]))
    }
    // The session does not come back either.
    computer.present = [501]
    guard case .challenge = try send(.request(read)) else { return XCTFail("Not asked") }
  }

  func testAPromptEndsWithTheLock() throws {
    try setUpVault()
    guard case .challenge(let asked) = try send(.request(read)) else { return XCTFail("Not asked") }
    XCTAssertEqual(try send(.request(.lock)), .done)
    XCTAssertEqual(try send(.unlock(bytes(right))), .done)
    let proof = Proof(id: asked.id, passphrase: bytes(right), keys: [Data()])
    XCTAssertTrue(isFailure(try send(.proof(proof))))
  }

  func testOpenCredentialsKeepItUnlocked() throws {
    try setUpVault()
    XCTAssertEqual(try approve(.limit(name: "app/key", to: Limits(mode: .open))), .done)
    computer.present = []
    _ = service.checkPresence()
    guard case .unlock(let id, let locks, _) = try send(.request(read)) else { return XCTFail("Asked") }
    XCTAssertEqual(try send(.unlocked(id: id, keys: locks.map { _ in Data() })), .values(["value-one"]))
    computer.present = [501]
    XCTAssertEqual(try send(.request(.lock)), .done)
    XCTAssertTrue(try isLocked())
  }

  /// Also when something else makes the service look whether the user is there.
  func testOpenCredentialsKeepItUnlockedAfterASession() throws {
    try setUpVault()
    XCTAssertEqual(
      try send(.request(.add(name: "app/two", value: "value-two", description: "", rule: "touch"))), .done)
    XCTAssertEqual(try approve(.limit(name: "app/key", to: Limits(mode: .open))), .done)
    XCTAssertEqual(try approve(.limit(name: "app/two", to: Limits(mode: .session, minutes: 5))), .done)
    XCTAssertEqual(try approve(.read(names: ["app/two"], purpose: .show)), .values(["value-two"]))
    XCTAssertTrue(service.checkPresence(), "a session")
    computer.present = []
    _ = service.checkPresence()
    computer.present = [501]
    XCTAssertFalse(try isLocked())
  }

  /// The old passphrase must not come back because it was being checked at that moment.
  func testAPassphraseThatChangesDuringAnUnlock() throws {
    try setUpVault()
    let new = "another made-up one"
    var hasChanged = false
    service.checking = { [self] in
      guard !hasChanged else { return }
      hasChanged = true
      // As if another process had finished the change.
      let sealed = try! vault.sealed(501)!
      let old = try! sealed.passphraseLock()!
      try! sealed.save(
        PassphraseLock(
          sealed.software!, passphrase: Passphrase.bytes(new), cost: .minimum, number: old.number + 1))
    }
    XCTAssertTrue(isFailure(try send(.unlock(bytes(right))), "changed"))
    XCTAssertTrue(hasChanged)
    try restart()
    XCTAssertEqual(try send(.unlock(bytes(right))), .wrongPassphrase)
    XCTAssertEqual(try send(.unlock(bytes(new))), .done)
  }

  func testLockingWinsOverAnUnlock() throws {
    try setUpVault()
    let events: [() -> Void] = [
      { [self] in XCTAssertEqual(try? send(.request(.lock), from: Peer(uid: 501, connection: UUID())), .done)
      },
      { [self] in computer.slept += 60 },
      { [self] in computer.present = [] },
    ]
    for event in events {
      try restart()
      service.checking = event
      XCTAssertTrue(isFailure(try send(.unlock(bytes(right))), "locked again"))
      service.checking = {}
      computer.present = [501]
      XCTAssertNil(try vault.sealed(501)?.software)
      XCTAssertEqual(try send(.unlock(bytes(right))), .done)
    }
  }

  func testItIsWatchedAgainAfterTheLastOpenCredential() throws {
    try setUpVault()
    XCTAssertEqual(try approve(.limit(name: "app/key", to: Limits(mode: .open))), .done)
    XCTAssertFalse(service.checkPresence())
    var isWatched = false
    service.watch = { isWatched = true }
    XCTAssertEqual(try send(.request(.limit(name: "app/key", to: Limits(mode: .ask)))), .done)
    XCTAssertTrue(isWatched)
    XCTAssertTrue(service.checkPresence())
    computer.present = []
    _ = service.checkPresence()
    computer.present = [501]
    XCTAssertTrue(try isLocked())
  }

  /// An approval by passphrase is finished after its message was handled.
  func testItIsWatchedAgainAfterAnApprovedDeletion() throws {
    try setUpVault()
    XCTAssertEqual(try approve(.limit(name: "app/key", to: Limits(mode: .open))), .done)
    XCTAssertFalse(service.checkPresence())
    guard case .challenge(let asked) = try send(.request(.delete(name: "app/key"))) else {
      return XCTFail("Not asked")
    }
    var isWatched = false
    service.checking = { [self] in service.watch = { isWatched = true } }
    XCTAssertEqual(
      try send(
        .proof(Proof(id: asked.id, passphrase: bytes(right), keys: asked.locks.map { _ in Data() }))), .done)
    XCTAssertTrue(isWatched)
    XCTAssertTrue(service.checkPresence())
  }

  func testDamageIsNotAWrongPassphrase() throws {
    try setUpVault()
    let good = try Disk.read(file("lock"))
    var flipped = good
    flipped[good.count - 50] ^= 1
    let text = try XCTUnwrap(good.range(of: Data(#""number":"1""#.utf8)))
    var higher = good
    higher.replaceSubrange(text, with: Data(#""number":"9""#.utf8))
    let other = try PassphraseLock(
      P256.KeyAgreement.PrivateKey(), passphrase: Passphrase.bytes(right), cost: .minimum, number: 9)
    for name in ["lock", "lock.copy"] {
      for bad in [flipped, higher, other.file, Data(), good.dropLast()] {
        try put(bad, name)
        try restart()
        XCTAssertEqual(try send(.unlock(bytes(right))), .done)
        XCTAssertEqual(try approve(read), .values(["value-one"]))
        XCTAssertEqual(try Disk.read(file(name)), good, "repaired")
      }
    }
    XCTAssertEqual(try vault.wrongTries(uid: 501), 0)
  }

  /// The older passphrase is better than none, but only then.
  func testTheOlderOneOpensOnlyIfTheNewestIsDamaged() throws {
    try setUpVault()
    let before = try Disk.read(file("lock"))
    XCTAssertEqual(try change(.passphrase(bytes("another made-up one"))), .done)
    try put(before, "lock.copy")
    try put(Data("damaged".utf8), "lock")
    try restart()
    XCTAssertEqual(try send(.unlock(bytes("another made-up one"))), .wrongPassphrase)
    XCTAssertEqual(try send(.unlock(bytes(right))), .done)
  }

  func testNothingEarlierIsHidden() throws {
    let user = root.appendingPathComponent("users/501")
    for name in ["entries/one.json", "vault.old/key", "vault.old-2/key", "damaged/one", "vault.new/key"] {
      try Disk.remove(root)
      try restart()
      let file = user.appendingPathComponent(name)
      for folder in [user.deletingLastPathComponent(), user, file.deletingLastPathComponent()] {
        try Disk.system.makeFolder(folder)
      }
      try Disk.system.write(Data("earlier".utf8), to: file, replacing: false) { _ in }
      XCTAssertTrue(isFailure(try change(.create(bytes(right))), "earlier vault"), name)
      XCTAssertEqual(try Disk.read(file), Data("earlier".utf8), name)
    }
  }

  func testNoWindowWhileItCannotHelp() throws {
    try setUpVault()
    XCTAssertEqual(try send(.askingForPassphrase), .done)
    for _ in 0..<3 { XCTAssertEqual(try send(.notTyped), .done) }
    XCTAssertTrue(isFailure(try send(.askingForPassphrase), "Too many refused"))
    now += 60
    XCTAssertEqual(try send(.askingForPassphrase), .done)
    XCTAssertEqual(try send(.request(.lock)), .done)
    for _ in 0..<3 { _ = try send(.unlock(bytes("a wrong passphrase"))) }
    XCTAssertTrue(isFailure(try send(.askingForPassphrase), "Try again in 1 minute"))
  }

  func testWrongOnesAreInTheHistory() throws {
    try setUpVault()
    try restart()
    XCTAssertEqual(try send(.unlock(bytes("a wrong passphrase"))), .wrongPassphrase)
    XCTAssertEqual(try send(.unlock(bytes(right))), .done)
    let text = String(decoding: try vault.history(uid: 501), as: UTF8.self)
    XCTAssertEqual(text.components(separatedBy: "passphrase service wrong").count, 2)
  }

  /// The request was sent, so its outcome is written although the vault was locked in the meantime.
  func testAnOutcomeAfterALockSaysHowItWasUsed() throws {
    var web = Web()
    web.fetch = { [self] _, _, _ in
      _ = try send(.request(.lock), from: Peer(uid: 501, connection: UUID()))
      return Web.Reply(status: 200, json: ["status": "ok"])
    }
    service = Service(vault: vault, web: web, uptime: { self.now }, computer: computer)
    service.costs = { _ in SavedPassphrase.Cost.minimum }
    try setUpVault()
    XCTAssertEqual(
      try send(
        .request(
          .add(name: "app/web", value: "value-web", description: "", rule: "https://a.example/me"))), .done)
    XCTAssertEqual(try approve(.limit(name: "app/web", to: Limits(mode: .open))), .done)
    guard case .unlock(let id, let locks, _) = try send(.request(.broker(name: "app/web"))) else {
      return XCTFail("Asked")
    }
    _ = try send(.unlocked(id: id, keys: locks.map { _ in Data() }))
    XCTAssertTrue(try isLocked())
    XCTAssertEqual(try send(.unlock(bytes(right))), .done)
    let last = String(decoding: try vault.history(uid: 501), as: UTF8.self).split(separator: "\n").last ?? ""
    XCTAssertTrue(last.contains(" open app/web "), String(last))
  }

  func testAnotherPassphrase() throws {
    try setUpVault()
    let before = try Disk.read(file("lock"))
    XCTAssertEqual(try change(.passphrase(bytes("another made-up one"))), .done)
    XCTAssertEqual(try Disk.read(file("lock")), try Disk.read(file("lock.copy")))
    try restart()
    XCTAssertEqual(try send(.unlock(bytes(right))), .wrongPassphrase)
    XCTAssertEqual(try send(.unlock(bytes("another made-up one"))), .done)
    XCTAssertEqual(try approve(read, "another made-up one"), .values(["value-one"]))
    // Stopped after the first of the two files: the new one counts, and the old one is replaced.
    try put(before, "lock.copy")
    try restart()
    XCTAssertEqual(try send(.unlock(bytes(right))), .wrongPassphrase)
    XCTAssertEqual(try send(.unlock(bytes("another made-up one"))), .done)
    XCTAssertEqual(try Disk.read(file("lock")), try Disk.read(file("lock.copy")))
  }

  /// Every point at which the change could stop leaves exactly one passphrase that works.
  func testAnInterruptedChangeNeverLocksTheUserOut() throws {
    try setUpVault()
    let files = FailingFiles(Disk.system)
    var isFinished = false
    var current = right
    for left in 0..<12 where !isFinished {
      try restart(files)
      XCTAssertEqual(try send(.unlock(bytes(current))), .done)
      let new = "made-up number \(left)"
      guard case .proposed(let code) = try send(.request(.propose(.passphrase(bytes(new))))) else {
        return XCTFail("Not proposed")
      }
      files.left = left
      let reply = try send(.confirm(uid: 501, code: code), from: admin)
      isFinished = reply == .done && files.left != 0
      files.left = nil
      try restart(files)
      // The answer always says which one works.
      if !isFailure(reply) { current = new }
      XCTAssertEqual(try send(.unlock(bytes(current))), .done, "\(left)")
      XCTAssertEqual(try approve(read, current), .values(["value-one"]), "\(left)")
    }
    XCTAssertTrue(isFinished)
  }

  func testAnInterruptedSetupCanBeRepeated() throws {
    let files = FailingFiles(Disk.system)
    for left in 0..<40 {
      try restart(files)
      files.left = left
      let reply = try change(.create(bytes(right)))
      files.left = nil
      if reply == .done { break }
      try restart(files)
      if vault.isEnrolled(uid: 501) {
        XCTAssertEqual(try send(.unlock(bytes(right))), .done, "\(left)")
        break
      }
    }
    try restart()
    XCTAssertEqual(try send(.unlock(bytes(right))), .done)
  }

  func testOneDamagedCopyIsRepaired() throws {
    try setUpVault()
    for name in ["lock", "lock.copy"] {
      let good = try Disk.read(file(name))
      try put(Data("damaged".utf8), name)
      try restart()
      XCTAssertEqual(try send(.unlock(bytes(right))), .done)
      XCTAssertEqual(try Disk.read(file(name)), good)
    }
  }

  func testThePassphraseCannotBeRemoved() throws {
    try setUpVault()
    XCTAssertTrue(isFailure(try change(.removePassphrase)))
    XCTAssertTrue(isFailure(try change(.removeSigning)))
    XCTAssertTrue(isFailure(try change(.signing(key: Data(count: 65), handle: Data([1])))))
    XCTAssertTrue(isFailure(try change(.downgrade), "Touch ID"))
    // Whatever is damaged, a Mac says the same.
    try put(Data("damaged".utf8), "settings")
    XCTAssertTrue(isFailure(try change(.removeSigning), "needs its passphrase"))
  }

  /// It approves requests, but only the passphrase opens the vault.
  func testASecurityKeyApprovesButDoesNotOpenTheVault() throws {
    computer.usesTouchID = false
    computer.securityKeys = [.securityKey]
    try setUpVault()
    let key = SoftwareAuthenticator()
    func sign(_ request: ServiceRequest) throws -> ServiceMessage {
      // A proposal is driven by the administrator off a Mac; a use stays with the user.
      let on: Peer, message: ClientMessage
      if case .propose(let proposal) = request {
        (on, message) = (setter, .request(.propose(proposal)))
      } else {
        (on, message) = (user, .request(request))
      }
      guard case .challenge(let asked) = try send(message, from: on) else { throw Failure("Not asked") }
      return try send(
        .proof(key.proof(asked, request: Wire.encode(ClientMessage.request(request)), uid: user.uid)),
        from: on)
    }
    guard case .proposed(let code) = try sign(.propose(key.proposal)) else {
      return XCTFail("Not proposed")
    }
    XCTAssertEqual(try confirm(code), .done)
    XCTAssertEqual(try sign(read), .values(["value-one"]))
    guard case .challenge(let asked) = try send(.request(read)) else { return XCTFail("Not asked") }
    XCTAssertTrue(asked.takesPassphrase)
    XCTAssertEqual(
      try send(
        .proof(Proof(id: asked.id, passphrase: bytes(right), keys: asked.locks.map { _ in Data() }))),
      .values(["value-one"]))

    XCTAssertEqual(try send(.request(.lock)), .done)
    XCTAssertTrue(try isLocked())
    XCTAssertEqual(try send(.unlock(bytes(right))), .done)
    XCTAssertEqual(try sign(read), .values(["value-one"]))

    XCTAssertTrue(isFailure(try change(.removePassphrase), "needs its passphrase"))
    XCTAssertEqual(try change(.removeSigning), .done)
    XCTAssertTrue(isFailure(try change(.removeSigning)))
    XCTAssertEqual(try approve(read), .values(["value-one"]))
  }

  /// The key that opens everything is only ever on disk in its encrypted form.
  func testNothingOnDiskOpensIt() throws {
    try setUpVault()
    let sealed = try XCTUnwrap(vault.sealed(501))
    let key = try XCTUnwrap(sealed.software).rawRepresentation
    for url in Disk.files(under: root) {
      let data = try Disk.read(url)
      for secret in [key, Data(key.base64EncodedString().utf8), bytes(right), bytes("value-one")] {
        XCTAssertNil(data.range(of: secret), url.lastPathComponent)
      }
    }
    XCTAssertEqual(try send(.request(.lock)), .done)
    XCTAssertNil(sealed.software)
  }

  func testMovingWorks() throws {
    try setUpVault()
    XCTAssertEqual(
      try approve(.read(names: ["app/key"], purpose: .move)), .values(["value-one"]))
  }

  func testBackupsWork() throws {
    try setUpVault()
    XCTAssertTrue(isFailure(try send(.request(.exportValue(name: "app/key", key: Data())))))
    let export = ServiceRequest.export(login: 0, production: false, path: fullPath("/made-up"))
    XCTAssertFalse(isFailure(try approve(export)))
    XCTAssertEqual(try send(.request(.exportValue(name: "app/key", key: Data()))), .values(["value-one"]))
    XCTAssertTrue(isFailure(try send(.request(.exportValue(name: "app/key", key: Data())))), "only once")
  }

  func testABackupEndsWhenTheUserLeaves() throws {
    try setUpVault()
    XCTAssertEqual(try approve(.export(login: 0, production: false, path: fullPath("/made-up"))), .done)
    guard case .lock = try send(.request(.reopen(name: "app/key"))) else { return XCTFail("Not exported") }
    // At once, so that no earlier answer may count.
    computer.present = []
    let reply = try send(.request(.exportValue(name: "app/key", key: Data())))
    guard case .locked = reply else { return XCTFail("\(reply)") }
  }

  func testProgramsWorkWithAPassphrase() throws {
    try setUpVault()
    let make = Program(path: "/opt/bin/make", identity: "m"), tool = Program(path: "/opt/tool", identity: "t")
    func run(_ program: Program) -> ServiceRequest {
      .read(names: ["app/key"], purpose: .run(program: "x", identity: program.identity))
    }
    XCTAssertEqual(try send(.request(.allowPrograms(name: "app/key", programs: [make], only: false))), .done)
    let adding = ServiceRequest.allowPrograms(name: "app/key", programs: [tool], only: false)
    XCTAssertTrue(isFailure(try send(.request(run(tool))), "/opt/bin/make"))
    XCTAssertEqual(try approve(adding), .done)
    XCTAssertEqual(try approve(run(tool)), .values(["value-one"]))
    XCTAssertTrue(isFailure(try send(.request(read)), "can be used only by"))
    now += 61
    XCTAssertEqual(try approve(.export(login: 0, production: false, path: fullPath("/made-up"))), .done)
    XCTAssertEqual(try send(.request(.exportValue(name: "app/key", key: Data()))), .values(["value-one"]))
    // As a restore adds it.
    let limits = Limits(mode: .ask, programs: [make])
    XCTAssertEqual(
      try send(.request(.add(name: "b", value: "v", description: "", rule: "touch", limits: limits))), .done)
    XCTAssertEqual(try vault.entry("b", uid: user.uid).limits, limits)
    XCTAssertEqual(try send(.request(.lock)), .done)
    XCTAssertEqual(try send(.unlock(bytes(right))), .done)
    XCTAssertEqual(try vault.entry("b", uid: user.uid).limits, limits)
  }
}
