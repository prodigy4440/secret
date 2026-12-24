import Foundation
import VaultTesting
import XCTest

@testable import VaultCore
@testable import VaultWindows

/// The connection and the keys, within one program and with a software key instead of the chip.
final class PipeTests: XCTestCase {
  private var root: URL!
  private var files: WindowsFiles!
  private var me: String!
  private let pipeName = "\\\\.\\pipe\\secret-test-\(UUID().uuidString)"
  private let keys = ChipKeys(
    provider: "Microsoft Software Key Storage Provider", name: "secret-test-\(UUID())")
  private let user = SoftwareKeys()
  private var accounts: Accounts!
  private var vault: Vault!
  private var service: Service!
  private var host: PipeHost!
  private let list = ClientMessage.request(.list(after: ""))

  override func setUpWithError() throws {
    root = temporaryFolder()
    files = try WindowsFiles()
    me = try ServiceAccount.current()
    accounts = try Accounts(root: root, files: files)
    try start()
    let chip = try keys.create()
    try vault.enroll(
      UserKeys(
        signing: user.signing.publicKey.x963Representation, signingHandle: Data("signing".utf8),
        unlocking: chip.unlocking, unlockingHandle: chip.handle), uid: accounts.number(for: me))
  }
  override func tearDown() {
    host.stop()
    try? keys.delete()
    try? FileManager.default.removeItem(at: root)
  }

  private func start(_ keys: ChipKeys? = nil) throws {
    host?.stop()
    vault = try Vault(root: root, files: files, cleaning: true, sealing: true)
    let web = Web(
      fetch: { _, _, _ in throw Failure("Tests send no requests") },
      send: { _, _, _, _ in throw Failure("Tests send no requests") })
    let computer = PretendComputer()
    (computer.usesTouchID, computer.securityKeys) = (false, [.windowsHello])
    service = Service(
      vault: vault, web: web, clock: Service.clock, date: Date.init, maximumEntries: 2000,
      computer: computer)
    host = PipeHost(service: service, accounts: accounts, keys: keys ?? self.keys, name: pipeName, owner: me)
    host.seconds = 1
    XCTAssertTrue(eventually { (try? host.start()) != nil }, "the old host lets go of the name")
  }

  private func client() throws -> ServiceClient {
    try .installed(name: pipeName, owner: me, seconds: 10)
  }
  private func raw() throws -> VaultWindows.Pipe { try .connect(pipeName, owner: me, seconds: 5) }
  private func names(_ reply: ServiceMessage) -> [String]? {
    if case .entries(let entries, _, _) = reply { return entries.map(\.name) }
    return nil
  }
  private func add(_ name: String) throws {
    XCTAssertEqual(
      try client().send(.request(.add(name: name, value: "made-up", description: "", rule: "touch"))),
      .done)
  }

  // MARK: Messages

  func testMessagesReachTheServiceAsThisUser() throws {
    let client = try client()
    XCTAssertEqual(names(try client.send(list)), [])
    try add("app/key")
    XCTAssertEqual(names(try client.send(list)), ["app/key"])
    XCTAssertEqual(host.connections(uid: 1000), 1)
    XCTAssertEqual(try accounts.number(for: me), 1000)
  }

  func testTheOtherEndOnlyLearnsWhoTheUserIs() throws {
    let other = "\\\\.\\pipe\\secret-test-\(UUID().uuidString)"
    let server = try VaultWindows.Pipe.listen(other, owner: me, first: true)
    let client = try VaultWindows.Pipe.connect(other, owner: me, seconds: 1)
    try server.accept()
    try client.send(Data("hello".utf8), seconds: 1)
    XCTAssertEqual(try server.receive(limit: 10, seconds: 1), Data("hello".utf8))
    let caller = try server.caller()
    XCTAssertEqual(caller.sid, me)
    XCTAssertEqual(caller.process, ProcessInfo.processInfo.processIdentifier)
    XCTAssertTrue(caller.isOnlyIdentified)
  }

  func testNothingIsSentToAnotherAccountsPipe() throws {
    let other = "\\\\.\\pipe\\secret-test-\(UUID().uuidString)"
    XCTAssertThrowsError(try ServiceClient.installed(name: other, owner: me, seconds: 1)) {
      XCTAssertEqual("\($0)", "The secret service is not running")
    }
    let server = try VaultWindows.Pipe.listen(other, owner: me, first: true)
    XCTAssertThrowsError(try ServiceClient.installed(name: other, seconds: 1)) {
      XCTAssertTrue("\($0)".hasPrefix("Another program answers"), "\($0)")
    }
    try server.accept()
    XCTAssertThrowsError(try server.receive(limit: 10, seconds: 1))
  }

  func testTheNameCanBeTakenOnlyOnce() throws {
    XCTAssertThrowsError(try VaultWindows.Pipe.listen(pipeName, owner: me, first: true))
    let second = PipeHost(service: service, accounts: accounts, keys: keys, name: pipeName, owner: me)
    XCTAssertThrowsError(try second.start())
  }

  func testOtherComputersAreRefused() throws {
    let remote = pipeName.replacingOccurrences(of: "\\\\.\\", with: "\\\\localhost\\")
    XCTAssertThrowsError(try VaultWindows.Pipe.connect(remote, owner: me, seconds: 1))
  }

  func testBrokenMessagesEndOnlyTheirConnection() throws {
    // The size, and what follows it.
    for bytes: [UInt8] in [
      [0, 0, 0, 0], [255, 255, 255, 255], [1, 0, 16, 0, 1], [9, 0, 0, 0, 1], [7], [200, 0, 0, 0],
    ] {
      let pipe = try raw()
      try pipe.write(Data(bytes), seconds: 1)
      XCTAssertThrowsError(try pipe.receive(limit: 100, seconds: 5), "\(bytes)")
    }
    let pipe = try raw()
    try pipe.send(Data("nonsense".utf8), seconds: 1)
    let reply = try Wire.decode(ServiceMessage.self, from: pipe.receive(limit: 1000, seconds: 5))
    XCTAssertEqual(reply, .failed("Unsupported message", denied: false))
    XCTAssertEqual(names(try client().send(list)), [])
  }

  func testAClientHasToWaitForItsAnswer() throws {
    try add("app/key")
    let pipe = try raw()
    // The second message arrives while the first is handled, or right after it.
    let one = try Wire.encode(list)
    let size = Data([UInt8(one.count), 0, 0, 0])
    try pipe.write(size + one + size + one, seconds: 1)
    var replies = 0
    while (try? pipe.receive(limit: 100_000, seconds: 5)) != nil { replies += 1 }
    XCTAssertLessThan(replies, 2)
    XCTAssertEqual(names(try client().send(list)), ["app/key"])
  }

  func testAClosedConnectionEndsItsQuestion() throws {
    try add("app/key")
    try vault.replaceSigning(
      user.signing.publicKey.x963Representation, handle: Data("hello".utf8), kind: .windowsHello, uid: 1000)
    var pipe: VaultWindows.Pipe? = try raw()
    try pipe!.send(
      Wire.encode(ClientMessage.request(.read(names: ["app/key"], purpose: .show))), seconds: 1)
    guard
      case .challenge = try Wire.decode(ServiceMessage.self, from: pipe!.receive(limit: 100_000, seconds: 5))
    else { return XCTFail("Not asked") }
    XCTAssertEqual(service.pending.count, 1)
    pipe = nil
    XCTAssertTrue(eventually { service.pending.isEmpty && host.connections(uid: 1000) == 0 })
  }

  func testTooManyConnectionsCloseTheOldest() throws {
    var idle: [ServiceClient] = []
    for _ in 0..<Connections.maximum + 6 {
      let one = try client()
      XCTAssertEqual(names(try one.send(list)), [])
      idle.append(one)
    }
    XCTAssertTrue(eventually { host.connections(uid: 1000) == Connections.maximum })
    XCTAssertThrowsError(try idle[0].send(list))
    XCTAssertEqual(names(try idle.last!.send(list)), [])
  }

  func testSilentConnectionsKeepNobodyOut() throws {
    host.seconds = 60
    var silent: [VaultWindows.Pipe] = []
    for _ in 0..<200 { silent.append(try raw()) }
    XCTAssertTrue(eventually { host.silent == PipeHost.maximumUnknown })
    XCTAssertThrowsError(try silent[0].receive(limit: 10, seconds: 5))
    XCTAssertEqual(names(try client().send(list)), [])
  }

  func testASilentConnectionIsClosedAfterAWhile() throws {
    let pipe = try raw()
    XCTAssertTrue(eventually { host.silent == 1 })
    XCTAssertTrue(eventually(5) { host.silent == 0 })
    XCTAssertThrowsError(try pipe.receive(limit: 10, seconds: 5))
  }

  // MARK: Keys

  func testTheChipsKeyOpensWhatWasLockedForIt() throws {
    XCTAssertTrue(keys.isAvailable)
    let chip = try keys.create(), other = try keys.create()
    let details = StoredEntry.Details(
      uid: 1000, name: "a", description: "", rule: "touch", created: 1, modified: 1, revision: UUID())
    let entry = try StoredEntry("made-up", details: details, for: chip.unlocking)
    XCTAssertEqual(try entry.open(with: keys.unlock(entry.lock, handle: chip.handle)), "made-up")
    XCTAssertThrowsError(try entry.open(with: keys.unlock(entry.lock, handle: other.handle)))
    XCTAssertThrowsError(try entry.open(with: keys.unlock(entry.lock, handle: chip.handle, for: .index)))
    XCTAssertThrowsError(try keys.unlock(entry.lock, handle: Data(chip.handle.dropLast())))
  }

  func testAClearedChipIsReportedAndDestroysNothing() throws {
    try add("app/key")
    func content() throws -> [String: Data] {
      let all = FileManager.default.enumerator(atPath: native(root))!.compactMap { $0 as? String }
      return try all.reduce(into: [:]) {
        let file = root.appendingPathComponent($1.replacingOccurrences(of: "\\", with: "/"))
        if files.state(file).map({ $0.mode & 16 == 0 }) == true {
          $0[$1] = try files.read(file, limit: Wire.limit)
        }
      }
    }
    let before = try content()
    XCTAssertFalse(before.isEmpty)
    let empty = ChipKeys(provider: keys.provider, name: "secret-test-none")
    let wrong = ChipKeys(provider: keys.provider, name: "secret-test-\(UUID())")
    _ = try wrong.create()
    defer { try? wrong.delete() }
    let none = ChipKeys(provider: "No Such Provider")
    XCTAssertFalse(none.isAvailable)
    XCTAssertThrowsError(try none.create())
    for other in [empty, wrong, none] {
      try start(other)
      XCTAssertEqual(try client().send(list), .failed(ChipKeys.failed, denied: false))
      XCTAssertEqual(try content(), before)
    }
    try start()
    XCTAssertEqual(names(try client().send(list)), ["app/key"])
  }
}
