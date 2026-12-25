import Foundation
import VaultTesting
import XCTest

@testable import VaultCore
@testable import VaultWindows

/// The service within one program, with a software key instead of the chip and a pretended screen.
class HostTestCase: XCTestCase {
  var root: URL!
  var files: WindowsFiles!
  var me: String!
  let pipeName = "\\\\.\\pipe\\secret-test-\(UUID().uuidString)"
  let keys = ChipKeys(
    provider: "Microsoft Software Key Storage Provider", name: "secret-test-\(UUID())")
  let user = SoftwareKeys()
  let screen = PretendScreen()
  var accounts: Accounts!
  var vault: Vault!
  var service: Service!
  var host: PipeHost!
  /// What the website was asked.
  let fetches = Counter()
  let list = ClientMessage.request(.list(after: ""))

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

  func start(
    _ keys: ChipKeys? = nil, hasChip: Bool = true,
    securityKeys: Set<SecurityKey.Kind> = [.windowsHello, .securityKey]
  ) throws {
    host?.stop()
    vault = try (keys ?? self.keys).vault(root, files: files)
    let web = Web(
      fetch: { [fetches] _, _, _ in
        fetches.add()
        return Web.Reply(status: 200, json: nil)
      },
      send: { _, _, _, _ in throw Failure("Tests send no requests") })
    let computer = PretendComputer()
    (computer.usesTouchID, computer.securityKeys) = (false, securityKeys)
    computer.usesTerminal = true
    computer.hasChip = hasChip
    computer.present = [1000, 1001]
    service = Service(
      vault: vault, web: web, clock: Service.clock, date: Date.init, maximumEntries: 2000,
      computer: computer)
    host = PipeHost(
      service: service, vault: vault, accounts: accounts, keys: keys ?? self.keys, screen: screen,
      name: pipeName, owner: me)
    host.seconds = 1
    XCTAssertTrue(eventually { (try? host.start()) != nil }, "the old host lets go of the name")
  }

  func client() throws -> ServiceClient {
    try .installed(name: pipeName, owner: me)
  }
  func raw() throws -> VaultWindows.Pipe { try .connect(pipeName, owner: me, seconds: 5) }
  func names(_ reply: ServiceMessage) -> [String]? {
    if case .entries(let entries, _, _) = reply { return entries.map(\.name) }
    return nil
  }
  func add(_ name: String) throws {
    XCTAssertEqual(
      try client().send(.request(.add(name: name, value: "made-up", description: "", rule: "touch"))),
      .done)
  }

  /// The files of the entries.
  func records() throws -> [URL] {
    let folder = root.appendingPathComponent("users/1000/vault/records")
    let all = try files.list(folder)
    XCTAssertFalse(all.isEmpty)
    return all.map { folder.appendingPathComponent($0) }
  }
}

/// Stands in for the separate screen. `answer` is what the person does.
final class PretendScreen: Screen, @unchecked Sendable {
  private let lock = NSLock()
  private var all: [Question] = []
  private var signed: [Data] = []
  private var count = 0
  /// Without one, nobody answers.
  var answer: (@Sendable (Question) throws -> UserAnswer)?
  var key = SoftwareAuthenticator()
  /// What another program got for its own prompt, for the same key.
  var foreign: (authenticatorData: Data, signature: Data)?
  /// What Windows returns for a new key.
  var made: Data?

  var questions: [Question] { lock.withLock { all } }
  var clientData: [Data] { lock.withLock { signed } }
  var open: Int { lock.withLock { count } }

  func open(for sid: String) throws -> any OpenScreen {
    lock.withLock { count += 1 }
    return Opened(self)
  }

  final class Opened: OpenScreen, @unchecked Sendable {
    private let screen: PretendScreen
    private let ended = DispatchSemaphore(value: 0)
    init(_ screen: PretendScreen) { self.screen = screen }
    deinit { screen.lock.withLock { screen.count -= 1 } }

    func ask(_ question: Question) throws -> UserAnswer {
      screen.lock.withLock { screen.all.append(question) }
      if let answer = screen.answer { return try answer(question) }
      ended.wait()
      throw Denied("Cancelled")
    }
    func sign(_ clientData: Data, with credential: Data) throws -> (authenticatorData: Data, signature: Data)
    {
      screen.lock.withLock { screen.signed.append(clientData) }
      guard credential == screen.key.credential else { throw Denied("The key is not here") }
      if let foreign = screen.foreign { return foreign }
      return try screen.key.sign(clientDataHash: SecurityKeyHash.of(clientData))
    }
    func make(_ name: String) throws -> Data { screen.made ?? screen.key.create() }
    func cancel() { ended.signal() }
  }
}

final class Counter: @unchecked Sendable {
  private let lock = NSLock()
  private var number = 0
  var count: Int { lock.withLock { number } }
  func add() { lock.withLock { number += 1 } }
}
