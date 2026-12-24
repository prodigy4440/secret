import Foundation
import VaultTesting
import WindowsCalls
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

  /// The files of the entries.
  private func records() throws -> [URL] {
    let folder = root.appendingPathComponent("users/1000/vault/records")
    let all = try files.list(folder)
    XCTAssertFalse(all.isEmpty)
    return all.map { folder.appendingPathComponent($0) }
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
    /// The size, and what follows it.
    func closes(_ bytes: [UInt8], within seconds: TimeInterval) throws {
      let pipe = try raw()
      try pipe.write(Data(bytes), seconds: 1)
      XCTAssertThrowsError(try pipe.receive(limit: 100, seconds: seconds), "\(bytes)") {
        // Not merely that nothing came until then.
        XCTAssertEqual(($0 as? VaultWindows.Pipe.Broken)?.code, 109, "\(bytes): \($0)")
      }
    }
    // An impossible size ends it at once, and not only when the time for the rest is up.
    host.seconds = 60
    for bytes: [UInt8] in [[0, 0, 0, 0], [255, 255, 255, 255], [255, 255, 255, 127], [1, 0, 16, 0, 1]] {
      try closes(bytes, within: 3)
    }
    host.seconds = 1
    for bytes: [UInt8] in [[9, 0, 0, 0, 1], [7], [200, 0, 0, 0]] { try closes(bytes, within: 5) }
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
    var end: Error?
    while end == nil {
      do {
        _ = try pipe.receive(limit: 100_000, seconds: 5)
        replies += 1
      } catch { end = error }
    }
    XCTAssertLessThan(replies, 2)
    XCTAssertEqual((end as? VaultWindows.Pipe.Broken)?.code, 109, "closed, and not only quiet: \(end!)")
    XCTAssertEqual(names(try client().send(list)), ["app/key"])
  }

  /// Windows can end a read when the other end writes nothing. That must not look like the end of the wait.
  func testAnEmptyWriteDoesNotEndTheWaitForAnAnswer() throws {
    for isEarly in [true, false] {
      let name = "\\\\.\\pipe\\secret-test-\(UUID().uuidString)"
      let server = try VaultWindows.Pipe.listen(name, owner: me, first: true)
      let client = try openPipe(name)
      defer { letGo(client) }
      try server.accept()
      let answer = try VaultWindows.Pipe.Answer()
      if isEarly { XCTAssertTrue(write([], to: client)) }
      let ended = expectation(description: "waited")
      var got: Result<Data, any Error>?
      Thread {
        got = Result { try server.wait(for: answer) }
        ended.fulfill()
      }.start()
      Thread.sleep(forTimeInterval: 0.3)
      if !isEarly { XCTAssertTrue(write([], to: client)) }
      Thread.sleep(forTimeInterval: 0.3)
      // Either it still waits, or it has failed because something came too early.
      print("after an empty write, early \(isEarly): \(got.map { "\($0)" } ?? "still waiting")")
      answer.set(Data("answer".utf8))
      wait(for: [ended], timeout: 5)
      if case .success(let data)? = got { XCTAssertEqual(data, Data("answer".utf8)) }
    }
  }

  func testStoppingWaitsForAChange() throws {
    try add("app/key")
    let before = try records()
    // Another program has the vault's files open, so the service tries again.
    let vault = root.appendingPathComponent("users/1000/vault")
    let open = try (files.list(vault).map { vault.appendingPathComponent($0) } + before)
      .filter { files.state($0).map { $0.mode & 16 == 0 } == true }
    let held = try open.map { try hold($0) }
    let client = try client()
    let done = expectation(description: "answered")
    Thread {
      _ = try? client.send(
        .request(.add(name: "app/other", value: "made-up", description: "", rule: "touch")))
      done.fulfill()
    }.start()
    XCTAssertTrue(eventually { host.busy == 1 })
    Thread {
      Thread.sleep(forTimeInterval: 0.5)
      held.forEach(letGo)
    }.start()
    host.stop()
    XCTAssertEqual(host.busy, 0)
    XCTAssertEqual(try records().count, before.count + 1, "the change was finished")
    wait(for: [done], timeout: 10)
    try start()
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

  /// As after somebody cleared the chip: the key's name is still there, but not the key.
  func testALostKeyKeepsNobodyFromANewOne() throws {
    let folder = URL(fileURLWithPath: ProcessInfo.processInfo.environment["APPDATA"]!)
      .appendingPathComponent("Microsoft/Crypto/Keys")
    func all() -> Set<String> {
      Set((try? FileManager.default.contentsOfDirectory(atPath: native(folder))) ?? [])
    }
    let chip = ChipKeys(provider: keys.provider, name: "secret-test-\(UUID())")
    let before = all()
    let lost = try chip.create()
    let new = all().subtracting(before)
    XCTAssertEqual(new.count, 1)
    for name in new {
      // The file is hidden, so it cannot be replaced as usual.
      let file = try FileHandle(forWritingTo: folder.appendingPathComponent(name))
      try file.truncate(atOffset: 0)
      try file.write(contentsOf: Data("lost".utf8))
      try file.close()
    }
    let details = StoredEntry.Details(
      uid: 1000, name: "a", description: "", rule: "touch", created: 1, modified: 1, revision: UUID())
    let old = try StoredEntry("made-up", details: details, for: lost.unlocking)
    XCTAssertThrowsError(try chip.unlock(old.lock, handle: lost.handle))
    let next = try chip.create()
    let entry = try StoredEntry("made-up", details: details, for: next.unlocking)
    XCTAssertEqual(try entry.open(with: chip.unlock(entry.lock, handle: next.handle)), "made-up")
    try? chip.delete()
    XCTAssertThrowsError(try chip.unlock(entry.lock, handle: next.handle), "deleted beside the lost one")
    for name in new { try? FileManager.default.removeItem(at: folder.appendingPathComponent(name)) }
  }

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

  func testTheChipsKeyStaysInTheChip() throws {
    let name = try XCTUnwrap(keys.names().first)
    let text = try windows(
      "WindowsPowerShell\\v1.0\\powershell", "-NoProfile", "-Command",
      "Add-Type -AssemblyName System.Core; "
        + "$key = [Security.Cryptography.CngKey]::Open('\(name)', "
        + "(New-Object Security.Cryptography.CngProvider '\(keys.provider)')); "
        + "\"$($key.ExportPolicy) $($key.KeyUsage) $($key.KeySize)\"")
    XCTAssertEqual(text.trimmingCharacters(in: .whitespacesAndNewlines), "None Decryption 2048")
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
    // Another key under the name of the lost one.
    let wrong = ChipKeys(provider: keys.provider, name: "secret-test-\(UUID())")
    var key: win_key = 0
    let name = try XCTUnwrap(keys.names().first).replacingOccurrences(of: keys.name, with: wrong.name)
    XCTAssertEqual(win_key_create(wide(keys.provider), wide(name), &key), 0)
    win_key_free(key)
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
