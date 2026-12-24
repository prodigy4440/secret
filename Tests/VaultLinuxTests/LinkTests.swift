import Foundation
import LinuxCalls
import VaultCore
import VaultTesting
import XCTest

@testable import VaultLinux

/// The connection, within one process. Only Integration/linux.sh can test who is recognised.
final class LinkTests: XCTestCase {
  private var root: URL!
  private var service: Service!
  private var host: ServiceHost!
  private let computer = PretendComputer()
  private let status = ClientMessage.status

  override func setUpWithError() throws {
    root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try DiskFiles().makeFolder(root)
    computer.present = [getuid()]
    try start(key: nil)
  }
  override func tearDown() {
    host.stop()
    try? FileManager.default.removeItem(at: root)
  }

  private var path: String { root.appendingPathComponent("socket").path }

  private func start(key: ServiceKey?, setting: String = "0") throws {
    host?.stop()
    unlink(path)
    let file = root.appendingPathComponent("suid_dumpable")
    try Data(setting.utf8).write(to: file)
    computer.hasChip = key != nil
    let refusing = Web(
      fetch: { _, _, _ in throw Failure("No network") }, send: { _, _, _, _ in throw Failure("No network") })
    service = Service(
      vault: try LinuxService.vault(root.appendingPathComponent("vault"), key: key), web: refusing,
      clock: Service.clock, date: Date.init, maximumEntries: 100, computer: computer)
    host = ServiceHost(
      service: service, listener: try Connection.listen(path), group: nil, key: key, setting: file)
    host.start()
  }

  private func connect() throws -> Connection { try Connection.open(path, account: getuid()) }
  private func client() throws -> ServiceClient { ServiceLink(try connect()).client() }
  private func ask(_ connection: Connection) throws {
    try connection.send(Wire.encode(status), seconds: 60)
    let reply = try connection.receive(limit: Wire.limit, start: 60, seconds: 60)
    guard case .status = try Wire.decode(ServiceMessage.self, from: reply) else {
      return XCTFail("Unexpected answer")
    }
  }
  private func waitUntil(_ text: String, line: UInt = #line, _ isTrue: () -> Bool) {
    let end = Date().addingTimeInterval(60)
    while !isTrue(), Date() < end { usleep(10_000) }
    XCTAssertTrue(isTrue(), text, line: line)
  }
  private func assertClosed(_ connection: Connection, _ text: String, line: UInt = #line) {
    XCTAssertThrowsError(try connection.receive(limit: 100, start: 60, seconds: 60), text, line: line) {
      XCTAssertTrue($0 is Connection.Closed, "\(text): \($0)", line: line)
    }
  }

  func testFinishesWhatItIsDoingBeforeItEnds() throws {
    let busy = try connect(), idle = try connect()
    try ask(idle)
    // The passphrase is made slow to guess, so this takes a moment.
    let slow = ClientMessage.request(.propose(.create(Data("a made-up passphrase".utf8))))
    try busy.send(Wire.encode(slow), seconds: 5)
    usleep(50_000)
    let began = Service.clock()
    host.finish(seconds: 30)
    XCTAssertLessThan(Service.clock() - began, 20)
    // The answer was sent before that returned.
    XCTAssertNoThrow(try busy.receive(limit: Wire.limit, start: 0.1, seconds: 1))
    try? idle.send(Wire.encode(status), seconds: 5)
    assertClosed(idle, "begins nothing new")
    assertClosed(try connect(), "accepts nobody new")
  }

  /// Before each, the user is written down, so that nobody can lose a vault without noticing it.
  func testKnowsWhichMessageMakesAVault() throws {
    func user(_ message: ClientMessage) throws -> UserID? {
      ServiceLink.confirmed(in: try Wire.encode(message))
    }
    let confirm = ClientMessage.confirm(uid: 1234, code: "made-up")
    XCTAssertEqual(try user(confirm), 1234)
    XCTAssertEqual(try user(.asUser(1234, confirm)), 1234)
    XCTAssertNil(try user(status))
    XCTAssertNil(try user(.asUser(1234, status)))
    XCTAssertNil(ServiceLink.confirmed(in: Data()))
  }

  func testMessagesInTurn() throws {
    let client = try client()
    for _ in 0..<3 {
      guard case .status(_, let enrolled, _) = try client.send(status) else { return XCTFail() }
      XCTAssertFalse(enrolled)
    }
    XCTAssertEqual(host.connections(uid: getuid()), 1)
  }

  func testAMessageCanArriveInPieces() throws {
    let connection = try connect()
    let message = try Wire.encode(status)
    var length = UInt32(message.count).bigEndian
    for byte in Data(bytes: &length, count: 4) + message {
      XCTAssertEqual(
        withUnsafeBytes(of: byte) { Foundation.send(connection.socket, $0.baseAddress, 1, 0) }, 1)
      usleep(500)
    }
    let reply = try connection.receive(limit: Wire.limit, start: 60, seconds: 60)
    XCTAssertNoThrow(try Wire.decode(ServiceMessage.self, from: reply))
  }

  func testLargestMessage() throws {
    var pair = [Int32](repeating: 0, count: 2)
    XCTAssertEqual(socketpair(AF_UNIX, Int32(SOCK_STREAM.rawValue), 0, &pair), 0)
    let (one, two) = (Connection(pair[0]), Connection(pair[1]))
    let message = Data((0..<Wire.limit).map { UInt8(truncatingIfNeeded: $0) })
    let done = expectation(description: "sent")
    DispatchQueue.global().async {
      XCTAssertNotNil(try? one.send(message, seconds: 60))
      done.fulfill()
    }
    XCTAssertEqual(try two.receive(limit: Wire.limit, start: 60, seconds: 60), message)
    wait(for: [done], timeout: 5)
  }

  func testATooLargeMessageEndsOnlyItsConnection() throws {
    let bad = try connect(), good = try connect()
    var length = UInt32(Wire.limit + 1).bigEndian
    XCTAssertEqual(Foundation.send(bad.socket, &length, 4, 0), 4)
    assertClosed(bad, "too large")
    try ask(good)
  }

  /// A connection may wait as long as it wants before a message, but not in the middle of one.
  func testAnUnfinishedMessageTimesOut() throws {
    host.messageSeconds = 0.3
    let slow = try connect(), idle = try connect()
    XCTAssertEqual(Foundation.send(slow.socket, [0, 0, 0, 9, 1] as [UInt8], 5, 0), 5)
    assertClosed(slow, "unfinished")
    try ask(idle)
  }

  /// Somebody who reads no answers must not keep a thread for ever.
  func testAnUnreadAnswerTimesOut() throws {
    var pair = [Int32](repeating: 0, count: 2)
    XCTAssertEqual(socketpair(AF_UNIX, Int32(SOCK_STREAM.rawValue), 0, &pair), 0)
    let (one, two) = (Connection(pair[0]), Connection(pair[1]))
    XCTAssertThrowsError(try one.send(Data(count: 8_000_000), seconds: 0.2)) {
      XCTAssertTrue($0 is Connection.TooSlow, "\($0)")
    }
    withExtendedLifetime(two) {}
  }

  /// Also if there is always more to read, as from somebody who never stops.
  func testReadingEndsInTime() throws {
    var pair = [Int32](repeating: 0, count: 2)
    XCTAssertEqual(socketpair(AF_UNIX, Int32(SOCK_STREAM.rawValue), 0, &pair), 0)
    let (one, two) = (Connection(pair[0]), Connection(pair[1]))
    try one.write(Data(count: 100), until: Service.clock() + 5)
    XCTAssertThrowsError(try two.skip(100, until: Service.clock())) {
      XCTAssertTrue($0 is Connection.TooSlow, "\($0)")
    }
  }

  func testAClosedConnectionIsNoticed() throws {
    var connection: Connection? = try connect()
    try ask(connection!)
    XCTAssertEqual(host.connections(uid: getuid()), 1)
    connection = nil
    waitUntil("forgotten") { host.connections(uid: getuid()) == 0 }
  }

  func testTheLeastRecentlyUsedConnectionGives() throws {
    let all = try (0..<Connections.maximum).map { _ in try connect() }
    for connection in all { try ask(connection) }
    try ask(all[0])
    let new = try connect()
    try ask(new)
    assertClosed(all[1], "the least recently used one")
    try ask(all[0])
    withExtendedLifetime(all) {
      XCTAssertEqual(host.connections(uid: getuid()), Connections.maximum)
    }
  }

  func testNothingIsAnsweredWithoutTheProtectionOfTheSystem() throws {
    try start(key: nil, setting: "1")
    assertClosed(try connect(), "debuggers could read secret")
  }

  func testStoppingClosesEverything() throws {
    let connection = try connect()
    try ask(connection)
    host.stop()
    assertClosed(connection, "stopped")
    XCTAssertThrowsError(try connect())
  }

  func testTheClientStopsAfterATimeout() throws {
    // Nobody accepts on this one.
    let other = root.appendingPathComponent("silent").path
    let listener = try Connection.listen(other)
    defer { close(listener) }
    let client = ServiceLink(try Connection.open(other, account: getuid())).client()
    client.seconds = 0.2
    XCTAssertThrowsError(try client.send(status)) { XCTAssertTrue($0 is Unanswered, "\($0)") }
    // An answer that comes later must not be taken for the answer to another question.
    XCTAssertThrowsError(try client.send(status)) { XCTAssertTrue($0 is Unanswered, "\($0)") }
  }

  /// A program connects only once, but `secret_lock` of the MCP server must still end its approvals.
  func testAnApprovalEndsWithItsClient() throws {
    let key = ServiceKey(secret: Data(repeating: 7, count: 32))
    try start(key: key)
    let own = SoftwareKeys(), chip = try key.keys(for: getuid())
    try Vault(root: root.appendingPathComponent("vault"), sealing: true).enroll(
      UserKeys(
        signing: own.record.signing, signingHandle: own.record.signingHandle, unlocking: chip.unlocking,
        unlockingHandle: chip.unlockingHandle), uid: getuid())
    let link = ServiceLink(try connect())
    var client: ServiceClient? = link.client()
    guard case .challenge = try client?.send(.request(.check)) else { return XCTFail("Not asked") }
    XCTAssertEqual(try client?.send(.waiting), .done)
    client = link.client()
    guard case .failed = try client?.send(.waiting) else { return XCTFail("Still waiting") }
    XCTAssertEqual(host.connections(uid: getuid()), 1)
  }

  func testTheCallerIsTheProcessThatConnected() throws {
    let listener = try Connection.listen(root.appendingPathComponent("own").path)
    defer { close(listener) }
    let connection = try Connection.open(root.appendingPathComponent("own").path, account: getuid())
    let accepted = Connection(secret_accept(listener))
    let caller = try VerifiedCaller(accepted.socket, group: nil)
    XCTAssertEqual(caller.uid, getuid())
    XCTAssertEqual(caller.process, getpid())
    XCTAssertTrue(caller.isRunning)
    XCTAssertThrowsError(try VerifiedCaller(accepted.socket, group: getgid() + 1))
    XCTAssertThrowsError(try VerifiedCaller(accepted.socket, group: 0))
    XCTAssertThrowsError(try Connection.open(root.appendingPathComponent("own").path, account: getuid() + 1))
    withExtendedLifetime(connection) {}
  }

  /// A program can connect, give the connection to another one and end. Its number may then belong to a
  /// program in another terminal.
  func testNothingIsAnsweredAfterTheCallerEnded() throws {
    let listener = try Connection.listen(root.appendingPathComponent("own").path)
    defer { close(listener) }
    // The first process connects. Its child asks once while the first one is there, and once afterwards.
    let script = """
      use IO::Socket::UNIX; $| = 1;
      my $service = IO::Socket::UNIX->new($ARGV[0]) or die; my $own = IO::Socket::UNIX->new($ARGV[1]) or die;
      sub ask { syswrite $service, pack("N", length $ARGV[2]) . $ARGV[2]; return sysread $service, my $reply, 65536 }
      my $parent = $$; my $first = ask();
      if (fork) { sysread $own, my $go, 1; exit }
      close $own; select undef, undef, undef, 0.01 while getppid() == $parent;
      print $first ? "answered " : "refused ", ask() ? "answered" : "refused";
      """
    let program = Process(), output = Pipe()
    program.executableURL = URL(fileURLWithPath: "/usr/bin/perl")
    program.arguments = [
      "-e", script, path, root.appendingPathComponent("own").path,
      String(decoding: try Wire.encode(status), as: UTF8.self),
    ]
    program.standardOutput = output
    try program.run()
    let accepted = Connection(secret_accept(listener))
    let caller = try VerifiedCaller(accepted.socket, group: nil)
    try XCTSkipIf(caller.handle == nil, "This kernel cannot tell")
    XCTAssertTrue(caller.isRunning)
    XCTAssertEqual(Foundation.send(accepted.socket, "x", 1, 0), 1)
    program.waitUntilExit()
    XCTAssertFalse(caller.isRunning)
    let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    XCTAssertEqual(text, "answered refused")
  }

  func testAllUsersTogetherAreLimited() throws {
    XCTAssertEqual(host.maximumTotal, 1024)
    host.maximumTotal = 2
    let first = try connect(), second = try connect()
    for connection in [first, second] { try ask(connection) }
    assertClosed(try connect(), "one too many")
    first.shut()
    waitUntil("one is gone") { host.connections(uid: getuid()) == 1 }
    let end = Date().addingTimeInterval(60)
    // It is counted a moment longer.
    while (try? ask(connect())) == nil, Date() < end { usleep(10_000) }
    XCTAssertLessThan(Date(), end)
    try ask(second)
  }

  func testOnlyAnOldKernelMayNotShowTheProcess() throws {
    let refused = Denied("no")
    XCTAssertNil(try VerifiedCaller.handle(-1, error: ENOPROTOOPT, refused))
    for error in [ESRCH, EINVAL, ENODATA, EMFILE, 0] {
      XCTAssertThrowsError(try VerifiedCaller.handle(-1, error: error, refused), "\(error)")
    }
  }

  // MARK: Keys

  private let list = ClientMessage.request(.list(after: ""))
  private func isListed(_ reply: ServiceMessage) -> Bool {
    if case .entries = reply { return true }
    return false
  }

  func testTheKeyOfTheComputerOpensTheVaultAfterEveryStart() throws {
    let key = ServiceKey(secret: Data(repeating: 7, count: 32))
    try start(key: key)
    try key.enroll(getuid(), in: Vault(root: root.appendingPathComponent("vault"), sealing: true))
    XCTAssertTrue(isListed(try client().send(list)), "nobody has to do anything for it")
    try start(key: key)
    XCTAssertTrue(isListed(try client().send(list)))
  }

  func testALostKeyIsReportedAndDeletesNothing() throws {
    let key = ServiceKey(secret: Data(repeating: 7, count: 32))
    try start(key: key)
    try key.enroll(getuid(), in: Vault(root: root.appendingPathComponent("vault"), sealing: true))
    XCTAssertTrue(isListed(try client().send(list)))
    let before = try contents()
    for wrong in [nil, ServiceKey(secret: Data(repeating: 8, count: 32))] {
      try start(key: wrong)
      let client = try client()
      guard case .failed(let text, _) = try client.send(list) else { return XCTFail("Not refused") }
      XCTAssertEqual(text, ServiceKey.lost)
      // Not even a new vault without a chip can take its place.
      let new = ClientMessage.request(.propose(.create(Data("a made-up passphrase".utf8))))
      guard case .failed = try client.send(new) else { return XCTFail("A new vault was made") }
      XCTAssertEqual(try contents(), before)
    }
    try start(key: key)
    XCTAssertTrue(isListed(try client().send(list)))
  }

  private func contents() throws -> [String: Data] {
    let vault = root.appendingPathComponent("vault")
    let all = FileManager.default.enumerator(atPath: vault.path)!.compactMap { $0 as? String }
    var found: [String: Data] = [:]
    for name in all where !name.contains("history") {
      found[name] = (try? Data(contentsOf: vault.appendingPathComponent(name))) ?? Data()
    }
    return found
  }

  /// The first setup comes right after the vault was made, so nobody else has opened it yet.
  func testOpensTheVaultOfTheUserThatAnAdministratorSetsUp() throws {
    let key = ServiceKey(secret: Data(repeating: 7, count: 32)), user = getuid() == 0 ? 501 : getuid()
    computer.present = [user]
    computer.usesTouchID = false
    try start(key: key)
    try key.enroll(user, in: LinuxService.vault(root.appendingPathComponent("vault"), key: key))
    func send(_ message: ClientMessage, as uid: UserID) throws -> ServiceMessage {
      var reply = Data()
      ServiceHost.answer(service, key)(try Wire.encode(message), Peer(uid: uid, connection: UUID())) {
        reply = $0
      }
      return try Wire.decode(ServiceMessage.self, from: reply)
    }
    let ways = ClientMessage.asUser(user, .request(.ways))
    guard case .failed(_, denied: true) = try send(ways, as: user) else {
      return XCTFail("Not an administrator")
    }
    XCTAssertEqual(try send(ways, as: 0), .ways(touchID: false, passphrase: false))
  }

  /// On a Mac, the chip of the user makes the key of every credential. Here only the service can.
  func testTheServiceOpensWhatWasApproved() throws {
    let key = ServiceKey(secret: Data(repeating: 7, count: 32))
    try start(key: key)
    try key.enroll(getuid(), in: Vault(root: root.appendingPathComponent("vault"), sealing: true))
    let right = Data("a made-up passphrase".utf8)
    let client = try client()
    client.seconds = 60
    let reply = try client.send(.request(.propose(.passphrase(right))))
    guard case .proposed(let code) = reply else { return XCTFail("\(reply)") }
    try confirm(code)
    func ask(_ request: ServiceRequest) throws -> ServiceMessage {
      try client.perform(
        request,
        prove: { challenge, _ in
          Proof(id: challenge.id, passphrase: right, keys: challenge.locks.map { _ in Data() })
        }, unlock: { _, _ in Data() })
    }
    let new = ServiceRequest.add(name: "app/key", value: "value-one", description: "", rule: "touch")
    XCTAssertEqual(try ask(new), .done)
    XCTAssertEqual(try ask(.verify(name: "app/key", value: "value-one", key: Data())), .done)
    XCTAssertEqual(try ask(.read(names: ["app/key"], purpose: .show)), .values(["value-one"]))
  }

  private func confirm(_ code: String) throws {
    let admin = Peer(uid: 0, connection: UUID())
    func send(_ message: ClientMessage) throws -> ServiceMessage {
      try Wire.decode(ServiceMessage.self, from: service.handle(Wire.encode(message), from: admin))
    }
    _ = try send(.proposal(uid: getuid(), code: code))
    XCTAssertEqual(try send(.confirm(uid: getuid(), code: code)), .done)
  }

  /// Without a chip, the shared passphrase lock does everything.
  func testWithoutAChipThePassphraseOpensTheVault() throws {
    let right = Data("a made-up passphrase".utf8)
    let client = try client()
    client.seconds = 60
    let reply = try client.send(.request(.propose(.create(right))))
    guard case .proposed(let code) = reply else { return XCTFail("\(reply)") }
    try confirm(code)
    var notes: [String?] = []
    client.askPassphrase = {
      notes.append($0)
      return $0 == nil ? Data("a wrong passphrase".utf8) : right
    }
    XCTAssertTrue(isListed(try client.send(list)))
    XCTAssertEqual(notes, [nil, "That was not the right passphrase."])
  }
}
