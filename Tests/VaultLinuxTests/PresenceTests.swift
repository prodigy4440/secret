import Foundation
import LinuxCalls
import VaultCore
import VaultTesting
import XCTest

@testable import VaultLinux

/// Integration/linux.sh asks the real logind.
final class PresenceTests: XCTestCase {
  private typealias Session = Presence.Session

  func testWhoIsThere() {
    let gnome = Session(desktop: "ubuntu"), kde = Session(type: "x11", desktop: "KDE")
    let other = Session(desktop: "sway"), text = Session(type: "tty")
    let ssh = Session(type: "tty", isRemote: true), far = Session(isRemote: true, desktop: "gnome")
    func locked(_ session: Session) -> Session {
      var session = session
      session.isLocked = true
      return session
    }
    func behind(_ session: Session, _ state: String = "online") -> Session {
      var session = session
      session.state = state
      return session
    }
    let cases: [([Session], Bool?)] = [
      ([gnome], true), ([kde], true), ([gnome, ssh], true), ([gnome, text], true),
      // Nothing there would say that the screen is locked.
      ([other], nil), ([text], nil), ([ssh], nil), ([far], nil), ([other, ssh], nil),
      ([behind(gnome), text], nil), ([behind(gnome), ssh], nil),
      // "Locked" counts from everybody.
      ([locked(gnome)], false), ([locked(other)], false), ([locked(far)], false),
      ([locked(gnome), ssh], false),
      ([gnome, locked(kde)], false), ([locked(behind(gnome)), text], false),
      // Logged out, or another user is in front.
      ([], false), ([behind(gnome)], false), ([behind(gnome, "closing")], false),
      ([behind(ssh, "closing")], false),
    ]
    for (sessions, expected) in cases {
      XCTAssertEqual(Presence.isPresent(sessions), expected, "\(sessions)")
    }
  }

  /// For the fingerprint reader. Whoever is only logged in from elsewhere cannot touch it.
  func testOnlyWhoIsSurelyThereIsAtTheComputer() throws {
    let gnome = Session(desktop: "ubuntu")
    var locked = gnome, far = gnome
    (locked.isLocked, far.isRemote) = (true, true)
    for (session, expected) in [
      (gnome, true), (locked, false), (far, false), (Session(desktop: "sway"), false),
      (Session(type: "tty"), false),
    ] {
      if listener >= 0 { shutdown(listener, Int32(SHUT_RDWR)) }
      unlink(folder.appendingPathComponent("bus").path)
      let computer = try start([(1000, "user", session)])
      XCTAssertEqual(computer.isAtComputer(1000), expected, "\(session)")
      XCTAssertFalse(computer.isAtComputer(1001))
    }
    var computer = LinuxComputer(hasChip: false)
    computer.bus = { throw Failure("No logind") }
    XCTAssertFalse(computer.isAtComputer(1000))
  }

  func testWhatCanApproveHere() {
    let computer = LinuxComputer(hasChip: false)
    XCTAssertEqual(computer.securityKeys, [.securityKey])
    XCTAssertFalse(computer.usesTouchID)
    XCTAssertTrue(computer.usesTerminal)
  }

  // MARK: A bus that stands in for the real one

  private var folder: URL!
  private var listener: Int32 = -1
  override func setUpWithError() throws {
    folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try DiskFiles().makeFolder(folder)
  }
  override func tearDown() {
    if listener >= 0 { shutdown(listener, Int32(SHUT_RDWR)) }
    try? FileManager.default.removeItem(at: folder)
  }

  /// What other users can send in between.
  private struct Others: @unchecked Sendable {
    var messages: [Data] = []
    /// Whether they never stop, so that nothing else comes through.
    var isFlood: () -> Bool = { false }
  }

  /// Answers everybody with these sessions, or with nothing at some point.
  private func start(
    _ sessions: [(uid: UInt32, class: String, session: Session)], silentAt: String = "",
    others: Others = Others()
  ) throws -> LinuxComputer {
    let path = folder.appendingPathComponent("bus").path
    listener = try Connection.listen(path)
    let listener = listener
    Thread {
      while true {
        let socket = secret_accept(listener)
        guard socket >= 0 else { return _ = close(listener) }
        let connection = Connection(socket)
        Thread { try? Self.serve(connection, sessions, silentAt, others) }.start()
      }
    }.start()
    var computer = LinuxComputer(hasChip: false)
    // An answer that comes may take long on a busy computer.
    let seconds = silentAt.isEmpty ? 30 : 0.5
    computer.bus = { try SystemBus(path, listener: getuid(), seconds: seconds) }
    return computer
  }

  private static func serve(
    _ connection: Connection, _ sessions: [(uid: UInt32, class: String, session: Session)],
    _ silentAt: String,
    _ others: Others
  ) throws {
    let end = Service.clock() + 5
    func line() throws -> String {
      var line = Data()
      while line.last != 10 { line += try connection.read(1, until: end) }
      return String(decoding: line, as: UTF8.self)
    }
    let user = "\(getuid())".utf8.map { String($0, radix: 16) }.joined()
    guard try line() == "\0AUTH EXTERNAL \(user)\r\n" else { return }
    try connection.write(Data("OK 0123\r\n".utf8), until: end)
    guard try line() == "BEGIN\r\n" else { return }
    while true {
      var start = SystemBus.Reader(try connection.read(16, until: end))
      _ = try start.bytes(4)
      let (size, serial) = (Int(try start.number()), try start.number())
      _ = try connection.read((Int(try start.number()) + 7) / 8 * 8, until: end)
      let body = try connection.read(size, until: end)
      var reader = SystemBus.Reader(body), answer = SystemBus.Writer(), signature = "v"
      if serial <= 2 {
        signature = "s"
        answer.text(serial == 1 ? ":1.7" : login)
      } else if size == 0 {
        signature = "a(susso)"
        var items = SystemBus.Writer()
        for (index, one) in sessions.enumerated() {
          items.align(8)
          items.text("\(index)")
          items.number(one.uid)
          ["name", "seat0", "/s/\(index)"].forEach { items.text($0) }
        }
        answer.number(UInt32(items.data.count))
        answer.align(8)
        answer.data += items.data
      } else {
        _ = try reader.value(of: "s")
        let name = try reader.value(of: "s").text
        if name == silentAt { return }
        // Which session it is about does not matter, as tests with several give them the same facts.
        let one = sessions[0]
        func text(_ text: String) {
          answer.signature("s")
          answer.text(text)
        }
        func bool(_ bool: Bool) {
          answer.signature("b")
          answer.number(bool ? 1 : 0)
        }
        switch name {
        case "Class": text(one.class)
        case "Type": text(one.session.type)
        case "State": text(one.session.state)
        case "Desktop": text(one.session.desktop)
        case "Remote": bool(one.session.isRemote)
        default: bool(one.session.isLocked)
        }
      }
      while others.isFlood(), serial > 1 {
        for message in others.messages { try connection.write(message, until: end) }
      }
      for message in others.messages { try connection.write(message, until: end) }
      let sender = serial <= 2 ? "org.freedesktop.DBus" : login
      try connection.write(message(2, serial, signature, answer.data, from: sender), until: end)
    }
  }

  /// The connection of logind.
  private static let login = ":1.4"

  /// `extra` is one more field, of a type that no answer has.
  private static func message(
    _ type: UInt8, _ serial: UInt32, _ signature: String, _ body: Data, from sender: String,
    extra: Data = Data()
  ) -> Data {
    var fields = SystemBus.Writer()
    fields.data = Data([5])
    fields.signature("u")
    fields.number(serial)
    fields.align(8)
    fields.data += [8]
    fields.signature("g")
    fields.signature(signature)
    fields.align(8)
    fields.data += [7]
    fields.signature("s")
    fields.text(sender)
    if !extra.isEmpty {
      fields.align(8)
      fields.data += extra
    }
    var message = SystemBus.Writer()
    message.data = Data([UInt8(ascii: "l"), type, 0, 1])
    message.number(UInt32(body.count))
    message.number(99)
    message.number(UInt32(fields.data.count))
    message.data += fields.data
    message.align(8)
    return message.data + body
  }

  /// The numbers in the other order, as a sender may choose. `answer` must not be able to read more.
  private static func swapped(_ message: Data) -> Data {
    var bytes = [UInt8](message)
    bytes[0] = UInt8(ascii: "B")
    for start in [4, 8, 12] { bytes[start..<start + 4].reverse() }
    return Data(bytes)
  }

  /// Everything that another user could try, for every call that is made.
  private static func strange() -> [Data] {
    var no = SystemBus.Writer()
    no.signature("b")
    no.number(0)
    // A field that nobody knows, with a list of numbers.
    let unknown = Data([200, 2]) + Data("ai".utf8) + [0, 0, 0, 0, 0, 0, 0, 0]
    var all = [
      message(4, 0, "s", Data(), from: ":1.9"), message(4, 0, "s", Data(), from: ":1.9", extra: unknown),
    ]
    all += [Data(count: 3 << 20), Data(count: 200)].flatMap {
      [message(4, 0, "ay", $0, from: ":1.9"), swapped(message(4, 0, "ay", $0, from: ":1.9"))]
    }
    for serial in UInt32(1)...12 {
      // The first is a signal that looks like an answer. The bus lets nobody send the others.
      all.append(message(4, serial, "v", no.data, from: ":1.9"))
      for sender in [":1.9", "org.freedesktop.login1"] {
        all += [2, 3].map { message($0, serial, "v", no.data, from: sender) }
      }
      all.append(message(2, serial, "v", no.data, from: ":1.9", extra: unknown))
      all.append(message(3, serial, "v", Data(count: 2 << 20), from: ":1.9"))
    }
    return all
  }

  /// gdm opens the session before it knows the name of the desktop, so logind never learns it.
  func testADesktopWithoutAName() {
    func answer(_ sessions: [Session], runs: Bool = true) -> Bool? {
      Presence.isPresent(sessions, showsDesktop: { runs })
    }
    let gnome = Session(), text = Session(type: "tty"), ssh = Session(type: "tty", isRemote: true)
    let locked = Session(isLocked: true), behind = Session(state: "online")
    XCTAssertEqual(answer([gnome]), true)
    XCTAssertEqual(answer([gnome, text, ssh]), true)
    XCTAssertNil(answer([gnome], runs: false))
    XCTAssertEqual(answer([locked]), false)
    XCTAssertEqual(answer([locked, ssh]), false)
    XCTAssertEqual(answer([behind]), false)
    XCTAssertNil(answer([behind, ssh]))
    XCTAssertEqual(answer([]), false)
    XCTAssertNil(answer([text]))
    // It was only seen with Wayland, and at the screen.
    XCTAssertNil(answer([Session(type: "x11")]))
    XCTAssertNil(answer([Session(isRemote: true)]))
    // Another name is an answer too.
    XCTAssertNil(answer([Session(desktop: "sway")]))
    // Nobody can tell to which one the desktop belongs.
    for other in [gnome, behind, Session(type: "x11"), Session(isRemote: true), Session(desktop: "sway")] {
      XCTAssertNil(answer([gnome, other]))
    }
  }

  func testFindsTheDesktopOfTheUser() throws {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: root) }
    func runs(_ uid: UserID = 1000) -> Bool { Presence.showsDesktop(uid, in: root.path) }
    func unit(_ name: String, user: UserID = 1000, slice: String = "session.slice", _ events: String) throws {
      let folder = root.appendingPathComponent(
        "user.slice/user-\(user).slice/user@\(user).service/\(slice)/\(name)")
      try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
      try Data(events.utf8).write(to: folder.appendingPathComponent("cgroup.events"))
    }
    let shell = "org.gnome.Shell@wayland.service", runningNow = "populated 1\nfrozen 0\n"
    XCTAssertFalse(runs(), "nothing to read")
    try unit("gnome-shell.service", runningNow)
    try unit(shell, slice: "app.slice", runningNow)
    try unit(shell, user: 1001, runningNow)
    XCTAssertFalse(runs())
    XCTAssertTrue(runs(1001))
    try unit(shell, "populated 0\nfrozen 0\n")
    XCTAssertFalse(runs(), "it has ended")
    try unit(shell, "")
    XCTAssertFalse(runs())
    try unit(shell, runningNow)
    XCTAssertTrue(runs())
  }

  func testMessagesOfOtherUsersChangeNothing() throws {
    let locked = Session(desktop: "gnome", isLocked: true)
    for (session, expected) in [(Session(desktop: "gnome"), true), (locked, false)] {
      var computer = try start([(1000, "user", session)], others: Others(messages: Self.strange()))
      computer.bus = { [path = folder.appendingPathComponent("bus").path] in
        // The large ones take a while on a slow computer.
        try SystemBus(path, listener: getuid(), seconds: 30)
      }
      XCTAssertEqual(computer.isPresent(1000), expected)
      stop()
    }
  }

  func testAFloodTakesNoLongerAndLoosensNothing() throws {
    final class Flood: @unchecked Sendable {
      private let lock = NSLock()
      private var value = false
      var isOn: Bool {
        get { lock.withLock { value } }
        set { lock.withLock { value = newValue } }
      }
    }
    let small = Self.message(4, 0, "s", Data(), from: ":1.9")
    let large = Self.message(4, 0, "ay", Data(count: 3 << 20), from: ":1.9")
    let locked = Session(desktop: "gnome", isLocked: true)
    for (session, during) in [(Session(desktop: "gnome"), nil), (locked, false)] as [(Session, Bool?)] {
      for message in [small, large] {
        let flood = Flood()
        let others = Others(messages: [message], isFlood: { flood.isOn })
        var computer = try start([(1000, "user", session)], others: others)
        computer.bus = { [path = folder.appendingPathComponent("bus").path] in
          try SystemBus(path, listener: getuid(), seconds: flood.isOn ? 0.5 : 30)
        }
        XCTAssertEqual(computer.isPresent(1000), !session.isLocked)
        flood.isOn = true
        let before = Service.clock()
        XCTAssertEqual(computer.isPresent(1000), during, "somebody who was away still is")
        XCTAssertNil(computer.isPresent(1001), "nothing was known about this one")
        XCTAssertLessThan(Service.clock(), before + 4)
        flood.isOn = false
        XCTAssertEqual(computer.isPresent(1000), !session.isLocked)
        stop()
      }
    }
  }

  func testSomebodyWhoCameBackIsNoLongerAway() throws {
    var computer = try start([(1001, "user", Session(desktop: "gnome"))])
    XCTAssertEqual(computer.isPresent(1000), false)
    let bus = computer.bus
    computer.bus = { throw Connection.NotRunning() }
    XCTAssertEqual(computer.isPresent(1000), false)
    stop()
    _ = try start([(1000, "user", Session(type: "tty", isRemote: true))])
    computer.bus = bus
    XCTAssertNil(computer.isPresent(1000))
    computer.bus = { throw Connection.NotRunning() }
    XCTAssertNil(computer.isPresent(1000))
  }

  /// The bus itself answers for a program that is gone.
  func testAnErrorOfTheBusIsNoticedAtOnce() throws {
    let error = Self.message(3, 3, "s", Data(), from: "org.freedesktop.DBus")
    var computer = try start(
      [(1000, "user", Session(desktop: "gnome"))], others: Others(messages: [error]))
    computer.bus = { [path = folder.appendingPathComponent("bus").path] in
      try SystemBus(path, listener: getuid(), seconds: 30)
    }
    let before = Service.clock()
    XCTAssertNil(computer.isPresent(1000))
    XCTAssertLessThan(Service.clock(), before + 15)
  }

  private func stop() {
    shutdown(listener, Int32(SHUT_RDWR))
    listener = -1
    unlink(folder.appendingPathComponent("bus").path)
  }

  func testAskingTheBus() throws {
    let locked = Session(desktop: "gnome", isLocked: true)
    for (sessions, expected) in [
      ([(1000, "user", Session(desktop: "gnome"))], true), ([(1000, "user", locked)], false),
      ([(1000, "user", Session(desktop: "gnome")), (1000, "user", Session())], true),
      ([(1000, "user", Session(type: "tty", isRemote: true))], nil),
      // Another user, and the screen where users log in.
      ([(1001, "user", Session(desktop: "gnome"))], false),
      ([(1000, "greeter", Session(desktop: "gnome"))], false),
    ] as [([(uid: UInt32, class: String, session: Session)], Bool?)] {
      let computer = try start(sessions)
      XCTAssertEqual(computer.isPresent(1000), expected, "\(sessions)")
      stop()
    }
  }

  func testABusThatDoesNotAnswer() throws {
    let computer = try start([(1000, "user", Session(desktop: "gnome"))], silentAt: "State")
    let before = Service.clock()
    XCTAssertNil(computer.isPresent(1000))
    XCTAssertLessThan(Service.clock(), before + 2)
    var missing = computer
    missing.bus = { try SystemBus("/nowhere", listener: 0, seconds: 0.5) }
    XCTAssertNil(missing.isPresent(1000))
    // Anybody can listen somewhere, but only root is the system.
    missing.bus = { [path = folder.appendingPathComponent("bus").path] in
      try SystemBus(path, listener: getuid() + 1, seconds: 0.5)
    }
    XCTAssertNil(missing.isPresent(1000))
  }

  /// The queue of its socket is full, and it accepts nobody.
  func testABusThatAcceptsNobody() throws {
    let path = folder.appendingPathComponent("bus").path
    listener = try Connection.listen(path)
    XCTAssertEqual(Foundation.listen(listener, 0), 0)
    var waiting: [Connection] = []
    while let one = try? Connection.open(path, account: getuid(), seconds: 0.1) { waiting.append(one) }
    XCTAssertFalse(waiting.isEmpty)
    var computer = LinuxComputer(hasChip: false)
    computer.bus = { try SystemBus(path, listener: getuid(), seconds: 0.5) }
    let done = expectation(description: "answered"), before = Service.clock()
    Thread.detachNewThread { [computer] in
      XCTAssertNil(computer.isPresent(1000))
      done.fulfill()
    }
    wait(for: [done], timeout: 30)
    XCTAssertGreaterThan(Service.clock(), before + 0.4, "the queue was not full, so this proves nothing")
    XCTAssertLessThan(Service.clock(), before + 5)
    withExtendedLifetime(waiting) {}
  }

  func testDamagedAnswers() {
    for bytes in [[], [1], [255, 255, 255, 255], [4, 0, 0, 0, 65], [255, 255, 255, 127, 65, 0]] as [[UInt8]] {
      for signature in ["s", "v", "a(susso)", "x"] {
        var reader = SystemBus.Reader(Data(bytes))
        XCTAssertThrowsError(try reader.value(of: signature), "\(bytes) \(signature)")
      }
    }
  }

  // MARK: Sleep

  /// While the computer sleeps, only one of its two clocks goes on.
  func testSleepLocksAVaultWithoutAChip() throws {
    final class Clocks: @unchecked Sendable { var awake = 1000.0, all = 1500.0 }
    let clocks = Clocks()
    var computer = LinuxComputer(hasChip: false)
    computer.clock = { $0 == CLOCK_BOOTTIME ? clocks.all : clocks.awake }
    computer.bus = { throw Connection.NotRunning() }
    XCTAssertEqual(computer.secondsAsleep(), 500)

    let user = Peer(uid: 1000, connection: UUID()), right = Data("a made-up passphrase".utf8)
    let service = Service(
      vault: try Vault(root: folder.appendingPathComponent("vault"), sealing: true),
      web: .helper { throw Connection.NotRunning() }, clock: { clocks.all }, date: Date.init,
      maximumEntries: 10, computer: computer)
    func send(_ message: ClientMessage, from peer: Peer? = nil) throws -> ServiceMessage {
      try Wire.decode(ServiceMessage.self, from: service.handle(Wire.encode(message), from: peer ?? user))
    }
    func isLocked() throws -> Bool {
      let reply = try send(.request(.list(after: "")))
      if case .locked = reply { return true }
      guard case .entries = reply else { throw Failure("Unexpected: \(reply)") }
      return false
    }
    let admin = Peer(uid: 0, connection: UUID())
    let create = ClientMessage.asUser(1000, .request(.propose(.create(right))))
    guard case .proposed(let code) = try send(create, from: admin) else { return XCTFail("Not proposed") }
    _ = try send(.proposal(uid: 1000, code: code), from: admin)
    XCTAssertEqual(try send(.confirm(uid: 1000, code: code), from: admin), .done)
    XCTAssertEqual(try send(.unlock(right)), .done)
    clocks.awake += 600
    clocks.all += 600
    XCTAssertFalse(try isLocked(), "nobody knows about the screen, but only ten minutes have passed")
    clocks.all += 5
    XCTAssertTrue(try isLocked(), "it slept for five seconds")
    XCTAssertEqual(try send(.unlock(right)), .done)
    clocks.awake += 901
    clocks.all += 901
    XCTAssertTrue(try isLocked(), "after 15 minutes")
  }
}
