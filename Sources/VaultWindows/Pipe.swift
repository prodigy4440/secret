import Foundation
import VaultCore
import WindowsCalls

/// One end of a connection. Each message starts with its length in four bytes, the lowest first.
final class Pipe: @unchecked Sendable {
  static let name = "\\\\.\\pipe\\\(ServiceAccount.name)"
  /// For setting up how somebody approves. Only administrators can open it.
  static let setupName = name + "Setup"

  struct Broken: Error { let code: UInt32 }

  private let pipe: OpaquePointer

  private init(_ open: (UnsafeMutablePointer<OpaquePointer?>) -> UInt32) throws {
    var new: OpaquePointer?
    let error = open(&new)
    guard error == 0, let new else { throw Broken(code: error) }
    pipe = new
  }
  deinit { win_pipe_free(pipe) }

  /// As Windows writes them in a protection.
  struct Clients: Hashable {
    let account: String
    static let users = Clients(account: "AU"), administrators = Clients(account: "BA")
    /// Only the vault's service itself.
    static let vault = Clients(account: ServiceAccount.sid)
  }

  /// Every signed-in user, or every administrator, may send and receive, but only the service may create a
  /// pipe with this name. The usual right to write would include that. The first one fails if somebody
  /// already did.
  static func listen(_ name: String, owner: String, for clients: Clients = .users, first: Bool) throws -> Pipe
  {
    let access = "O:\(owner)D:P(A;;0x120083;;;\(clients.account))(A;;FA;;;\(owner))"
    return try Pipe { win_pipe_listen(wide(name), wide(access), first ? 1 : 0, $0) }
  }

  /// Nothing has been sent when this fails because the other end is not `owner`.
  static func connect(_ name: String, owner: String, seconds: TimeInterval) throws -> Pipe {
    try Pipe { win_pipe_connect(wide(name), wide(owner), milliseconds(seconds), $0) }
  }

  private static func milliseconds(_ seconds: TimeInterval) -> UInt32 { UInt32(max(0, seconds) * 1000) }

  private static func check(_ error: UInt32) throws { if error != 0 { throw Broken(code: error) } }

  func accept() throws { try Self.check(win_pipe_accept(pipe)) }

  /// Waits for ever for the first byte if `patient`. The rest must then follow quickly.
  func receive(limit: Int, seconds: TimeInterval, patient: Bool = false) throws -> Data {
    let end = Service.clock() + seconds
    var size = [UInt8](repeating: 0, count: 4)
    try Self.check(win_pipe_read(pipe, &size, 1, patient ? .max : Self.milliseconds(seconds)))
    let left = { patient ? seconds : end - Service.clock() }
    try size.withUnsafeMutableBytes {
      try Self.check(win_pipe_read(pipe, $0.baseAddress! + 1, 3, Self.milliseconds(left())))
    }
    let count = size.reversed().reduce(0) { $0 << 8 | Int($1) }
    // Before any memory is set aside for it.
    guard 1...limit ~= count else { throw Failure("Unsupported message") }
    var data = Data(count: count)
    try data.withUnsafeMutableBytes {
      try Self.check(win_pipe_read(pipe, $0.baseAddress, UInt32(count), Self.milliseconds(left())))
    }
    return data
  }

  func send(_ data: Data, seconds: TimeInterval) throws {
    let size = (0..<4).map { UInt8(truncatingIfNeeded: data.count >> ($0 * 8)) }
    try write(Data(size) + data, seconds: seconds)
  }

  func write(_ data: Data, seconds: TimeInterval) throws {
    try data.withUnsafeBytes {
      try Self.check(win_pipe_write(pipe, $0.baseAddress, UInt32($0.count), Self.milliseconds(seconds)))
    }
  }

  /// The number of the program at the other end, known before it sends anything. A program can let another
  /// one connect for it, so this only slows down a flood. Zero if Windows does not say.
  var program: UInt32 { win_pipe_program(pipe) }

  /// The user who sent what was just received, as Windows reports it.
  func caller() throws -> Caller {
    var process: UInt32 = 0, level: UInt32 = 0
    var isAdministrator: Int32 = 0
    let (error, sid) = readText {
      win_pipe_caller(pipe, &$0, UInt32($0.count), &process, &level, &isAdministrator)
    }
    try Self.check(error)
    return Caller(
      sid: sid, process: Int32(bitPattern: process), isOnlyIdentified: level == 1,
      isAdministrator: isAdministrator != 0)
  }

  struct Caller {
    let sid: String
    let process: Int32
    let isOnlyIdentified: Bool
    /// With the rights of one, and not only an account that could get them.
    let isAdministrator: Bool
  }

  /// The other end of a pipe that `run` has passed on. `number` is its last argument.
  static func adopt(_ number: String) throws -> Pipe {
    guard let value = UInt(number), let handle = win_handle(bitPattern: value) else {
      throw Failure("Only the service starts this")
    }
    return try Pipe {
      $0.pointee = win_pipe_adopt(handle)
      return $0.pointee == nil ? 8 : 0
    }
  }

  /// Lets another start of this program answer. Afterwards, only that one has this end.
  func run(_ words: String, seconds: TimeInterval, memory: UInt64, stop: win_handle) throws {
    try Self.check(win_run_helper(pipe, wide(words), Self.milliseconds(seconds), memory, stop))
  }

  /// Something that will be answered later.
  final class Answer: @unchecked Sendable {
    private let event: win_handle
    private let lock = NSLock()
    private var data = Data()

    init() throws {
      guard let event = win_event_new() else { throw Failure("Windows has no resources left") }
      self.event = event
    }
    deinit { win_close(event) }

    func set(_ data: Data) {
      lock.withLock { self.data = data }
      win_event_set(event)
    }
    /// Fails if the other end closes first, or sends something without waiting.
    fileprivate func wait(_ pipe: OpaquePointer) throws -> Data {
      try Pipe.check(win_pipe_wait(pipe, event))
      return lock.withLock { data }
    }
  }
  func wait(for answer: Answer) throws -> Data { try answer.wait(pipe) }

  /// Ends whatever another thread waits for on this pipe.
  func cancel() { win_pipe_cancel(pipe) }
}
