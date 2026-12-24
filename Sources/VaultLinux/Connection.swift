import Foundation
import LinuxCalls
import VaultCore

/// One end of a connection between `secret` and the service. Every message is its length in four bytes,
/// and then its content.
package final class Connection: @unchecked Sendable {
  /// The other end closed the connection.
  struct Closed: Error {}
  struct TooSlow: Error {}
  struct NotRunning: Error, CustomStringConvertible {
    let description = "The secret service is not running. Run secret service status"
  }

  package let socket: Int32

  package init(_ socket: Int32) { self.socket = socket }
  deinit { close(socket) }

  // MARK: Opening

  /// Connects, and makes sure that the service is at the other end before anything is sent. `account` is
  /// the service's own.
  package static func open(_ path: String, account: UserID, seconds: TimeInterval = 10) throws -> Connection {
    let connection = Connection(try stream())
    // Connecting waits while too many others do, and for ever if the other end accepts nobody. This limits
    // it, and changes nothing else, because `read` and `write` never let the system wait.
    var limit = timeval()
    limit.tv_sec = Int(seconds)
    limit.tv_usec = max(1, Int((seconds - floor(seconds)) * 1e6))
    guard
      setsockopt(
        connection.socket, SOL_SOCKET, SO_SNDTIMEO, &limit, socklen_t(MemoryLayout<timeval>.size)) == 0
    else { throw Failure("Cannot open a connection") }
    guard try withAddress(path, { Foundation.connect(connection.socket, $0, $1) }) == 0 else {
      switch errno {
      case EAGAIN: throw Failure("The secret service is busy. Try again")
      case EPERM, EACCES: throw Denied(ThisProgram.sandboxed)
      default: throw NotRunning()
      }
    }
    var process: pid_t = 0
    var uid: uid_t = 0
    var gid: gid_t = 0
    // The kernel records who listens. systemd, which is root, does so for a service that it has yet to
    // start. No program of the user can be either.
    guard secret_peer(connection.socket, &process, &uid, &gid) == 0, uid == account || uid == 0 else {
      throw Denied("Another program is in the place of the secret service")
    }
    return connection
  }

  /// Only tests listen themselves. Otherwise systemd does.
  package static func listen(_ path: String) throws -> Int32 {
    let socket = try stream()
    guard try withAddress(path, { bind(socket, $0, $1) }) == 0, Foundation.listen(socket, 64) == 0 else {
      close(socket)
      throw Failure("Cannot open the socket of the service")
    }
    return socket
  }

  private static func stream() throws -> Int32 {
    // Programs that `secret` starts must never inherit it.
    let socket = secret_socket()
    guard socket >= 0 else { throw Failure("Cannot open a connection") }
    return socket
  }

  private static func withAddress(
    _ path: String, _ use: (UnsafePointer<sockaddr>, socklen_t) -> Int32
  ) throws -> Int32 {
    var address = sockaddr_un()
    address.sun_family = sa_family_t(AF_UNIX)
    let bytes = Array(path.utf8)
    guard bytes.count < MemoryLayout.size(ofValue: address.sun_path) else {
      throw Failure("The path of the socket is too long")
    }
    withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
    return withUnsafePointer(to: address) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        use($0, socklen_t(MemoryLayout<sockaddr_un>.size))
      }
    }
  }

  // MARK: Messages

  package func send(_ message: Data, seconds: TimeInterval) throws {
    var length = UInt32(message.count).bigEndian
    try write(Data(bytes: &length, count: 4) + message, until: Service.clock() + seconds)
  }

  func write(_ data: Data, until end: TimeInterval) throws {
    var rest = data
    while !rest.isEmpty {
      // Without the flag, a closed connection would end the whole program.
      let flags = Int32(MSG_NOSIGNAL) | Int32(MSG_DONTWAIT)
      let sent = rest.withUnsafeBytes { Foundation.send(socket, $0.baseAddress, $0.count, flags) }
      if sent > 0 {
        rest = Data(rest.dropFirst(sent))
      } else if errno == EAGAIN {
        try wait(for: POLLOUT, until: end)
      } else if errno != EINTR {
        throw Closed()
      }
    }
  }

  /// Waits as long as needed for a message to begin if `start` is nil. Its content then has to arrive
  /// within `seconds`.
  package func receive(limit: Int, start: TimeInterval?, seconds: TimeInterval) throws -> Data {
    try wait(for: POLLIN, until: start.map { Service.clock() + $0 })
    let end = Service.clock() + seconds
    let length = try read(4, until: end).reduce(0) { $0 << 8 | Int($1) }
    guard length <= limit else { throw Failure("Message is too large") }
    return try read(length, until: end)
  }

  func read(_ count: Int, until end: TimeInterval) throws -> Data {
    var data = Data()
    // In parts, so that a promised length alone takes no memory.
    var part = [UInt8](repeating: 0, count: min(count, 65536))
    while data.count < count {
      // Also if there is always something to read.
      guard Service.clock() < end else { throw TooSlow() }
      let got = recv(socket, &part, min(count - data.count, part.count), Int32(MSG_DONTWAIT))
      if got > 0 {
        data += part[..<got]
      } else if got == 0 {
        throw Closed()
      } else if errno == EAGAIN {
        try wait(for: POLLIN, until: end)
      } else if errno != EINTR {
        throw Closed()
      }
    }
    return data
  }

  /// Reads this much without keeping it.
  func skip(_ count: Int, until end: TimeInterval) throws {
    var rest = count
    while rest > 0 { rest -= try read(min(rest, 65536), until: end).count }
  }

  private func wait(for event: Int32, until end: TimeInterval?) throws {
    while true {
      let left = end.map { $0 - Service.clock() }
      if let left, left <= 0 { throw TooSlow() }
      var state = pollfd(fd: socket, events: Int16(event), revents: 0)
      let found = poll(&state, 1, left.map { Int32(min($0 * 1000 + 1, 3_600_000)) } ?? -1)
      if found > 0 { return }
      if found < 0, errno != EINTR { throw Closed() }
    }
  }

  /// Whether the other end is gone, without reading anything.
  var isClosed: Bool { secret_is_closed(socket) != 0 }

  /// Ends every wait on this connection.
  func shut() { shutdown(socket, Int32(SHUT_RDWR)) }
}
