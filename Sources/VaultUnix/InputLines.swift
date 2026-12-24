import Foundation
import VaultCore

/// Standard input line by line, for a program that another start of itself can take over. `readLine` would
/// keep what it has read ahead in this process, where it would be lost.
package final class InputLines: @unchecked Sendable {
  private let input: Int32
  private let lock = NSLock()
  private var rest: Data
  private var isEnded = false

  /// `rest` is what the earlier start had read, but not used yet.
  package init(_ input: Int32 = STDIN_FILENO, rest: Data = Data()) {
    self.input = input
    self.rest = rest
  }

  /// Gives every line to `take`, until the input ends or `take` returns false. Only one thread may call this.
  package func forEach(_ take: (String) -> Bool) {
    var searched = 0
    while true {
      lock.lock()
      // `take` runs with the lock, so that a line is always either here or already taken.
      while let end = rest[(rest.startIndex + searched)...].firstIndex(of: 10) {
        let line = rest[..<end]
        rest = Data(rest[(end + 1)...])
        searched = 0
        guard take(String(decoding: line.last == 13 ? line.dropLast() : line, as: UTF8.self)) else {
          return lock.unlock()
        }
      }
      searched = rest.count
      if isEnded {
        if !rest.isEmpty { _ = take(String(decoding: rest, as: UTF8.self)) }
        rest = Data()
        return lock.unlock()
      }
      lock.unlock()
      // Waits without the lock. Only reading takes something away that the next start would miss.
      var state = pollfd(fd: input, events: Int16(POLLIN), revents: 0)
      guard poll(&state, 1, -1) > 0 else { continue }
      lock.lock()
      read()
      lock.unlock()
    }
  }

  private func read() {
    var part = [UInt8](repeating: 0, count: 65536)
    let count = Foundation.read(input, &part, part.count)
    if count > 0 { rest += part[..<count] }
    if count == 0 || (count < 0 && errno != EINTR && errno != EAGAIN) { isEnded = true }
  }

  /// Nothing more is read while `work` runs, so what it gets is everything that was read and not used.
  package func holding<T>(_ work: (Data) throws -> T) rethrows -> T {
    lock.lock()
    defer { lock.unlock() }
    return try work(rest)
  }
}
