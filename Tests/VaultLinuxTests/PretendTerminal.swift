import Foundation
import XCTest

@testable import VaultLinux

/// A terminal with somebody in front of it, who waits for a text before they type.
final class PretendTerminal: @unchecked Sendable {
  private let person: Int32
  private let own: Int32
  private let lock = NSLock()
  private var text = ""
  private var read = ""
  private var plan: [(after: String, type: () -> String)] = []

  init() throws {
    var ends: (Int32, Int32) = (-1, -1)
    guard openpty(&ends.0, &ends.1, nil, nil, nil) == 0 else { throw POSIXError(.EIO) }
    (person, own) = ends
    Thread { [weak self, person] in
      var buffer = [UInt8](repeating: 0, count: 4096)
      while true {
        let count = Glibc.read(person, &buffer, buffer.count)
        guard count > 0, let self else { return }
        self.saw(String(decoding: buffer.prefix(count), as: UTF8.self))
      }
    }.start()
  }
  deinit {
    close(own)
    close(person)
  }

  var terminal: ControllingTerminal { ControllingTerminal(unchecked: dup(own)) }
  var shown: String { lock.withLock { text } }
  /// What was planned but never asked for.
  var waiting: [String] { lock.withLock { plan.map(\.after) } }

  /// Types `text` after `after` was shown. Each one waits for the one before.
  func type(_ text: String, after: String) { plan(after) { text } }
  func plan(_ after: String, _ work: @escaping () -> String) {
    lock.withLock {
      // What was shown for an earlier question is not the text that this one waits for.
      if plan.isEmpty { read = "" }
      plan.append((after, work))
    }
  }
  func typeNow(_ text: String) {
    _ = text.utf8CString.withUnsafeBytes { write(person, $0.baseAddress, $0.count - 1) }
  }

  private func saw(_ new: String) {
    let next = lock.withLock { () -> (() -> String)? in
      text += new
      read += new
      guard let first = plan.first, let found = read.range(of: first.after) else { return nil }
      read = String(read[found.upperBound...])
      plan.removeFirst()
      return first.type
    }
    guard let next else { return }
    let typed = next()
    // Only a whole line is read in the normal mode. For everything else the mode changes right before or
    // after the text, and that throws away what was typed too early.
    let isLine = typed.isEmpty || typed.hasSuffix("\n")
    while !isLine, isNormal { usleep(1000) }
    typeNow(typed)
    saw("")
  }

  /// Whether what is typed is shown, and read line by line.
  var isNormal: Bool {
    var mode = termios()
    let wanted = tcflag_t(ECHO | ICANON | ISIG)
    return tcgetattr(own, &mode) == 0 && mode.c_lflag & wanted == wanted
  }
}
