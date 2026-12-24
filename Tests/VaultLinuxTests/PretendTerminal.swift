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
  private var marks = 0
  private var arrived: Set<String> = []
  private var reader: Thread?
  private var plan: [(after: String, type: () -> String)] = []

  init() throws {
    var ends: (Int32, Int32) = (-1, -1)
    guard openpty(&ends.0, &ends.1, nil, nil, nil) == 0 else { throw POSIXError(.EIO) }
    (person, own) = ends
    let reader = Thread { [weak self, person] in
      // Only here, or this could read a newer terminal that got the same number.
      defer { close(person) }
      var buffer = [UInt8](repeating: 0, count: 4096)
      while true {
        let count = Glibc.read(person, &buffer, buffer.count)
        guard count > 0, let self else { return }
        self.saw(String(decoding: buffer.prefix(count), as: UTF8.self))
      }
    }
    self.reader = reader
    reader.start()
  }
  /// Ends the reader too.
  deinit { close(own) }

  var terminal: ControllingTerminal { ControllingTerminal(unchecked: dup(own)) }
  /// Everything until now. The text takes a moment to get here, so this sends a mark after it and waits for that.
  var shown: String {
    let mark = lock.withLock { () -> String? in
      guard Thread.current !== reader else { return nil }
      marks += 1
      return "\u{1}\(marks)\u{2}"
    }
    if let mark {
      _ = mark.utf8CString.withUnsafeBytes { write(own, $0.baseAddress, $0.count - 1) }
      // The reader does not get there while it waits to type something that nobody asks for any more.
      let end = Date() + 60
      while Date() < end, lock.withLock({ !arrived.contains(mark) }) { usleep(1000) }
    }
    return lock.withLock { text }
  }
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
      while let mark = text.range(of: "\u{1}[0-9]+\u{2}", options: .regularExpression) {
        arrived.insert(String(text[mark]))
        text.removeSubrange(mark)
        read = read.replacingOccurrences(of: "\u{1}[0-9]+\u{2}", with: "", options: .regularExpression)
      }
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
