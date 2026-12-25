import Foundation
import VaultCore
import WindowsCalls

/// The console that a command was started in. Programs that only imitate one, such as the window of Git Bash,
/// do not count, because Windows cannot hide there what is typed.
package enum Console {
  package enum Key: Equatable {
    case up, down, enter, delete
    case text(Character)
    case other
  }

  package static var takesInput: Bool { win_is_console(win_input) != 0 }
  package static var showsOutput: Bool { win_is_console(win_output) != 0 }
  package static var showsErrors: Bool { win_is_console(win_errors) != 0 }

  /// Throws away what was typed and not read yet.
  package static func discardInput() { win_discard_input() }

  /// `work` gets single keys, without Return and without showing them. Esc and Ctrl-C cancel.
  package static func withKeys<T>(_ work: (_ next: @escaping () throws -> Key) throws -> T) throws -> T {
    try reading { try work { try meaning(of: next()!) } }
  }

  static func meaning(of press: win_press) throws -> Key {
    switch press.key {
    case 0x26: return .up
    case 0x28: return .down
    default: break
    }
    switch press.text {
    case 3, 4, 27: throw Failure("Cancelled")
    case 10, 13: return .enter
    case 14: return .down
    case 16: return .up
    case 8, 127: return .delete
    case 32...126: return .text(Character(UnicodeScalar(UInt8(press.text))))
    default: return .other
    }
  }

  /// Whatever happens during `work`, the console works as before afterwards.
  fileprivate static func reading<T>(_ work: () throws -> T) throws -> T {
    var former: UInt32 = 0
    guard takesInput, win_keys_begin(&former) == 0 else { throw noConsole }
    defer { win_keys_end(former) }
    return try work()
  }

  /// Nil if nothing was typed in this time.
  fileprivate static func next(within milliseconds: UInt32 = .max) throws -> win_press? {
    var press = win_press()
    switch win_next_key(milliseconds, &press) {
    case 0: return press
    case 258: return nil
    default: throw Failure("Cancelled")
    }
  }

  fileprivate static let noConsole = Failure(
    "Use an interactive terminal, such as Windows Terminal. The window of Git Bash is not one")

  /// For the texts of `secret` itself that belong to a question.
  fileprivate static func show(_ text: String) {
    let units = Array(text.utf16)
    _ = win_console_write(units, UInt32(units.count))
  }
}

/// `oneLine` refuses text pasted with a line break, instead of using only its first line.
package func hiddenValue(_ label: String = "Enter secret: ", oneLine: Bool = false, optional: Bool = false)
  throws -> String
{
  var typed: [UInt16] = []
  // Room for everything, so that no copy stays behind when it grows.
  typed.reserveCapacity(8193)
  defer { typed.withUnsafeMutableBytes { win_erase($0.baseAddress, $0.count) } }
  try Console.reading {
    Console.show(label)
    defer { Console.show("\r\n") }
    while let press = try Console.next(), ![10, 13].contains(press.text) {
      switch press.text {
      case 0: continue  // A key without a sign, such as Shift.
      case 8, 127:
        let last = typed.popLast()
        // The second half of one sign.
        if let last, UTF16.isTrailSurrogate(last) { _ = typed.popLast() }
      case 22: throw Failure("Ctrl+V does not paste here. Try the right mouse button")
      default:
        guard press.text >= 32, typed.count < 8192 else { throw Failure("Cancelled or input too long") }
        typed.append(press.text)
      }
    }
    if oneLine, moreTextFollows() {
      throw Failure("That was more than one line, so nothing was saved. Paste it as a single line")
    }
  }
  let value = String(decoding: typed, as: UTF16.self)
  // Swift puts this sign in the place of half a sign.
  guard ((optional ? 0 : 1)...8192).contains(value.utf8.count),
    typed.contains(0xFFFD) || !value.unicodeScalars.contains("\u{FFFD}")
  else { throw Failure("Use 1–8192 bytes of text") }
  return value
}

/// Whether text is already waiting after Return, as with a paste. Blank lines do not count.
package func moreTextFollows() -> Bool {
  while let press = try? Console.next(within: 100) {
    if ![0, 9, 10, 13, 32].contains(press.text) { return true }
  }
  return false
}

/// Takes the place of Swift's own, which gets every sign outside plain English wrong in a Windows console.
package func readLine() -> String? {
  guard Console.takesInput else {
    guard let line = Swift.readLine() else { return nil }
    // PowerShell can put this sign before the text that it sends.
    return line.first == "\u{feff}" ? String(line.dropFirst()) : line
  }
  var units = [UInt16](repeating: 0, count: 8192), count: UInt32 = 0
  // Ctrl-Z at the start of a line ends the input.
  guard win_read_line(&units, UInt32(units.count), &count) == 0, count > 0, units[0] != 26 else { return nil }
  let line = units.prefix(Int(count))
  return String(decoding: line.prefix { $0 != 10 && $0 != 13 }, as: UTF16.self)
}

/// Ctrl-C and closing the window do not end this program during `work`, so that it can clean up.
package func stayingAlive<T>(_ work: () throws -> T) rethrows -> T {
  win_stay_alive(1)
  defer { win_stay_alive(0) }
  return try work()
}

/// Waits for Return, Ctrl-C or the time limit.
package func waitForClear(seconds: UInt32) {
  stayingAlive {
    let end = Service.clock() + TimeInterval(seconds)
    while Service.clock() < end, win_was_interrupted() == 0 {
      guard Console.takesInput else {
        Thread.sleep(forTimeInterval: 0.2)
        continue
      }
      if let press = try? Console.next(within: 200), press.text == 13 { return }
    }
  }
}
