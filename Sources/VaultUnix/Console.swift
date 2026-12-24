import Foundation
import VaultCore

#if os(macOS)
  import Prompt
#endif

/// The terminal that a command was started in.
package enum Console {
  package enum Key {
    case up, down, enter, delete
    case text(Character)
    case other
  }

  package static var takesInput: Bool { isatty(STDIN_FILENO) == 1 }
  package static var showsOutput: Bool { isatty(STDOUT_FILENO) == 1 }
  package static var showsErrors: Bool { isatty(STDERR_FILENO) == 1 }

  /// Throws away what was typed and not read yet.
  package static func discardInput(_ file: Int32 = STDIN_FILENO) { tcflush(file, TCIFLUSH) }

  /// `work` gets single keys, without Return and without showing them. Esc and Ctrl-C cancel.
  package static func withKeys<T>(
    from file: Int32 = STDIN_FILENO, _ work: (_ next: @escaping () throws -> Key) throws -> T
  ) throws -> T {
    var original = try enterInputMode(file)
    defer { tcsetattr(file, TCSAFLUSH, &original) }
    return try work { try nextKey(file) }
  }

  private static func nextKey(_ file: Int32) throws -> Key {
    var byte: UInt8 = 0
    guard read(file, &byte, 1) == 1 else { throw Failure("Cancelled") }
    switch byte {
    case 3, 4: throw Failure("Cancelled")
    case 27:
      var input = pollfd(fd: file, events: Int16(POLLIN), revents: 0)
      guard poll(&input, 1, 80) > 0, read(file, &byte, 1) == 1, byte == 91,
        poll(&input, 1, 80) > 0, read(file, &byte, 1) == 1
      else { throw Failure("Cancelled") }
      return byte == 65 ? .up : byte == 66 ? .down : .other
    case 10, 13: return .enter
    case 14: return .down
    case 16: return .up
    case 8, 127: return .delete
    case 32...126: return .text(Character(UnicodeScalar(byte)))
    default: return .other
    }
  }
}

/// `oneLine` refuses text pasted with a line break, instead of using only its first line.
package func hiddenValue(_ label: String = "Enter secret: ", oneLine: Bool = false, optional: Bool = false)
  throws -> String
{
  // Only the main thread receives Ctrl-C, so read there to let it interrupt the prompt.
  if !Thread.isMainThread {
    return try DispatchQueue.main.sync { try hiddenValue(label, oneLine: oneLine, optional: optional) }
  }
  var buffer = [CChar](repeating: 0, count: 8194)
  defer { buffer.withUnsafeMutableBytes { erase($0) } }
  guard isatty(STDIN_FILENO) == 1 else { throw Failure("Use an interactive terminal") }
  // Prefer the system prompt. Some hosted terminals have a tty on stdin
  // but no controlling /dev/tty. Only accept input there after verifying echo is off.
  // It throws away anything after the first line, so it cannot notice a second one.
  if !oneLine, try readWithSystemPrompt(label, &buffer) {
    // Done.
  } else {
    try readHidden(
      label, &buffer, from: STDIN_FILENO, to: STDERR_FILENO,
      finish: {
        guard !oneLine || !moreTextFollows() else {
          throw Failure("That was more than one line, so nothing was saved. Paste it as a single line")
        }
      })
  }
  return try text(in: buffer, optional: optional)
}

/// The same with a terminal that is already open, on any thread. `wait` returns once something was typed,
/// and stops everything by throwing.
package func hiddenValue(
  _ label: String, terminal: Int32, optional: Bool = false, wait: () throws -> Void
) throws -> String {
  var buffer = [CChar](repeating: 0, count: 8194)
  defer { buffer.withUnsafeMutableBytes { erase($0) } }
  try readHidden(label, &buffer, from: terminal, to: terminal, wait: wait)
  return try text(in: buffer, optional: optional)
}

private func text(in buffer: [CChar], optional: Bool) throws -> String {
  guard
    let value = String(validatingUTF8: buffer), ((optional ? 0 : 1)...8192).contains(value.utf8.count)
  else { throw Failure("Use an interactive terminal and 1–8192 bytes of UTF-8 text") }
  return value
}

/// `finish` runs after Return, before what follows is thrown away.
private func readHidden(
  _ label: String, _ buffer: inout [CChar], from input: Int32, to output: Int32,
  wait: () throws -> Void = {}, finish: () throws -> Void = {}
) throws {
  func show(_ text: Data) {
    try? FileHandle(fileDescriptor: output, closeOnDealloc: false).write(contentsOf: text)
  }
  var original = try enterInputMode(input)
  defer {
    tcsetattr(input, TCSAFLUSH, &original)
    show(Data([10]))
  }
  show(Data(label.utf8))
  var count = 0
  var byte: UInt8 = 0
  while true {
    try wait()
    guard read(input, &byte, 1) == 1 else { throw Failure("Cancelled") }
    if byte == 10 || byte == 13 { break }
    if byte == 127 || byte == 8 {
      while count > 0 {
        count -= 1
        let continuation = UInt8(bitPattern: buffer[count]) & 0xC0 == 0x80
        buffer[count] = 0
        if !continuation { break }
      }
      continue
    }
    guard byte >= 32, count < 8192 else { throw Failure("Cancelled or input too long") }
    buffer[count] = CChar(bitPattern: byte)
    count += 1
  }
  try finish()
}

/// Whether text is already waiting after Return, as with a paste. Blank lines do not count.
package func moreTextFollows() -> Bool {
  var input = pollfd(fd: STDIN_FILENO, events: Int16(POLLIN), revents: 0)
  var byte: UInt8 = 0
  while poll(&input, 1, 100) > 0, read(STDIN_FILENO, &byte, 1) == 1 {
    if ![9, 10, 13, 32].contains(byte) { return true }
  }
  return false
}

/// False if the system has no such prompt, or no terminal for it.
private func readWithSystemPrompt(_ label: String, _ buffer: inout [CChar]) throws -> Bool {
  #if os(macOS)
    let tty = open("/dev/tty", O_RDWR | O_CLOEXEC)
    guard tty >= 0 else { return false }
    close(tty)
    guard readpassphrase(label, &buffer, buffer.count, RPP_REQUIRE_TTY) != nil else {
      throw Failure("Cannot read hidden input")
    }
    return true
  #else
    return false
  #endif
}

/// Not left out by the compiler, although nobody reads the zeros.
private func erase(_ bytes: UnsafeMutableRawBufferPointer) {
  #if os(macOS)
    _ = memset_s(bytes.baseAddress!, bytes.count, 0, bytes.count)
  #else
    explicit_bzero(bytes.baseAddress!, bytes.count)
  #endif
}

private func enterInputMode(_ file: Int32) throws -> termios {
  var original = termios()
  guard tcgetattr(file, &original) == 0 else { throw Failure("Terminal unavailable") }
  var mode = original
  mode.c_lflag &= ~tcflag_t(ICANON | ECHO | ECHONL | ISIG)
  guard tcsetattr(file, TCSAFLUSH, &mode) == 0 else {
    throw Failure("Cannot configure terminal")
  }
  guard tcgetattr(file, &mode) == 0,
    mode.c_lflag & tcflag_t(ECHO | ECHONL | ICANON | ISIG) == 0
  else {
    tcsetattr(file, TCSAFLUSH, &original)
    throw Failure("Cannot verify terminal mode")
  }
  return original
}

private var stopWaiting: sig_atomic_t = 0

/// Ctrl-C and similar signals do not end this program during `work`, so that it can clean up.
package func stayingAlive<T>(_ work: () throws -> T) rethrows -> T {
  let signals = [SIGINT, SIGTERM, SIGHUP]
  let handlers = signals.map { signal($0, { _ in stopWaiting = 1 }) }
  defer { for (sig, handler) in zip(signals, handlers) { signal(sig, handler) } }
  return try work()
}

/// Waits for Return, Ctrl-C or the time limit.
package func waitForClear(seconds: UInt32) {
  stayingAlive {
    let end = Date(timeIntervalSinceNow: TimeInterval(seconds))
    // A signal can arrive on another thread and would not interrupt one long wait.
    while Date() < end, !wantsToClear(within: 200) {}
  }
}

/// Whether the user pressed Return or Ctrl-C.
package func wantsToClear(within milliseconds: Int32) -> Bool {
  guard stopWaiting == 0 else { return true }
  var input = pollfd(fd: STDIN_FILENO, events: Int16(POLLIN), revents: 0)
  guard poll(&input, Console.takesInput ? 1 : 0, milliseconds) > 0 else { return false }
  _ = readLine()
  return true
}
