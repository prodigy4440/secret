import Foundation
import VaultCore
import VaultUnix

/// The terminal that the user started `secret` in. It is opened by itself, because standard input and output
/// can lead to a file or to another program.
final class ControllingTerminal {
  let file: Int32

  /// Only tests use one that is not their own.
  init(unchecked file: Int32) { self.file = file }

  init(_ path: String = "/dev/tty") throws {
    file = open(path, O_RDWR | O_CLOEXEC | O_NOCTTY)
    guard file >= 0 else { throw Denied(ServiceClient.noTerminal) }
    // From the background, it could show something but not read the answer.
    guard isatty(file) == 1, tcgetpgrp(file) == getpgrp() else {
      close(file)
      throw Denied(ServiceClient.noTerminal)
    }
  }
  deinit { close(file) }

  /// Only for the texts of `secret` itself. Anything else goes through `safe` first.
  func show(_ text: String) {
    try? FileHandle(fileDescriptor: file, closeOnDealloc: false).write(contentsOf: Data((text + "\n").utf8))
  }

  /// Without anything that could move the cursor, hide a part or change the order of the letters.
  static func safe(_ text: String) -> String {
    String(String.UnicodeScalarView(text.unicodeScalars.map { hasHiddenText(String($0)) ? "?" : $0 }))
  }

  /// `work` can ask for a single key that was typed since. Anything typed before is thrown away.
  func withKeys<T>(_ work: (_ typed: @escaping () throws -> Console.Key?) throws -> T) throws -> T {
    try restoring {
      try Console.withKeys(from: file) { next in try work { try self.isWaiting(0) ? next() : nil } }
    }
  }

  /// Reads one line without showing it. `check` is called many times a second, and stops it by throwing.
  func hidden(_ label: String, optional: Bool = false, check: () throws -> Void) throws -> String {
    try restoring {
      try hiddenValue(label, terminal: file, optional: optional) {
        repeat { try check() } while !isWaiting(50)
      }
    }
  }

  /// Reads one short line that everybody may see. Anything typed before is thrown away.
  func line(_ label: String) throws -> String {
    Console.discardInput(file)
    try? FileHandle(fileDescriptor: file, closeOnDealloc: false).write(contentsOf: Data(label.utf8))
    var line = Data(), byte: UInt8 = 0
    while read(file, &byte, 1) == 1 {
      if byte == 10 { return String(decoding: line, as: UTF8.self).trimmingCharacters(in: .whitespaces) }
      line.append(byte)
      guard line.count <= 100 else { break }
    }
    throw Failure("Cancelled")
  }

  private func isWaiting(_ milliseconds: Int32) -> Bool {
    var input = pollfd(fd: file, events: Int16(POLLIN), revents: 0)
    return poll(&input, 1, milliseconds) > 0
  }

  /// Whatever happens during `work`, the terminal works as before afterwards. That includes a tool that is
  /// stopped while it reads a PIN, and a signal that ends this program.
  func restoring<T>(_ work: () throws -> T) throws -> T {
    guard changedTerminal < 0, tcgetattr(file, formerMode) == 0 else { throw Failure("Terminal unavailable") }
    changedTerminal = file
    let ending = [SIGINT, SIGTERM, SIGHUP, SIGQUIT].map { ($0, signal($0, putBack)) }
    // Stopped and continued, it would go on with a terminal that shows what is typed.
    let stopping = [SIGTSTP, SIGTTIN, SIGTTOU].map { ($0, signal($0, SIG_IGN)) }
    defer {
      tcsetattr(file, TCSAFLUSH, formerMode)
      changedTerminal = -1
      for (number, handler) in ending + stopping { signal(number, handler) }
    }
    return try work()
  }
}

/// For the signal handler, which may only read plain memory.
private var changedTerminal: Int32 = -1
private let formerMode = UnsafeMutablePointer<termios>.allocate(capacity: 1)
private let putBack: @convention(c) (Int32) -> Void = { number in
  if changedTerminal >= 0 { tcsetattr(changedTerminal, TCSAFLUSH, formerMode) }
  signal(number, SIG_DFL)
  raise(number)
}
