import AppKit
import VaultCore
import VaultMac

private var stopWaiting: sig_atomic_t = 0

/// Waits for Return, Ctrl-C or the time limit.
func waitForClear(seconds: UInt32) {
  let signals = [SIGINT, SIGTERM, SIGHUP]
  let handlers = signals.map { signal($0, { _ in stopWaiting = 1 }) }
  defer { for (sig, handler) in zip(signals, handlers) { signal(sig, handler) } }
  let end = Date(timeIntervalSinceNow: TimeInterval(seconds))
  var input = pollfd(fd: STDIN_FILENO, events: Int16(POLLIN), revents: 0)
  let terminal = isatty(STDIN_FILENO) == 1
  // A signal can arrive on another thread and would not interrupt one long wait.
  while stopWaiting == 0, Date() < end {
    if poll(&input, terminal ? 1 : 0, 200) > 0 {
      _ = readLine()
      return
    }
  }
}

func copyValue(_ value: String, seconds: UInt32 = 30) throws {
  // Stay alive on Ctrl-C until the clipboard is cleared.
  let signals = [SIGINT, SIGTERM, SIGHUP]
  let handlers = signals.map { signal($0, { _ in stopWaiting = 1 }) }
  defer { for (sig, handler) in zip(signals, handlers) { signal(sig, handler) } }
  #if FIXTURE
    // Tests must not replace what the user has copied.
    let board = NSPasteboard(name: .init("secret-fixture"))
    defer { board.releaseGlobally() }
  #else
    let board = NSPasteboard.general
  #endif
  board.clearContents()
  guard board.setString(value, forType: .string) else { throw Failure("Clipboard unavailable") }
  let generation = board.changeCount
  defer {
    if board.changeCount == generation { board.clearContents() }
  }
  print("Copied for \(seconds)s. Press Return to clear early.")
  waitForClear(seconds: seconds)
}

func parseEnv(_ text: String, prefix: String) throws -> [(String, String)] {
  try validate(prefix)
  var seen = Set<String>()
  var rows = [(String, String)]()
  for (index, line) in text.components(separatedBy: .newlines).enumerated() {
    let s = line.trimmingCharacters(in: .whitespaces)
    if s.isEmpty || s.hasPrefix("#") { continue }
    let error = Failure("Invalid or duplicate .env entry at line \(index+1)")
    guard let m = s.wholeMatch(of: #/(?:export\s+)?([A-Za-z_][A-Za-z_0-9]*)\s*=\s*(.*)/#),
      seen.insert(m.1.lowercased()).inserted
    else { throw error }
    var value = String(m.2)
    if let quote = value.first, quote == "'" || quote == "\"" {
      guard value.count >= 2, value.last == quote else { throw error }
      value = String(value.dropFirst().dropLast())
      guard !value.contains(quote) else { throw error }
    } else if value.contains(where: { $0.isWhitespace }) {
      throw error
    }
    guard !value.contains("\0"), (1...8192).contains(value.utf8.count) else { throw error }
    rows.append(("\(prefix)/\(m.1)", value))
  }
  guard !rows.isEmpty else { throw Failure("No entries") }
  return rows
}

let commands =
  "mcp access init add setup agents doctor exists validate version generate edit rotate set get copy pick info rename delete list search run import backup restore move service vault lock notices review decoy otp login protect unprotect history broker completions help"
