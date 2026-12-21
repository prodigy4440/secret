import AppKit

func copyValue(_ value: String, seconds: UInt32 = 30) throws {
  let signals = [SIGINT, SIGTERM, SIGHUP]
  let handlers = signals.map { signal($0, { _ in }) }
  defer { for (sig, handler) in zip(signals, handlers) { signal(sig, handler) } }
  let board = NSPasteboard.general
  board.clearContents()
  guard board.setString(value, forType: .string) else { throw Failure("Clipboard unavailable") }
  let generation = board.changeCount
  defer {
    if board.changeCount == generation { board.clearContents() }
  }
  print("Copied for \(seconds)s. Press Return to clear early.")
  var input = pollfd(fd: STDIN_FILENO, events: Int16(POLLIN), revents: 0)
  if isatty(STDIN_FILENO) == 1 {
    if poll(&input, 1, Int32(seconds * 1000)) > 0 { _ = readLine() }
  } else {
    sleep(seconds)
  }
}

func pick(_ names: [String]) throws -> String {
  guard isatty(STDIN_FILENO) == 1, !names.isEmpty else {
    throw Failure("Need a terminal and a matching entry")
  }
  for (i, name) in names.enumerated() { print("\(i+1)  \(name)") }
  print("Copy number (Return cancels): ", terminator: "")
  guard let line = readLine(), let n = Int(line), (1...names.count).contains(n) else {
    throw Failure("Cancelled")
  }
  return names[n - 1]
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
  "setup agents doctor exists validate version generate edit set get copy pick info rename delete list search run import protect history broker completions help"
func completions(_ shell: String) throws -> String {
  switch shell {
  case "zsh": return "compdef '_arguments \"1:command:(\(commands))\"' secret"
  case "bash": return "complete -W '\(commands)' secret"
  case "fish": return "complete -c secret -f -a '\(commands)'"
  default: throw Failure("Choose zsh, bash or fish")
  }
}
