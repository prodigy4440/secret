import Foundation
import Prompt
import VaultCore
import VaultMac

func initProject(_ options: [String], at file: URL) throws {
  let profile = options.first ?? "dev"
  guard profile.wholeMatch(of: #/[a-zA-Z0-9_-]+/#) != nil, !profile.hasPrefix("-") else {
    throw Failure("Expected a profile such as dev")
  }
  var template = "# Keychain names only. Never put credential values here.\n[\(profile)]\n"
  if options.count > 1 {
    let args = Array(options.dropFirst())
    guard args.first == "--env", args.count.isMultiple(of: 2) else { throw Failure(usage) }
    let refs = try mappings(args) { throw Failure(usage) }
    for (key, name) in refs.sorted(by: { $0.key < $1.key }) {
      template += "\(key) = \"\(name)\"\n"
    }
  } else {
    template += "# API_KEY = \"app/\(profile)/api-key\"\n"
  }
  try Data(template.utf8).write(to: file, options: .withoutOverwriting)
  print("Created .secret.toml for \(profile)")
}

/// `oneLine` refuses text pasted with a line break, instead of using only its first line.
func hiddenValue(_ label: String = "Enter secret: ", oneLine: Bool = false, optional: Bool = false)
  throws -> String
{
  // Only the main thread receives Ctrl-C, so read there to let it interrupt the prompt.
  if !Thread.isMainThread {
    return try DispatchQueue.main.sync { try hiddenValue(label, oneLine: oneLine, optional: optional) }
  }
  var buffer = [CChar](repeating: 0, count: 8194)
  let size = buffer.count
  defer { buffer.withUnsafeMutableBytes { _ = memset_s($0.baseAddress!, size, 0, size) } }
  guard isatty(STDIN_FILENO) == 1 else { throw Failure("Use an interactive terminal") }
  // Prefer the system prompt. Some hosted terminals have a tty on stdin
  // but no controlling /dev/tty. Only accept input there after verifying echo is off.
  // It throws away anything after the first line, so it cannot notice a second one.
  let tty = oneLine ? -1 : open("/dev/tty", O_RDWR | O_CLOEXEC)
  if tty >= 0 {
    close(tty)
    guard readpassphrase(label, &buffer, size, RPP_REQUIRE_TTY) != nil else {
      throw Failure("Cannot read hidden input")
    }
  } else {
    var original = try enterInputMode()
    defer {
      tcsetattr(STDIN_FILENO, TCSAFLUSH, &original)
      try? FileHandle.standardError.write(contentsOf: Data([10]))
    }
    try? FileHandle.standardError.write(contentsOf: Data(label.utf8))
    var count = 0
    var byte: UInt8 = 0
    while true {
      guard read(STDIN_FILENO, &byte, 1) == 1 else { throw Failure("Cancelled") }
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
    guard !oneLine || !moreTextFollows() else {
      throw Failure("That was more than one line, so nothing was saved. Paste it as a single line")
    }
  }
  guard
    let value = String(validatingUTF8: buffer), ((optional ? 0 : 1)...8192).contains(value.utf8.count)
  else { throw Failure("Use an interactive terminal and 1–8192 bytes of UTF-8 text") }
  return value
}

/// Whether text is already waiting after Return, as with a paste. Blank lines do not count.
func moreTextFollows() -> Bool {
  var input = pollfd(fd: STDIN_FILENO, events: Int16(POLLIN), revents: 0)
  var byte: UInt8 = 0
  while poll(&input, 1, 100) > 0, read(STDIN_FILENO, &byte, 1) == 1 {
    if ![9, 10, 13, 32].contains(byte) { return true }
  }
  return false
}

func addEntry(_ requested: String?, store: Store, places: Places, login: Bool) throws {
  guard isatty(STDIN_FILENO) == 1 else { throw Failure("Use an interactive terminal") }
  func ask(_ prompt: String) throws -> String {
    print(prompt, terminator: "")
    fflush(stdout)
    guard let line = readLine() else { throw Failure("Cancelled") }
    return line
  }
  let name = try requested ?? ask("Name (e.g. app/dev/token): ")
  try validate(name)
  let isolating = try places.isolatesNew(name, login: login)
  guard !((try store.names()).contains(name)) else {
    throw Failure("Entry exists. Use set to replace it.")
  }
  let description = try ask("Public description (optional): ")
  if isolating { return try places.add(name, hiddenValue(), description: description) }
  _ = try store.authorize(name, "add", creating: true)
  let value = try hiddenValue()
  try places.freeName(name)
  try store.save(
    name, value, replace: false, description: description.isEmpty ? nil : description)
  print("Saved \(name)")
}

func fuzzyMatches(_ names: [String], query: String) -> [String] {
  guard !query.isEmpty else { return names.sorted() }
  let normalized = query.lowercased()
  let needle = Array(normalized)
  func rank(_ name: String) -> Int? {
    let key = name.lowercased()
    if key == normalized { return 0 }
    if key.hasPrefix(normalized) { return 1 }
    if key.contains(normalized) { return 2 }
    var cursor = 0
    for (index, character) in key.enumerated() where character == needle[cursor] {
      cursor += 1
      if cursor == needle.count { return 3 + index }
    }
    return nil
  }
  return names.compactMap { name in rank(name).map { ($0, name) } }
    .sorted { $0 < $1 }.map { $0.1 }
}

func pick(_ names: [String], query: String) throws -> String {
  guard isatty(STDIN_FILENO) == 1, isatty(STDOUT_FILENO) == 1, !names.isEmpty else {
    throw Failure("Need a terminal and a stored entry")
  }
  var original = try enterInputMode()
  defer {
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &original)
    print("\u{1B}[?1049l", terminator: "")
    fflush(stdout)
  }
  print("\u{1B}[?1049h", terminator: "")
  var filter = query
  var index = 0
  while true {
    let matches = fuzzyMatches(names, query: filter)
    print("\u{1B}[2J\u{1B}[HFilter: \(filter)   ↑/↓ move · Return copies · Esc cancels")
    let first = max(0, index - 7)
    for i in first..<min(first + 8, matches.count) { print(i == index ? ">" : " ", matches[i]) }
    if matches.isEmpty { print("No matches") }
    fflush(stdout)
    var byte: UInt8 = 0
    guard read(STDIN_FILENO, &byte, 1) == 1 else { throw Failure("Cancelled") }
    switch byte {
    case 3, 4: throw Failure("Cancelled")
    case 27:
      var input = pollfd(fd: STDIN_FILENO, events: Int16(POLLIN), revents: 0)
      guard poll(&input, 1, 80) > 0, read(STDIN_FILENO, &byte, 1) == 1, byte == 91,
        poll(&input, 1, 80) > 0, read(STDIN_FILENO, &byte, 1) == 1
      else { throw Failure("Cancelled") }
      if byte == 65 { index = max(0, index - 1) }
      if byte == 66 && index + 1 < matches.count { index += 1 }
    case 10, 13: if !matches.isEmpty { return matches[index] }
    case 14: if index + 1 < matches.count { index += 1 }
    case 16: index = max(0, index - 1)
    case 8, 127:
      if !filter.isEmpty { filter.removeLast() }
      index = 0
    case 32...126:
      filter.append(Character(UnicodeScalar(byte)))
      index = 0
    default: break
    }
  }
}

private func enterInputMode() throws -> termios {
  var original = termios()
  guard tcgetattr(STDIN_FILENO, &original) == 0 else { throw Failure("Terminal unavailable") }
  var mode = original
  mode.c_lflag &= ~tcflag_t(ICANON | ECHO | ECHONL | ISIG)
  guard tcsetattr(STDIN_FILENO, TCSAFLUSH, &mode) == 0 else {
    throw Failure("Cannot configure terminal")
  }
  guard tcgetattr(STDIN_FILENO, &mode) == 0,
    mode.c_lflag & tcflag_t(ECHO | ECHONL | ICANON | ISIG) == 0
  else {
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &original)
    throw Failure("Cannot verify terminal mode")
  }
  return original
}
