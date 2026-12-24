import Foundation
import VaultCore

func initProject(_ options: [String], at file: URL) throws {
  let profile = options.first ?? "dev"
  guard profile.wholeMatch(of: #/[a-zA-Z0-9_-]+/#) != nil, !profile.hasPrefix("-") else {
    throw Failure("Expected a profile such as dev")
  }
  var template =
    "# \(hasLoginKeychain ? "Keychain names" : "Names") only. Never put credential values here.\n[\(profile)]\n"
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

func addEntry(_ requested: String?, store: Store, places: Places, login: Bool) throws {
  guard Console.takesInput else { throw Failure("Use an interactive terminal") }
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
  guard Console.takesInput, Console.showsOutput, !names.isEmpty else {
    throw Failure("Need a terminal and a stored entry")
  }
  return try Console.withKeys { next in
    print("\u{1B}[?1049h", terminator: "")
    defer {
      print("\u{1B}[?1049l", terminator: "")
      fflush(stdout)
    }
    var filter = query
    var index = 0
    while true {
      let matches = fuzzyMatches(names, query: filter)
      print("\u{1B}[2J\u{1B}[HFilter: \(filter)   ↑/↓ move · Return copies · Esc cancels")
      let first = max(0, index - 7)
      for i in first..<min(first + 8, matches.count) { print(i == index ? ">" : " ", matches[i]) }
      if matches.isEmpty { print("No matches") }
      fflush(stdout)
      switch try next() {
      case .enter: if !matches.isEmpty { return matches[index] }
      case .down: if index + 1 < matches.count { index += 1 }
      case .up: index = max(0, index - 1)
      case .delete:
        if !filter.isEmpty { filter.removeLast() }
        index = 0
      case .text(let character):
        filter.append(character)
        index = 0
      case .other: break
      }
    }
  }
}
