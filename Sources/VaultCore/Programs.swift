import Foundation

// Which programs may get a value. The client finds out which program it starts, and the service decides.
// That prevents mistakes and simple misuse. Another program of the same user can still read what an
// allowed one was given, or replace its file at the right moment.

extension Program {
  package static let maximum = 20
  private static let runners: Set = [
    "arch", "ash", "at", "awk", "bash", "bun", "bunx", "caffeinate", "cargo", "csh", "dash", "deno",
    "dotnet", "elixir", "env", "erl", "expect", "find", "fish", "gawk", "gdb", "ghci", "gmake", "go",
    "groovy", "guile", "irb", "java", "jruby", "jshell", "julia", "ksh", "launchctl", "lldb", "login",
    "lua", "luajit", "make", "mawk", "nawk", "nice", "ninja", "node", "nodejs", "nohup", "npm", "npx",
    "nu", "open", "osascript", "parallel", "perl", "php", "pnpm", "pwsh", "pypy", "python", "r",
    "rscript", "ruby", "screen", "script", "sh", "ssh", "su", "sudo", "swift", "tar", "tclsh", "tcsh",
    "time", "timeout", "tmux", "ts-node", "tsx", "uv", "uvx", "vi", "vim", "watch", "wish", "xargs",
    "xcrun", "yarn", "zsh",
  ]

  /// False if it is matched by the exact hash of its code.
  package var survivesUpdates: Bool { !identity.hasPrefix("cdhash ") }

  /// Whether it is known to run whatever it is told to. Only for a warning, because no list is complete.
  package var runsOthers: Bool {
    var names = [String(path.split(separator: "/").last ?? "")]
    // It may have another name here.
    if let name = identity.firstMatch(of: #/^identifier "([^"]+)"/#)?.1.split(separator: ".").last {
      names.append(String(name))
    }
    return names.contains { name in
      let word = name.lowercased()
      let plain = word.replacing(#/-?[0-9][0-9.]*$/#, with: "")
      return Self.runners.contains(word) || Self.runners.contains(plain)
    }
  }

  /// Nothing in a path can end the quotes. In the middle of a long one, some is left out, but its start and
  /// its file name stay.
  package var quotedPath: String {
    func shorten(_ text: Substring.UnicodeScalarView, _ start: Int, _ end: Int) -> String {
      text.count <= start + end
        ? String(text) : String(text.prefix(start)) + "…" + String(text.suffix(end))
    }
    var shown = String(path)
    if path.unicodeScalars.count > 160 {
      let name = path.lastIndex(of: "/") ?? path.startIndex
      shown = shorten(path[..<name].unicodeScalars, 60, 0) + shorten(path[name...].unicodeScalars, 50, 49)
    }
    var result = ""
    for scalar in shown.unicodeScalars {
      if scalar == "\\" || scalar != "'" && scalar.properties.isQuotationMark { result += "\\" }
      result.unicodeScalars.append(scalar)
    }
    return "\"\(result)\""
  }

  package func check() throws {
    guard path.hasPrefix("/"), path.utf8.count <= 1024, !hasHiddenText(path), !identity.isEmpty,
      identity.utf8.count <= 2048, !hasHiddenText(identity)
    else { throw Failure("Unsupported program") }
  }
}

extension Vault.Entry {
  /// Its limits with one more program, or with every program if it is nil. A new version replaces the old
  /// one. If nobody knows any more which programs were allowed, it is the only one.
  func allowing(_ program: Program?) -> Limits {
    var new = limits
    let old = isComplete ? limits.programs ?? [] : []
    if let program {
      if old.contains(where: { $0.identity == program.identity }) { return limits }
      new.programs = old.filter { $0.path != program.path } + [program]
    } else {
      new.programs = nil
    }
    return new
  }
}

extension Service {
  func check(_ program: Program?, for entry: Vault.Entry) throws {
    guard let program else { return }
    try program.check()
    let name = entry.details.name
    switch EntryKind(rule: entry.details.rule) {
    case .password: break
    case .brokerOnly: throw Denied("\(name) is a broker-only entry, so no program gets it")
    case .code: throw Denied("\(name) is an authenticator code, so no program gets its setup key")
    }
    guard entry.allowing(program).programs?.count ?? 0 <= Program.maximum else {
      throw Failure("\(name) can have up to \(Program.maximum) programs")
    }
  }

  /// What a client says about a new credential.
  func checkNew(_ limits: Limits) throws {
    try limits.check()
    try limits.programs?.forEach { try $0.check() }
  }

  /// Without `program`, the value would go somewhere else. Without its note, nobody knows all limits of
  /// an entry, so the user decides first. The list saved with the value counts once that is opened.
  func checkPrograms(
    _ entries: [Vault.Entry], running program: String? = nil, _ identity: String? = nil,
    isOpened: Bool = false
  ) throws {
    for entry in entries where entry.isComplete || isOpened {
      let name = entry.details.name
      let edit = "secret edit \(name) --program"
      guard let allowed = entry.limits.programs else { continue }
      guard !allowed.isEmpty else {
        throw Denied(
          "\(name) allows no program, because its settings do not fit together. "
            + "Choose again, with \(edit) PATH, or \(edit) any")
      }
      let list = allowed.map(\.path).joined(separator: ", ")
      guard let program else {
        throw Denied(
          "\(name) can be used only by secret run with \(list). To allow everything, run \(edit) any")
      }
      if let identity, allowed.contains(where: { $0.identity == identity }) { continue }
      let isKnown = allowed.contains { programLabel($0.path) == program }
      throw Denied(
        "\(name) can be used only by \(list), and this \(program) is not "
          + (isKnown ? "the one that was allowed. If it was updated, allow it again" : "allowed. To allow it")
          + (isKnown ? " with " : ", run ") + "\(edit) PATH")
    }
  }
}

extension ServiceRequest {
  /// `old` is nil if every program was allowed, or if nobody knows. Paths come last, because they can
  /// be long and have almost any text in them.
  static func prompt(_ name: String, allowing program: Program?, _ old: [Program]?) -> String {
    guard let program else {
      let names = (old ?? []).map { programLabel($0.path) }.joined(separator: ", ")
      return "let every program use \(name)" + (names.isEmpty ? "" : ", not only \(names)")
    }
    let isUpdate = old?.contains { $0.path == program.path } == true
    let what =
      old?.isEmpty != false
      ? "be used only by one program"
      : isUpdate ? "be used by a changed program" : "also be used by one more program"
    // Limiting a credential needs no approval, so the user may never have seen these.
    let others = (old ?? []).filter { $0.path != program.path }
    let text =
      "let \(name) \(what)" + (program.survivesUpdates ? " and its updates" : ", exactly as it is now")
      + (program.runsOthers ? ", which can run any other program or script" : "")
      + (others.isEmpty ? "" : ", besides \(others.count) other\(others.count == 1 ? "" : "s")")
      + ": \(program.quotedPath)"
    guard !others.isEmpty else { return text }
    return text + ". The other\(others.count == 1 ? "" : "s"): " + paths(others, besides: text)
  }

  /// As many as fit in the prompt with the other text.
  static func paths(_ programs: [Program], besides text: String) -> String {
    var room = 4096 - text.utf8.count - 200
    let shown = programs.map(\.quotedPath).prefix { path in
      room -= path.utf8.count + 2
      return room >= 0
    }
    let more = programs.count - shown.count
    return shown.joined(separator: ", ") + (more > 0 ? " and \(more) more" : "")
  }
}

/// The program's name as the service will show it. Unusual characters become "+" and their code.
package func programLabel(_ command: String) -> String {
  let name = command.split(separator: "/").last.map(String.init) ?? "+"
  let shown = name.unicodeScalars.map { scalar in
    let plain = scalar.isASCII && String(scalar).wholeMatch(of: #/[A-Za-z0-9._+-]/#) != nil
    return plain ? String(scalar) : "+" + String(format: "%02X", scalar.value)
  }.joined()
  return String(shown.prefix(64))
}
