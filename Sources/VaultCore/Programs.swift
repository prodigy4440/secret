import Foundation

// Which programs may get a value. The client finds out which program it starts, and the service decides.
// That prevents mistakes and simple misuse. Another program of the same user can still read what an
// allowed one was given, or replace its file at the right moment.

extension Program {
  package static let maximum = 20
  private static let runners: Set = [
    "ash", "awk", "bash", "bun", "bunx", "caffeinate", "cargo", "csh", "dash", "deno", "dotnet", "elixir",
    "env", "erl", "expect", "find", "fish", "gawk", "gdb", "ghci", "gmake", "go", "groovy", "guile",
    "irb", "java", "jruby", "jshell", "julia", "ksh", "lldb", "lua", "luajit", "make", "mawk", "nawk", "nice",
    "ninja", "node", "nodejs", "nohup", "npm", "npx", "nu", "osascript", "parallel", "perl", "php", "pnpm",
    "pwsh", "pypy", "python", "r", "rscript", "ruby", "screen", "script", "sh", "ssh", "sudo", "swift",
    "tclsh", "tcsh", "time", "timeout", "tmux", "ts-node", "tsx", "uv", "uvx", "watch", "wish", "xargs",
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

  /// Without `program`, the value would go somewhere else.
  func checkPrograms(_ entries: [Vault.Entry], running program: String? = nil, _ identity: String? = nil)
    throws
  {
    for entry in entries {
      let name = entry.details.name
      let edit = "secret edit \(name) --program"
      guard entry.isComplete else {
        throw Denied(
          "The settings of \(name) are damaged, so nobody knows which programs may use it. "
            + "Choose again, with \(edit) PATH, or \(edit) any")
      }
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
  /// `old` is nil if every program was allowed, or if nobody knows.
  static func prompt(_ name: String, allowing program: Program?, _ old: [Program]?) -> String {
    guard let program else {
      let names = (old ?? []).map { programLabel($0.path) }.joined(separator: ", ")
      return "let every program use \(name)" + (names.isEmpty ? "" : ", not only \(names)")
    }
    let isUpdate = old?.contains { $0.path == program.path } == true
    let what =
      old?.isEmpty != false
      ? "be used only by the program"
      : isUpdate ? "be used by the changed program" : "also be used by the program"
    return "let \(name) \(what) \(program.path)"
      + (program.survivesUpdates ? " and its updates" : ", exactly as it is now")
      + (program.runsOthers ? ", which can run any other program or script" : "")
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
