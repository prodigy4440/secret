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
  /// These exist only on Linux.
  #if os(Linux)
    private static let others: Set = [
      "busybox", "bwrap", "chroot", "doas", "flatpak", "ionice", "ld-linux-aarch64.so.1",
      "ld-linux-x86-64.so.2",
      "ld.so", "nsenter", "pkexec", "runuser", "setarch", "setpriv", "setsid", "snap", "stdbuf", "strace",
      "systemd-run", "taskset", "toybox", "unshare",
    ]
  #elseif os(Windows)
    private static let others: Set = [
      "cmd", "conhost", "cscript", "explorer", "forfiles", "installutil", "msbuild", "mshta", "msiexec",
      "powershell", "powershell_ise", "py", "pythonw", "regsvr32", "rundll32", "runas", "schtasks", "winget",
      "wmic", "wscript", "wsl", "wt",
    ]
  #else
    private static let others: Set<String> = []
  #endif

  private static func fileName(_ path: String) -> String {
    let name = path.split { pathSeparators.contains($0) }.last.map(String.init) ?? ""
    #if os(Windows)
      return name.replacing(#/(?i)\.(exe|com)$/#, with: "")
    #else
      return name
    #endif
  }

  /// False if it is matched by the exact hash of its code.
  package var survivesUpdates: Bool { !["cdhash ", "sha256 "].contains(where: identity.hasPrefix) }

  /// Whether it is known to run whatever it is told to. Only for a warning, because no list is complete.
  package var runsOthers: Bool {
    var names = [Self.fileName(path)]
    // It may have another name here.
    if let name = identity.firstMatch(of: #/^identifier "([^"]+)"/#)?.1.split(separator: ".").last {
      names.append(String(name))
    }
    // Without a signature, the file that it leads to.
    if let file = identity.firstMatch(of: #/^(?:root|sha256 [0-9a-f]{64}) [^ ]+ (.+)$/#)?.1 {
      names.append(Self.fileName(String(file)))
    }
    return names.contains { name in
      let word = name.lowercased()
      let plain = word.replacing(#/-?[0-9][0-9.]*$/#, with: "")
      return Self.runners.contains(word) || Self.runners.contains(plain) || Self.others.contains(word)
    }
  }

  /// Only plain ASCII is shown as it is, because many other characters look like a quotation mark. In the
  /// middle of a long path, some is left out, but its start and its file name stay.
  package var quotedPath: String {
    func escape(_ text: Substring.UnicodeScalarView) -> String {
      text.map { scalar in
        if scalar == "\\" || scalar == "\"" { return "\\\(scalar)" }
        return (0x20...0x7E).contains(scalar.value)
          ? String(scalar) : "\\u{" + String(scalar.value, radix: 16, uppercase: true) + "}"
      }.joined()
    }
    func shorten(_ text: Substring.UnicodeScalarView, _ start: Int, _ end: Int) -> String {
      text.count <= start + end
        ? escape(text) : escape(text.prefix(start)) + "…" + escape(text.suffix(end))
    }
    let name = path.lastIndex { pathSeparators.contains($0) } ?? path.startIndex
    let shown =
      path.unicodeScalars.count > 160
      ? shorten(path[..<name].unicodeScalars, 60, 0) + shorten(path[name...].unicodeScalars, 50, 49)
      : escape(path[...].unicodeScalars)
    return "\"\(shown)\""
  }

  package func check() throws {
    // A backup can come from another system. Such a program is kept, but matches nothing here.
    guard path.hasPrefix("/") || path.starts(with: #/(?:[A-Za-z]:|\\)\\/#), path.utf8.count <= 1024,
      !hasHiddenText(path), !identity.isEmpty,
      identity.utf8.count <= 2048, !hasHiddenText(identity)
    else { throw Failure("Unsupported program") }
  }
}

extension Program {
  /// The list after `new` was added to `old`, or has replaced it. The same program somewhere else stays as
  /// it was, and a new version replaces the old one, unless the old one was named too.
  static func list(_ new: [Program], only: Bool, _ old: [Program]) -> [Program] {
    let old = old.map { saved in
      guard new.contains(where: { $0.path == saved.path && $0.identity != saved.identity }) else {
        return saved
      }
      return new.first { $0.identity == saved.identity } ?? saved
    }
    var list = only ? [] : old
    for program in new where !list.contains(where: { $0.identity == program.identity }) {
      list = list.filter { $0.path != program.path }
      list.append(old.first { $0.identity == program.identity } ?? program)
    }
    return list
  }
}

extension Vault.Entry {
  /// Its limits with these programs, or with every program if it is nil. If nobody knows any more which
  /// programs were allowed, there are no others.
  func allowing(_ programs: [Program]?, only: Bool) -> Limits {
    var new = limits
    let old = isComplete ? limits.programs ?? [] : []
    new.programs = programs.map { Program.list($0, only: only, old) }
    return new
  }
}

extension Service {
  func check(_ programs: [Program]?, only: Bool, for entry: Vault.Entry) throws {
    guard let programs else {
      guard !only else { throw Failure("Unsupported message") }
      return
    }
    guard !programs.isEmpty else { throw Failure("Unsupported program") }
    try programs.forEach { try $0.check() }
    let name = entry.details.name
    switch EntryKind(rule: entry.details.rule) {
    case .password: break
    case .brokerOnly: throw Denied("\(name) is a broker-only entry, so no program gets it")
    case .code: throw Self.codeHasNoPrograms(name)
    }
    guard max(programs.count, entry.allowing(programs, only: only).programs?.count ?? 0) <= Program.maximum
    else { throw Failure("\(name) can have up to \(Program.maximum) programs") }
  }

  static func codeHasNoPrograms(_ name: String) -> Denied {
    Denied("\(name) is an authenticator code, so no program gets its setup key")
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
      let list = allowed.map(\.quotedPath).joined(separator: ", ")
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
  static func prompt(_ name: String, allowing programs: [Program]?, only: Bool, _ old: [Program]?) -> String {
    let old = old ?? []
    guard let programs else {
      let names = old.map { programLabel($0.path) }.joined(separator: ", ")
      return "let every program use \(name)" + (names.isEmpty ? "" : ", not only \(names)")
    }
    let list = Program.list(programs, only: only, old)
    let added = list.filter { program in !old.contains { $0.identity == program.identity } }
    let changed = added.filter { program in old.contains { $0.path == program.path } }
    let new = added.filter { !changed.contains($0) }
    // Limiting a credential needs no approval, so the user may never have seen these.
    let kept = list.filter { !added.contains($0) }
    let dropped = old.filter { program in
      !list.contains { $0.identity == program.identity || $0.path == program.path }
    }

    let counts =
      " ("
      + [(new.count, "new"), (changed.count, "changed")].filter { $0.0 > 0 }.map { "\($0) \($1)" }
      .joined(separator: ", ") + ")"
    // What the prompt is about.
    let all = only || old.isEmpty ? list : added
    let count = all.count
    var text = "let \(name) "
    if old.isEmpty {
      text += "be used only by " + (count == 1 ? "one program" : "\(count) programs")
    } else if only {
      text += "be used only by \(count) program\(count == 1 ? "" : "s")" + (added.isEmpty ? "" : counts)
    } else if new.isEmpty {
      text += count == 1 ? "be used by a changed program" : "be used by \(count) changed programs"
    } else if changed.isEmpty {
      text += "also be used by " + (count == 1 ? "one more program" : "\(count) more programs")
    } else {
      text += "also be used by \(count) programs" + counts
    }
    let fixed = all.filter { !$0.survivesUpdates }.count
    if fixed == count {
      text += count == 1 ? ", exactly as it is now" : ", exactly as they are now"
    } else {
      text +=
        count == 1 ? " and its updates" : " and their updates" + (fixed > 0 ? ", except for \(fixed)" : "")
    }
    let runners = all.filter(\.runsOthers).count
    if runners > 0 {
      text += count == 1 ? ", which" : runners == count ? ", all of which" : ", \(runners) of which"
      text += " can run any other program or script"
    }
    if only || old.isEmpty {
      if !dropped.isEmpty {
        text += ", and no longer by \(dropped.count) other\(dropped.count == 1 ? "" : "s")"
      }
    } else if !kept.isEmpty {
      text += ", besides \(kept.count) other\(kept.count == 1 ? "" : "s")"
    }

    if only && !old.isEmpty {
      for (title, programs) in [
        ("New", new), ("Changed", changed), ("Already allowed", kept), ("Dropped", dropped),
      ] where !programs.isEmpty {
        text += ". \(title): " + paths(programs, besides: text)
      }
      return text
    }
    text += ": " + paths(all, besides: text)
    guard !old.isEmpty, !kept.isEmpty else { return text }
    return text + ". The other\(kept.count == 1 ? "" : "s"): " + paths(kept, besides: text)
  }

  /// As many as fit in the prompt with the other text.
  static func paths(_ programs: [Program], besides text: String) -> String {
    var room = 4096 - text.utf8.count - 200
    let shown = programs.map(\.quotedPath).prefix { path in
      room -= path.utf8.count + 2
      return room >= 0
    }
    let more = programs.count - shown.count
    guard !shown.isEmpty else { return "\(more) program\(more == 1 ? "" : "s")" }
    return shown.joined(separator: ", ") + (more > 0 ? " and \(more) more" : "")
  }
}

/// The program's name as the service will show it. Unusual characters become "+" and their code.
package func programLabel(_ command: String) -> String {
  let name = command.split { pathSeparators.contains($0) }.last.map(String.init) ?? "+"
  let shown = name.unicodeScalars.map { scalar in
    let plain = scalar.isASCII && String(scalar).wholeMatch(of: #/[A-Za-z0-9._+-]/#) != nil
    return plain ? String(scalar) : "+" + String(format: "%02X", scalar.value)
  }.joined()
  return String(shown.prefix(64))
}
