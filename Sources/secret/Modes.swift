import Foundation
import VaultCore

extension IsolatedEntry {
  /// Nil without the encrypted vault.
  var limits: Limits? { mode.map { Limits(mode: $0, minutes: minutes, programs: programs) } }
}

extension Limits {
  /// As `secret edit` takes them.
  var options: String {
    "--mode \(mode.rawValue)" + (minutes.map { " --minutes \($0)" } ?? "")
  }
}

/// How isolated credentials are opened, and what is remembered about each one.
extension Places {
  private static let sessionMinutes = 15

  /// `edit NAME --mode …`, `edit NAME --program … [--program …] [--only]` and `edit NAME --expires …`.
  func edit(_ name: String, _ options: [String]) throws {
    guard try isIsolated(name) else {
      throw Failure(
        hasLoginKeychain
          ? "\(name) is in the login Keychain. Only isolated credentials have modes, programs and dates"
          : "Unknown entry \(name)")
    }
    if options.first == "--expires", options.count == 2 {
      try change(.expire(name: name, date: options[1] == "none" ? "" : options[1]))
      return print(options[1] == "none" ? "\(name) has no expiry date" : "\(name) expires on \(options[1])")
    }
    if options.first == "--program" { return try allow(options, for: name) }
    guard options.first == "--mode" else { throw Failure(usage) }
    let limits = try Self.limits(Array(options.dropFirst()))
    if limits.mode == .open, try entry(name)?.mode != .open {
      try confirmOpen("get \(name)")
    }
    try change(.limit(name: name, to: limits))
    print("\(name): \(limits.text)")
  }

  private func allow(_ options: [String], for name: String) throws {
    var words = options
    let only = words.last == "--only"
    if only { words.removeLast() }
    let pairs = stride(from: 0, to: words.count, by: 2).map { words[$0..<min($0 + 2, words.count)] }
    guard !pairs.isEmpty, pairs.allSatisfy({ $0.count == 2 && $0.first == "--program" }) else {
      throw Failure(usage)
    }
    let commands = pairs.map { $0.last! }
    if commands == ["any"], !only {
      try change(.allowPrograms(name: name, programs: nil, only: false))
      return print("\(name): every program")
    }
    guard !commands.contains("any") else { throw Failure("Use --program any alone") }
    // All are checked before anything changes.
    let programs = try commands.map { try ProgramCheck($0).program }
    try change(.allowPrograms(name: name, programs: programs, only: only))
    print("\(name): only secret run with \(Self.list(try entry(name)?.programs ?? programs))")
    for program in programs {
      if !program.survivesUpdates {
        print("Nobody known has signed \(program.quotedPath), so allow it again after every update")
      }
      if program.runsOthers {
        print(
          "\(program.quotedPath) can run any other program or script, and all of them get this credential too"
        )
      }
    }
  }

  private static func list(_ programs: [Program]) -> String {
    programs.map(\.quotedPath).joined(separator: ", ")
  }

  /// `vault default [MODE]`, for credentials that are added later.
  func vaultCommand(_ args: [String]) throws {
    if args == ["import"] || args == ["import", "--apply"] {
      return try Move(places: self).importAll(apply: args.count == 2)
    }
    guard args.first == "default" else { throw Failure(usage) }
    let old = try defaultLimits()
    guard args.count > 1 else { return print(old.text) }
    let limits = try Self.limits(Array(args.dropFirst()))
    if limits.mode == .open, old.mode != .open { try confirmOpen("get every credential you add from now on") }
    try change(.setDefault(limits))
    print("New credentials: \(limits.text)")
  }

  func defaultLimits() throws -> Limits {
    guard case .limits(let limits) = try request(.defaultLimits) else {
      throw Failure("Unexpected answer from the secret service")
    }
    return limits
  }

  static func limits(_ args: [String]) throws -> Limits {
    guard let mode = args.first.flatMap(Mode.init) else { throw Failure(usage) }
    var minutes = mode == .session ? sessionMinutes : nil
    if args.count > 1 {
      guard mode == .session, args.count == 3, args[1] == "--minutes", let number = Int(args[2]),
        Limits.minutes.contains(number)
      else { throw Failure("Use --mode session --minutes N, with 5 to 480 minutes") }
      minutes = number
    }
    return Limits(mode: mode, minutes: minutes)
  }

  func confirmOpen(_ action: String) throws {
    print("Any program that runs as you will be able to \(action), without asking you.")
    if !Platform.hasChip {
      print(
        "\(Words.withoutChip) in memory until it restarts\n"
          + "or you run secret lock, even while the screen is locked.")
    }
    print("Type open to continue: ", terminator: "")
    fflush(stdout)
    guard readLine() == "open" else { throw Denied("Cancelled") }
  }

  // MARK: Showing

  func showDetails(_ entry: IsolatedEntry) {
    guard let limits = entry.limits else { return }
    guard let since = entry.since else {
      print(
        "Mode ask, because its settings are damaged. Its limits and programs are unknown. Choose again, with")
      print("secret edit \(entry.name) " + Vault.repair(entry.kind))
      return
    }
    print("Mode", limits.text)
    if let programs = entry.programs {
      print(
        "Programs",
        programs.isEmpty ? "none. Choose with secret edit \(entry.name) --program PATH" : Self.list(programs))
    }
    if let expires = entry.expires {
      print("Expires", expires + (expires < Self.day(Date()) ? " (this date has passed)" : ""))
    }
    if let used = entry.used {
      print("Last used", Date(timeIntervalSince1970: Double(used) / 1000), "by", entry.use ?? "")
    } else {
      print("No use recorded since", Self.day(Date(timeIntervalSince1970: Double(since) / 1000)))
    }
  }

  static func day(_ date: Date, in calendar: Calendar = Calendar(identifier: .gregorian)) -> String {
    let parts = calendar.dateComponents([.year, .month, .day], from: date)
    return String(format: "%04d-%02d-%02d", parts.year!, parts.month!, parts.day!)
  }

  /// A new value often has a new date.
  func remindOfDate(_ name: String) throws {
    guard let date = try entry(name)?.expires else { return }
    print("Its expiry date is still \(date). To change it, run secret edit \(name) --expires DATE")
  }

  // MARK: Notices

  private func allNotices() throws -> [Notice] {
    guard case .notices(let all) = try request(.notices) else {
      throw Failure("Unexpected answer from the secret service")
    }
    return all
  }

  func notices(_ args: [String]) throws {
    if args == ["--clear"] {
      try change(.clearNotices)
      return print("Cleared")
    }
    guard args.isEmpty else { throw Failure(usage) }
    let all = try allNotices()
    if all.isEmpty { return print("No notices") }
    for notice in all {
      let date = Date(timeIntervalSince1970: Double(notice.last) / 1000)
      // The name of the program is what the caller said.
      let program = notice.program.map { " for a program that was called \"\($0)\"" } ?? ""
      print(
        "\(notice.name): \(Self.uses(notice.count)) without approval, last \(date) by \(notice.use)\(program)"
      )
    }
    print("To clear them, run secret notices --clear")
  }

  private static func uses(_ count: Int) -> String { "\(count) use\(count == 1 ? "" : "s")" }

  /// After any command that spoke to the service. Showing this clears nothing, because another program
  /// could start `secret` only to use it up.
  func mentionNotices() {
    defer { mentionAlerts() }
    guard hasAsked, Console.showsErrors else { return }
    // Otherwise `secret lock` would ask for the passphrase of the vault that it has just locked.
    (try? client())?.asks = false
    guard let all = try? allNotices(), !all.isEmpty else { return }
    let count = all.reduce(0) { $0 + $1.count }
    note("\(Self.uses(count)) of open credentials. See secret notices")
  }

  // MARK: Setup

  /// Empty without a vault.
  func waysToApprove() throws -> [String] {
    guard try client() != nil else { return [] }
    let ways: (key: Bool, finger: Bool, passphrase: Bool)
    switch try request(.ways) {
    case .ways(let touchID, let passphrase): ways = (touchID, false, passphrase)
    case .waysWithKey(_, let passphrase): ways = (true, false, passphrase)
    case .waysWithFinger(let kind, let passphrase): ways = (kind != nil, true, passphrase)
    default: throw Failure("Unexpected answer from the secret service")
    }
    return (ways.key ? ["security key"] : []) + (ways.finger ? ["fingerprint reader"] : [])
      + (ways.passphrase ? ["passphrase"] : [])
  }

  /// For `doctor`.
  func recommendVault() {
    guard isInstalled else { return print("Vault: not set up. Run secret service install") }
    guard let count = try? store.names().count, count > 0 else { return }
    print(
      "Vault: \(count) credential\(count == 1 ? " is" : "s are") still in the login Keychain. "
        + "Run secret vault import")
  }

  /// The last questions of setup. The service is installed by then.
  func setUpVault() throws {
    print(
      """

      How should new credentials open?
        1  Ask once in each terminal, and again after 15 minutes (recommended)
        2  Ask every time
      With 1, any program in that terminal can use the credential until then, also an agent. For anything
      valuable, ask every time. Names with prod or production, and codes, always do.
      """)
    print("Type a number, or press Return for 1: ", terminator: "")
    fflush(stdout)
    switch readLine() {
    case "", "1":
      let limits = Limits(mode: .session, minutes: 15)
      try change(.setDefault(limits))
      print("New credentials: \(limits.text)")
    case "2": break
    default: throw Denied("Cancelled")
    }
    try Move(places: self).offerImport()
  }
}
