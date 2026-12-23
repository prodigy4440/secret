import Foundation
import VaultCore
import VaultMac

/// Moving login entries into the encrypted vault, with `secret move`, `secret vault import` and setup.
extension Move {
  /// A login entry as it was when the user saw how the vault will open it.
  struct Arrival {
    let name: String
    let description: String
    let rule: String
    let limits: Limits

    var text: String {
      name + "  " + limits.fullText + (EntryKind(rule: rule) == .brokerOnly ? ", broker-only" : "")
    }
  }
  struct Problem {
    let name: String
    let reason: String
    // A name in the Keychain can be any text.
    var text: String { "\((try? validate(name)) == nil ? name.debugDescription : name): \(reason)" }
  }

  private static let groupSize = 64

  /// Reads no value and changes nothing.
  private func plan(_ names: Set<String>) throws -> (moving: [Arrival], staying: [Problem]) {
    let usual = try places.defaultLimits()
    let login = Dictionary(grouping: try store.names()) { $0 }
    let copies = Dictionary(uniqueKeysWithValues: try places.entries().map { ($0.name, $0) })
    var moving: [Arrival] = []
    var staying: [Problem] = []
    for name in names.sorted() {
      do {
        guard (try? validate(name)) != nil else {
          throw Failure("Its name cannot be used. Rename it in Keychain Access first")
        }
        guard login[name]?.count == 1 else {
          throw Failure("It is in two keychains. Remove one in Keychain Access first")
        }
        try places.checkDamage(name)
        let rule = try store.policy(name)
        let text = try details(name).description
        try checkFits(name, description: text)
        // Everything except the value, which is only read after the approval.
        try BackupEntry(name: name, value: "unchanged", description: text, rule: rule).check()
        let asks = !rule.isEmpty || production(name)
        var limits = asks ? .strictest : usual
        if let copy = copies[name] {
          try check(name, equals: copy)
          if copy.programs?.isEmpty == true {
            throw Failure("Its copy in the vault allows no program. See secret info \(name)")
          }
          limits = asks ? Limits(mode: .ask, programs: copy.programs) : Self.limits(of: copy)
        }
        moving.append(Arrival(name: name, description: text, rule: rule, limits: limits))
      } catch { staying.append(Problem(name: name, reason: "\(error)")) }
    }
    return (moving, staying)
  }

  private static func limits(of copy: IsolatedEntry) -> Limits {
    // With damaged settings, it already asks every time.
    copy.limits ?? .strictest
  }

  private func show(_ arrivals: [Arrival]) {
    guard !arrivals.isEmpty else { return }
    print("How the vault will open each credential:")
    for arrival in arrivals { print("  " + arrival.text) }
  }

  private func show(_ problems: [Problem]) {
    guard !problems.isEmpty else { return }
    print("These stay in the login Keychain:")
    for problem in problems { print("  " + problem.text) }
  }

  private static let advice =
    (Platform.hasChip
      ? "Other programs cannot read the vault from disk. It cannot leave this Mac by itself."
      : "Other programs cannot read the vault from disk. A copy of it is only as safe as your passphrase.")
      + """
       If the Mac is lost,
      erased or repaired, the vault is gone, and only an encrypted backup can bring the credentials back.
      """
  private static let exposed =
    "Programs could read these until now, so replace important ones at their provider."

  // MARK: Commands

  /// `secret move NAME... --to service`.
  func toVault(_ names: [String]) throws {
    let plan = try plan(Set(names))
    if let problem = plan.staying.first { throw Failure("Nothing was moved. \(problem.text)") }
    show(plan.moving)
    print(Self.advice)
    print("Run secret backup FILE afterwards.")
    guard Self.ask("Type yes to continue: ") == "yes" else { throw Denied("Cancelled") }
    _ = try bring(plan.moving)
    print(Self.exposed)
  }

  /// `secret vault import`.
  func importAll(apply: Bool) throws {
    guard Platform.sealing else {
      throw Failure("This needs the encrypted vault, which this service does not use yet")
    }
    // An interruption after the last one leaves only the mark.
    if apply { places.forgetFinishedMoves() }
    let plan = try plan(Set(store.names()))
    guard !plan.moving.isEmpty || !plan.staying.isEmpty else {
      return print("Nothing to import. The login Keychain has no credentials.")
    }
    show(plan.moving)
    show(plan.staying)
    guard !plan.moving.isEmpty else { return print("Nothing can be moved.") }
    guard apply else { return print("Preview only. Add --apply to move them into the vault.") }
    try start(plan.moving)
  }

  /// At the end of setup.
  func offerImport() throws {
    let names = Set(try store.names())
    guard !names.isEmpty else { return }
    try ChangeLock.take()
    let plan = try plan(names)
    print("\nThe login Keychain has credentials, and other programs can ask for them there.")
    show(plan.moving)
    show(plan.staying)
    guard !plan.moving.isEmpty else { return }
    guard Self.ask("Type yes to move them into the vault, or press Return to leave them there: ") == "yes"
    else { return print("To do it later, run secret vault import") }
    try start(plan.moving)
  }

  private func start(_ arrivals: [Arrival]) throws {
    print(Self.advice)
    try askAboutBackup()
    let (moved, staying) = try bring(arrivals, skipping: true)
    print("Moved \(moved) credential\(moved == 1 ? "" : "s") into the vault.")
    show(staying)
    guard moved > 0 else { return }
    print(Self.exposed)
    // Otherwise it is still in use.
    if try store.names().isEmpty { try offerToDeleteHistory() }
  }

  private static func ask(_ question: String) -> String? {
    print(question, terminator: "")
    fflush(stdout)
    return readLine()
  }

  private func askAboutBackup() throws {
    switch Self.ask("Do you have an encrypted backup of these credentials? Type yes or no: ") {
    case "yes": return
    case "no": break
    default: throw Denied("Cancelled. Nothing was moved")
    }
    guard let path = Self.ask("Type a path for a new backup, or press Return to stop: "), !path.isEmpty
    else { throw Denied("Cancelled. Nothing was moved") }
    // No shell has read this path.
    try places.backup(to: (path as NSString).expandingTildeInPath, loginOnly: false)
  }

  private func offerToDeleteHistory() throws {
    guard Audit.hasHistory else { return }
    print("The older history of your account still has names that every program can read.")
    guard Self.ask("Type delete to delete it, or press Return to keep it: ") == "delete" else { return }
    try Audit.deleteHistory()
  }

  // MARK: Moving

  /// One approval covers each group. With `skipping`, an entry that cannot be moved stays, and does not
  /// stop the others.
  private func bring(_ arrivals: [Arrival], skipping: Bool = false) throws -> (moved: Int, staying: [Problem])
  {
    // A problem with these files would otherwise stop the move halfway.
    _ = try AccessFile().rules()
    var staying: [Problem] = []
    var moved = 0
    var isDone = false
    defer { if !isDone { show(staying) } }
    for start in stride(from: 0, to: arrivals.count, by: Self.groupSize) {
      let group = Array(arrivals[start..<min(start + Self.groupSize, arrivals.count)])
      let originals: [String: BackupEntry]
      do {
        try places.change(.moveIn(names: group.map(\.name), limits: group.map(\.limits)))
        try Platform.reached(.approved)
        let read = try read(group, skipping: skipping)
        originals = read.originals
        staying += read.staying
      } catch {
        guard moved > 0 else { throw error }
        let message = "Moved \(moved) of \(arrivals.count), then stopped: \(error). Run the command again."
        throw error is Denied ? Denied(message) : Failure(message)
      }
      let copies = Dictionary(uniqueKeysWithValues: try places.entries().map { ($0.name, $0) })
      let limits = Dictionary(uniqueKeysWithValues: group.map { ($0.name, $0.limits) })
      let names = group.map(\.name).filter { originals[$0] != nil }
      let stopped = try each(names, after: moved, of: arrivals.count) { name in
        try bring(originals[name]!, limits: limits[name]!, copy: copies[name], skipping: skipping)
      }
      staying += stopped
      moved += names.count - stopped.count
    }
    isDone = true
    return (moved, staying)
  }

  /// Everything is read and checked before the first change.
  private func read(_ group: [Arrival], skipping: Bool) throws -> (
    originals: [String: BackupEntry], staying: [Problem]
  ) {
    var originals: [String: BackupEntry] = [:]
    var staying: [Problem] = []
    let login = Dictionary(grouping: try store.names()) { $0 }
    for arrival in group {
      let name = arrival.name
      do {
        guard login[name]?.count == 1, try isUnchanged(arrival) else {
          throw Failure("It has changed in the login Keychain. Run the command again")
        }
        let entry = BackupEntry(
          name: name, value: try store.read(name), description: arrival.description, rule: arrival.rule)
        try entry.check()
        originals[name] = entry
      } catch  where skipping {
        staying.append(Problem(name: name, reason: "\(error)"))
      } catch {
        let message = "Nothing was moved. Problem with \(name): \(error)"
        throw error is Denied ? Denied(message) : Failure(message)
      }
    }
    return (originals, staying)
  }

  private func isUnchanged(_ arrival: Arrival) throws -> Bool {
    let text = try details(arrival.name).description
    return try text.hasSameBytes(as: arrival.description)
      && store.policy(arrival.name).hasSameBytes(as: arrival.rule)
  }

  private func bring(_ entry: BackupEntry, limits: Limits, copy: IsolatedEntry?, skipping: Bool) throws {
    let name = entry.name
    if let copy {
      // The original may have been protected since.
      if Self.limits(of: copy) != limits {
        try places.change(.limit(name: name, to: Limits(mode: limits.mode, minutes: limits.minutes)))
      }
    } else {
      try places.change(
        .add(
          name: name, value: entry.value, description: entry.description,
          rule: entry.rule.isEmpty ? "touch" : entry.rule, limits: limits))
    }
    try Platform.reached(.saved)
    let differ = Failure.differ(name)
    do { try places.verify(name, entry.value) } catch let error as Failure
      where skipping && "\(error)" == "\(differ)"
    { throw Staying(reason: "\(differ)") }
    try Platform.reached(.verified)
    let arrival = Arrival(name: name, description: entry.description, rule: entry.rule, limits: limits)
    do {
      guard try store.read(name).hasSameBytes(as: entry.value), try isUnchanged(arrival) else {
        throw skipping ? differ : Failure("It changed in the login Keychain during the move")
      }
    } catch  where skipping { throw Staying(reason: "\(error)") }
    try places.removeAccess(name, helping: true)
    try Platform.reached(.ended)
    try store.delete(name)
    try Platform.reached(.deleted)
  }
}

extension AccessRule {
  /// What allows the same again, for as long. Nil if this has already ended.
  var command: String? {
    guard active(at: Date()) else { return nil }
    var words = ["secret access allow", agent.rawValue, name]
    switch kind {
    case .metadata: break
    case .check: words.append("--broker")
    case .fetch: words.append("--fetch " + (fields?.paths.joined(separator: ",") ?? ""))
    // The definition was in a file of the user.
    case .action: words.append("--action FILE")
    case .otp: words.append("--otp")
    }
    if minutes > 0 { words.append("--minutes \(minutes)") }
    if let created, let expires {
      let hours = Int(expires.timeIntervalSince(created) / 3600)
      words.append("--expires " + (hours % 24 == 0 ? "\(hours / 24)d" : "\(hours)h"))
    }
    return words.joined(separator: " ")
  }
}

extension Places {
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
