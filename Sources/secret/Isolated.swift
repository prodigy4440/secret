import Foundation
import VaultCore

/// Finds where each credential lives: the login Keychain, or the isolated service if this Mac has
/// one. Without the service, every command works as if this type did not exist.
final class Places {
  private enum Connection {
    case none
    case failed(Error)
    case ready(ServiceClient)
  }
  let store: Store
  private let seconds: TimeInterval
  /// Whether a command has used the service.
  private(set) var hasAsked = false
  /// Whether a command has tried to connect, and whether the user was told about decoys.
  private(set) var hasLooked = false
  var hasMentioned = false
  private var saved: (entries: [IsolatedEntry], damaged: [DamagedEntry])?

  init(_ store: Store, seconds: TimeInterval = 30) {
    self.store = store
    self.seconds = seconds
  }

  private lazy var service: Connection = {
    hasLooked = true
    guard !store.native else { return .none }
    do {
      guard let client = try Platform.connect(seconds: seconds) else { return .none }
      // A stuck service must not hold up commands about login entries for long.
      client.seconds = min(seconds, 5)
      defer { client.seconds = seconds }
      guard case .status(_, let enrolled, _) = try client.send(.status) else {
        throw Failure("Unexpected answer from the secret service")
      }
      // Otherwise the user would type a value before hearing that nothing can keep it.
      guard enrolled || hasLoginKeychain else {
        throw Failure("secret is not set up for you yet. Run \(Words.enroll), with your name")
      }
      // Another user of this Mac may have installed it only for themselves.
      return enrolled ? .ready(client) : .none
    } catch { return .failed(error) }
  }()

  /// Fails if there is a service but it cannot be used.
  func client() throws -> ServiceClient? {
    switch service {
    case .none: return nil
    case .failed(let error): throw error
    case .ready(let client): return client
    }
  }

  /// True if there is a service, but it did not answer correctly.
  var isUnavailable: Bool {
    if case .failed = service { return true }
    return false
  }

  /// False on a Mac without the service, or if it is not set up for this user.
  var isInstalled: Bool {
    if case .none = service { return false }
    return true
  }

  /// Later lookups ask the service again.
  func forget() { saved = nil }

  /// `ready` runs last, after the user approved and just before the service acts.
  func request(
    _ request: ServiceRequest, call: Cancellation = Cancellation(), ready: () throws -> Void = {}
  ) throws -> ServiceMessage {
    guard let client = try client() else {
      throw Failure("The service is not installed. Run secret service install")
    }
    hasAsked = true
    switch request {
    case .list, .grants, .history, .notices, .defaultLimits, .ways, .decoys, .clearAlerts, .browsers,
      .openInBrowser:
      break
    default: saved = nil
    }
    // A website may take up to 30 seconds.
    let usual = client.seconds
    if request.usesWeb { client.seconds = max(usual, 45) }
    if case .openInBrowser = request { client.seconds = max(usual, Service.pageSeconds + 10) }
    if case .use(let use) = request, use.how == .signIn || use.how == .signInCode {
      client.seconds = max(usual, Service.signInSeconds + 10)
    }
    defer { client.seconds = usual }
    return try client.perform(
      request,
      prove: { challenge, message in
        if challenge.note != nil { call.askAgain() }
        let proof = try whileAllowed(call, { Self.isWaiting(client) }) {
          try Platform.prove(
            challenge, request: message, seconds: max(1, challenge.expires - Service.clock()),
            cancellation: $0)
        }
        try ready()
        return proof
      },
      unlock: { lock, handle in
        let key = try Platform.unlock(lock, handle: handle)
        try ready()
        return key
      }, isWanted: { !call.isCancelled }, ready: ready)
  }

  /// False once the service has dropped the approval, for example after a revocation.
  private static func isWaiting(_ client: ServiceClient) -> Bool {
    if case .failed? = try? client.send(.waiting) { return false }
    return true
  }

  // MARK: Finding entries

  private func load() throws -> (entries: [IsolatedEntry], damaged: [DamagedEntry]) {
    if let saved { return saved }
    guard try client() != nil else { return ([], []) }
    var entries: [IsolatedEntry] = []
    var damaged: [DamagedEntry] = []
    var more = true
    while more {
      guard
        case .entries(let page, let bad, let next) = try request(
          .list(after: entries.last?.name ?? "")), !next || !page.isEmpty
      else { throw Failure("Unexpected answer from the secret service") }
      entries += page
      damaged += bad
      more = next
    }
    saved = (entries, damaged)
    return (entries, damaged)
  }

  func entries() throws -> [IsolatedEntry] { try load().entries }
  func damagedEntries() throws -> [DamagedEntry] { try load().damaged }
  func entry(_ name: String) throws -> IsolatedEntry? {
    try entries().first { $0.name == name }
  }
  func isDamaged(_ name: String) throws -> Bool { try damagedID(name) != nil }

  /// v0.7.0's files are named after the entry. Encrypted ones are not, but their notes know the name.
  func damagedID(_ name: String) throws -> String? {
    // What was set aside leaves its name free.
    try load().damaged.first {
      ($0.id == Vault.id(name) || $0.name == name) && $0.reason != .setAside
    }?.id
  }

  /// Where to look for `name`. An entry in both places comes from an interrupted move, and using
  /// either copy could be wrong.
  func isIsolated(_ name: String) throws -> Bool {
    if case .none = service { return false }
    let inLogin = try store.names().contains(name)
    if case .failed(let error) = service, inLogin {
      guard !Unfinished.contains(name) else {
        throw Failure("\(name) has an unfinished move, which needs the service. \(error)")
      }
      guard !changing || !Unfinished.isMarked else {
        throw Failure("Nothing can change after an unfinished move without the service. \(error)")
      }
      return false
    }
    try checkDamage(name)
    guard let entry = try entry(name) else {
      if changing { Unfinished.remove(name) }
      return false
    }
    guard !inLogin else { throw Self.unfinished(entry) }
    return true
  }

  static func unfinished(_ entry: IsolatedEntry) -> Failure {
    let name = entry.name
    // Only the isolated copy can have a username.
    return Failure(
      "\(name) is in both places after an unfinished move. Compare them with secret info \(name). "
        + "Then finish with secret move \(name) --to service"
        + (entry.username == nil ? ", or --to keychain" : ""))
  }

  func checkDamage(_ name: String) throws {
    guard let id = try damagedID(name) else { return }
    if let entry = try load().damaged.first(where: { $0.id == id }), entry.reason != nil {
      throw Failure(problem(entry))
    }
    throw Failure(
      "The isolated copy of \(name) is damaged. "
        + "Remove it with secret delete damaged:\(id) --yes")
  }

  func contains(_ name: String) throws -> Bool {
    if try store.names().contains(name) { return true }
    return try entry(name) != nil
  }

  /// Login entries stay available when the service does not answer.
  func allNames(warn: Bool = true) throws -> [String] {
    let login = try store.names()
    if case .none = service { return login }
    do { return Set(login).union(try entries().map(\.name)).sorted() } catch {
      // Without another place, a list without them would look complete.
      guard hasLoginKeychain else { throw error }
      if warn { note("Isolated credentials are not shown. \(error)") }
      return login
    }
  }

  /// Marks entries for people. Scripts keep getting plain names.
  func label(_ name: String) -> String {
    guard Console.showsOutput, let entry = try? entry(name) else { return name }
    if (try? store.names().contains(name)) == true { return name + " (in both places)" }
    let mode = entry.mode.flatMap { $0 == .ask ? nil : ", " + $0.rawValue } ?? ""
    return name + (entry.kind == .code ? " (isolated, code)" : " (isolated\(mode))")
  }

  /// What is wrong with an entry, and what to do.
  func problem(_ entry: DamagedEntry) -> String {
    let name = entry.name ?? "with an unreadable name"
    switch entry.reason {
    case .newer: return "Isolated credential \(name) needs a newer version of secret"
    case .unreadable:
      return
        "Isolated credential \(name) cannot be read now. Try again, also after restarting this \(Words.computer). "
        + "If that does not help, set it aside with secret delete damaged:\(entry.id) --yes"
    case .settings:
      return "The settings of the isolated credential \(name) cannot be read now. Try again, also after "
        + "restarting this \(Words.computer). If that does not help, set only the settings aside with "
        + "secret delete damaged:\(entry.id) --yes. The credential stays, and then asks every time"
    case .setAside:
      return "Isolated credential \(name) was set aside, and could still be good. It comes back by itself "
        + "when it can be read again after a restart, unless another one has its name. "
        + "Then it asks every time, and agents have no access to it. "
        + "Delete it for good with secret delete damaged:\(entry.id) --yes"
    case .repeated:
      return "Two isolated credentials have the name \(name), so neither can be used until one is deleted "
        + "with secret delete damaged:\(entry.id) --yes"
    case nil:
      return "Damaged isolated credential \(name). Remove it with secret delete damaged:\(entry.id) --yes"
    }
  }

  func reportDamaged() {
    for entry in (try? load().damaged) ?? [] {
      note(problem(entry))
    }
  }

  func note(_ text: String) {
    try? FileHandle.standardError.write(contentsOf: Data("secret: \(text)\n".utf8))
  }

  // MARK: Agents and history

  func grants() throws -> (rules: [AccessRule], damaged: [String]) {
    guard try client() != nil else { return ([], []) }
    var rules: [AccessRule] = []
    var damaged: [String] = []
    var more = true
    while more {
      guard
        case .grants(let page, let bad, let next) = try request(
          .grants(after: rules.last?.id.uuidString ?? "")), !next || !page.isEmpty
      else { throw Failure("Unexpected answer from the secret service") }
      rules += page
      damaged += bad
      more = next
    }
    return (rules, damaged)
  }

  /// Active grants for `secret_list`, and every name that is isolated. Login entries stay
  /// available when the service does not answer.
  func agentRules(_ agent: Client, _ workspace: Workspace) -> (
    rules: [AccessRule], isolated: Set<String>
  ) {
    guard let login = try? Set(store.names()), let entries = try? entries(),
      let rules = try? grants().rules
    else { return ([], []) }
    let isolated = Set(entries.map(\.name))
    // An entry in both places is not used until its move is finished.
    let usable = isolated.subtracting(login)
    return (
      rules.filter {
        $0.agent == agent && $0.workspace == workspace && usable.contains($0.name)
          && $0.active(at: Date())
      }, isolated
    )
  }

  /// Both histories, in time order.
  func history() throws -> Data {
    let local = plainHistory(try Audit.history())
    do {
      guard try client() != nil else { return local }
      var other = Data()
      var more = true
      while more {
        guard case .history(let part, let next) = try request(.history(skip: other.count)),
          !next || !part.isEmpty
        else { throw Failure("Unexpected answer from the secret service") }
        other += part
        more = next
      }
      return mergeHistory(local, other)
    } catch {
      note("Isolated history is not shown. \(error)")
      return local
    }
  }

  /// Runs `secret access` if it is about isolated grants. Returns false to continue as usual.
  private func access(_ args: [String]) throws -> Bool {
    switch args.first {
    case "list" where args.count == 1:
      guard try serviceIsUsable() else { return false }
      let (rules, damaged) = try grants()
      let local = Result { try AccessFile().rules() }
      let now = Date()
      try emitJSON(
        ((try? local.get()) ?? []).map { $0.summary(at: now) }
          + rules.map {
            var summary = $0.summary(at: now)
            summary.isolated = true
            return summary
          })
      if !damaged.isEmpty {
        note(
          "\(damaged.count) damaged isolated grants cannot be used. "
            // Only the files of v0.7.0 have IDs that `revoke` takes.
            + (UUID(uuidString: damaged[0]).map { "Remove them with secret access revoke \($0.uuidString)" }
              ?? "Remove them with secret access revoke --all, which ends all other access too"))
      }
      _ = try local.get()
      return true
    case "allow" where args.count >= 3:
      // An agent signs in to a login, which is not the name of an entry.
      let name = args.contains("--sign-in") ? Login(name: args[2]).password : args[2]
      guard try isIsolated(name), let entry = try entry(name) else { return false }
      let request = try parseAllow(Array(args.dropFirst()))
      let workspace = try Workspace.current()
      guard entry.kind != .code || request.kind == .metadata || request.kind == .otp else {
        throw Denied(
          "\(request.name) is an authenticator code. Use --otp, or no option to show only its name")
      }
      var rule = try request.rule(workspace: workspace, policy: entry.rule)
      if rule.action != nil {
        try store.review(rule.reviewText)
        // Reading takes time, and the service only accepts grants that start now.
        rule = try request.rule(workspace: workspace, policy: entry.rule)
      }
      try change(.allow(rule))
      print("Allowed \(rule.id)")
      return true
    default: return false
    }
  }

  /// False without a service, or with a note if it cannot be used.
  private func serviceIsUsable() throws -> Bool {
    do { return try client() != nil } catch {
      note("Isolated grants are not shown. \(error)")
      return false
    }
  }

  /// Removes access in both places. A problem in one never stops the other.
  private func revoke(_ args: [String]) throws {
    guard let filter = GrantFilter(args) else { throw Failure(usage) }
    var count = 0
    var problems: [String] = []
    do {
      if case .revoked(let removed, let damaged, let sending)? = try revokeIsolated(filter) {
        count += removed
        if damaged > 0 {
          note(
            "\(damaged) damaged isolated grant\(damaged == 1 ? "" : "s") cannot be used, but may "
              + "match. Remove everything with secret access revoke --all")
        }
        if sending > 0 {
          note(
            "\(sending) approved change\(sending == 1 ? " was" : "s were") already being sent and "
              + "cannot be recalled")
        }
      }
    } catch { problems.append("Isolated grants may still be active. \(error)") }
    do {
      let local = try AccessFile().revoke(filter, audit: store.audit)
      count += local.count
      if filter != .all, !local.damaged.isEmpty, args.count == 2 {
        note(
          "Damaged grants cannot be used, but were not removed: "
            + local.damaged.joined(separator: ", "))
      }
    } catch { problems.append("\(error)") }
    if args.count == 1, filter != .all {
      if count > 0 { print("Revoked \(args[0])") } else if problems.isEmpty { throw Failure("Unknown rule") }
    } else {
      print("Revoked \(count) grant\(count == 1 ? "" : "s")")
    }
    guard problems.isEmpty else { throw Failure(problems.joined(separator: "\n")) }
  }

  /// Tries again if the service does not answer, because other programs may be keeping it busy.
  private func revokeIsolated(_ filter: GrantFilter) throws -> ServiceMessage? {
    let end = Date().addingTimeInterval(10)
    var places = self
    while true {
      do {
        guard try places.client() != nil else { return nil }
        let reply = try places.request(.revoke(filter))
        guard case .revoked = reply else {
          throw Failure("Unexpected answer from the secret service")
        }
        return reply
      } catch let error as Unanswered {
        guard Date() < end else { throw error }
        Thread.sleep(forTimeInterval: 0.1)
        places = Places(store, seconds: seconds)
      }
    }
  }

  /// Says which agent access ended because its entry was deleted, renamed or moved.
  func endingAccess<T>(to names: [String], _ work: () throws -> T) throws -> T {
    let ending = try grants().rules.filter { names.contains($0.name) }
    let result = try work()
    // The work is done, so a problem here must not look like a failure.
    guard !ending.isEmpty, let left = try? Set(grants().rules.map(\.id)) else { return result }
    for rule in ending where !left.contains(rule.id) {
      print("Removed agent access \(rule.id) (\(rule.agent.rawValue)) to \(rule.name)")
    }
    return result
  }

  // MARK: Using entries

  /// One approval for all of them.
  func read(_ names: [String], _ purpose: ServiceRequest.Purpose) throws -> [String: String] {
    guard !names.isEmpty else { return [:] }
    guard case .values(let values) = try request(.read(names: names, purpose: purpose)),
      values.count == names.count
    else { throw Failure("Unexpected answer from the secret service") }
    return Dictionary(uniqueKeysWithValues: zip(names, values))
  }

  /// Proves that an entry this connection has just added can be opened on this Mac.
  func verify(_ name: String, _ value: String) throws {
    guard case .lock(let lock, let handle) = try request(.reopen(name: name)) else {
      throw Failure("Unexpected answer from the secret service")
    }
    _ = try request(.verify(name: name, value: value, key: Platform.unlock(lock, handle: handle)))
  }

  func change(_ request: ServiceRequest) throws {
    guard case .done = try self.request(request) else {
      throw Failure("Unexpected answer from the secret service")
    }
  }

  /// Whether a new entry goes to the service. Fails if the name is taken there, or if the service
  /// should be used but cannot be.
  func isolatesNew(_ name: String, login: Bool) throws -> Bool {
    do {
      guard try client() != nil else { return false }
      let taken = try isDamaged(name)
      guard try entry(name) == nil, !taken else {
        throw Failure("\(name) already exists as an isolated credential")
      }
      return !login
    } catch {
      if case .failed = service {
        if login { return false }
        throw Failure(
          "\(error)" + (hasLoginKeychain ? ". Add --keychain to use the login Keychain instead" : ""))
      }
      throw error
    }
  }

  func add(_ name: String, _ value: String, description: String = "") throws {
    guard try !store.names().contains(name) else {
      throw Failure("\(name) already exists in the login Keychain")
    }
    try change(.add(name: name, value: value, description: description, rule: "touch"))
    print("Saved \(name) as an isolated credential")
  }

  /// Agents were allowed to use it under the weaker protection. With `helping`, first says how to allow
  /// it again, so that an interruption cannot lose that.
  func removeAccess(_ name: String, helping: Bool = false) throws {
    try remove(AccessFile().rules().filter { $0.name == name }, helping: helping)
  }

  private func remove(_ rules: [AccessRule], helping: Bool = false) throws {
    for rule in rules {
      if helping, let command = rule.command {
        let folder = rule.workspace.path
        print(
          "To allow \(rule.agent.rawValue) again, run this in \(hasHiddenText(folder) ? "its folder" : folder):"
        )
        print("  " + command)
      }
      try FileManager.default.removeItem(at: AccessFile().file(rule.id))
      print("Removed agent access \(rule.id) (\(rule.agent.rawValue)) to \(rule.name)")
    }
  }

  /// For a login entry that is deleted. Its access would work again with the next one of this name.
  func endAccess(to name: String) throws {
    guard !store.native else { return }
    let damaged = try end([name])
    warn(damaged)
  }

  /// Before several entries are created, so that a grant that cannot be read stops all of them or none.
  func checkGrants(for names: [String]) throws {
    guard !store.native else { return }
    let access = AccessFile()
    let damaged = try access.readable().damaged
    for name in names {
      if let file = damaged.first(where: { access.couldAllow(name, $0) }) {
        throw Failure(
          "This grant cannot be read, but could allow access to \(name) later. Update secret, or remove the "
            + "file: \(file.path)")
      }
    }
  }

  /// Just before a login entry gets a free name, by creating it or by renaming `old`. An older version or
  /// Keychain Access may have left access to that name.
  func freeName(_ name: String, renaming old: String? = nil) throws {
    // A taken name is refused later, and then nothing may end.
    guard !store.native, try !store.names().contains(name) else { return }
    try checkGrants(for: [name])
    let damaged = try end([name] + (old.map { [$0] } ?? []))
    if old != nil { warn(damaged) }
  }

  private func end(_ names: [String]) throws -> [URL] {
    // A sandbox can forbid this file. Then only an approval that is open right now could still count.
    try? AccessFile().dropOpenApprovals()
    let (rules, damaged) = try AccessFile().readable()
    try remove(rules.filter { names.contains($0.name) })
    return damaged
  }

  private func warn(_ damaged: [URL]) {
    guard !damaged.isEmpty else { return }
    note(
      "Damaged grants cannot be used, but were not removed: "
        + damaged.map(\.path).joined(separator: ", "))
  }

  /// Without the service, unfinished moves are only known by a mark.
  func forgetFinishedMoves() {
    guard Unfinished.isMarked, let login = try? store.names(), let all = try? load() else { return }
    let isolated = all.entries.map(\.name) + all.damaged.compactMap(\.name)
    if Set(login).isDisjoint(with: isolated) { Unfinished.remove(nil) }
  }

  /// For `restore`, which must not create a name that is already isolated.
  func namesToKeep(applying: Bool) throws -> [String] {
    do { return try entries().map(\.name) } catch {
      guard !applying else { throw error }
      note("Isolated credentials are not compared. \(error)")
      return []
    }
  }

  // MARK: Commands

  static let noLoginKeychain = Failure("Only a Mac has a login Keychain")

  /// Decoys need the encrypted vault.
  private static let commands = known.union(Platform.sealing ? ["browser", "decoy"] : [])
  private static let known: Set = [
    "access", "add", "backup", "broker", "copy", "delete", "edit", "generate", "get", "import",
    "info", "lock", "login", "move", "notices", "otp", "pick", "protect", "rename", "restore", "rotate",
    "set",
    "unprotect",
    "vault",
  ]
  private static let reading: Set = ["backup", "broker", "copy", "get", "info", "lock", "notices", "pick"]
  /// Whether this command holds the lock.
  private var changing = false

  private func lockChanges(_ args: [String]) throws {
    let preview =
      ["import", "restore"].contains(args[0]) && !args.dropFirst(2).contains("--apply")
      || args == ["vault", "import"]
    let showsCode = args[0] == "otp" && args.dropFirst().first != "add"
    let showsLogin =
      args[0] == "login" && !["add", "delete", "edit", "rename"].contains(args.dropFirst().first)
    guard !Self.reading.contains(args[0]), !preview, !showsCode, !showsLogin,
      args.prefix(2) != ["access", "list"], args[0] != "decoy" || args.dropFirst().first == "add",
      // Changes no credential, and can wait minutes for the user or a page.
      args[0] != "browser"
    else { return }
    try ChangeLock.take()
    changing = true
  }

  /// Runs a command about isolated entries. Otherwise returns it for the login Keychain, without
  /// the options that only choose a place.
  func run(_ input: [String]) throws -> (args: [String]?, login: Bool) {
    // Other commands never wait for the service.
    guard !store.native, let command = input.first, Self.commands.contains(command) else {
      return (input, false)
    }
    var args = Self.oldNames(input)
    let login = args.last == "--login" && ["add", "set", "generate", "import"].contains(command)
    if login { args.removeLast() }
    let onlyKeychain =
      login || ["backup", "restore"].contains(command) && args.dropFirst(2).contains("--login")
    guard hasLoginKeychain || !onlyKeychain else { throw Self.noLoginKeychain }
    // Removing access must work even while another command is waiting for the user.
    if args.prefix(2) == ["access", "revoke"] {
      try revoke(Array(args.dropFirst(2)))
      return (nil, false)
    }
    if case .none = service {} else { try lockChanges(args) }
    if command == "move" {
      try Move(places: self).run(Array(args.dropFirst()))
      return (nil, false)
    }
    if command == "delete", args.count == 5, args[2] == "--yes", args[3] == "--from" {
      switch args[4] {
      case "login":
        _ = try store.authorize(args[1], "delete")
        try endAccess(to: args[1])
        try store.delete(args[1])
      case "service": try endingAccess(to: [args[1]]) { try change(.delete(name: args[1])) }
      default: throw Failure(usage)
      }
      Unfinished.remove(args[1])
      forgetFinishedMoves()
      return (nil, false)
    }
    if case .none = service {
      guard !["browser", "decoy", "lock", "notices", "vault"].contains(command) else {
        throw Failure("The service is not installed. Run secret service install")
      }
      return (args, login)
    }
    let done = try handle(command, args, login: login)
    return (done.handled ? nil : done.args, login)
  }

  /// `--keychain` and `keychain` replaced `--login` and `login`, which still work.
  private static func oldNames(_ input: [String]) -> [String] {
    var args = input
    switch (args[0], args.last) {
    case ("add", "--keychain"), ("set", "--keychain"), ("generate", "--keychain"), ("import", "--keychain"):
      // As a description, it is text.
      if args[args.count - 2] != "--description" { args[args.count - 1] = "--login" }
    case ("backup", _), ("restore", _):
      for index in args.indices.dropFirst(2) where args[index] == "--keychain" { args[index] = "--login" }
    case ("move", "keychain"), ("delete", "keychain"):
      if args.count > 3, ["--to", "--from"].contains(args[args.count - 2]) { args[args.count - 1] = "login" }
    default: break
    }
    return args
  }

  private func handle(_ command: String, _ args: [String], login: Bool) throws -> (
    handled: Bool, args: [String]
  ) {
    let name = args.count > 1 ? args[1] : ""
    switch (command, args.count) {
    case ("get", 2):
      guard try isIsolated(name) else { break }
      print(try read([name], Console.showsOutput ? .show : .output)[name]!)
      return (true, args)
    case ("copy", 2), ("pick", 1...2):
      let entry = command == "copy" ? name : try pick(allNames(), query: name)
      guard try isIsolated(entry) else { return (false, ["copy", entry]) }
      try copyValue(read([entry], .copy)[entry]!)
      return (true, args)
    case ("info", 2):
      let inLogin = try store.names().contains(name)
      if case .failed = service, inLogin { break }
      try checkDamage(name)
      guard let entry = try entry(name) else { break }
      print("Name", name)
      print("Description", entry.description)
      print("Updated", Date(timeIntervalSince1970: Double(entry.modified) / 1000))
      print("Stored in the isolated service")
      if entry.kind == .code { print("Kind authenticator code") } else { print("CLI policy", entry.rule) }
      if let username = entry.username { print("Username", username) }
      show(entry.sites)
      showDetails(entry)
      guard inLogin else { return (true, args) }
      print("\nAlso in the login Keychain, after an unfinished move:")
    case ("generate", 2...3):
      try validate(name)
      guard try isolatesNew(name, login: login) else { break }
      try add(name, password(length: args.count == 3 ? Int(args[2]) ?? 0 : 32))
      return (true, args)
    case ("set", 2), ("set", 4):
      guard args.count == 2 || args[2] == "--description" else { throw Failure(usage) }
      try validate(name)
      if login {
        _ = try isolatesNew(name, login: true)
      } else if try isIsolated(name) {
        guard args.count == 2 else {
          throw Failure("Use secret rotate and secret edit to change an isolated credential")
        }
        // Otherwise the new value would be typed before the service refuses it.
        guard try !isCode(name) else {
          throw Failure(
            "\(name) is an authenticator code. Use secret otp \(name), or secret rotate \(name) for a new setup key"
          )
        }
        try change(.rotate(name: name, value: hiddenValue()))
        print("Updated \(name)")
        return (true, args)
      } else if try !store.names().contains(name), try isolatesNew(name, login: false) {
        try add(name, hiddenValue(), description: args.count == 4 ? args[3] : "")
        return (true, args)
      }
    case ("import", 3), ("import", 4):
      guard args.count == 3 || args[3] == "--apply" else { throw Failure(usage) }
      let rows = try parseEnv(String(contentsOfFile: name, encoding: .utf8), prefix: args[2])
      let isolating = try rows.map { try isolatesNew($0.0, login: login) }.contains(true)
      let taken = Set((login ? (try? entries()) ?? [] : try entries()).map { $0.name.lowercased() })
      guard !rows.contains(where: { taken.contains($0.0.lowercased()) }) else {
        throw Failure("Existing entry, import cancelled")
      }
      guard isolating, args.count == 4 else { break }
      let existing = Set(try store.names().map { $0.lowercased() })
      guard !rows.contains(where: { existing.contains($0.0.lowercased()) }) else {
        throw Failure("Existing entry, import cancelled")
      }
      for (key, _) in rows { try Self.checkLength(key) }
      for (key, value) in rows { try add(key, value) }
      return (true, args)
    case ("edit", 4) where args[2] == "--description":
      guard try isIsolated(name) else { break }
      try change(.describe(name: name, text: args[3]))
      return (true, args)
    case ("edit", 4...) where args[2] == "--program" || [4, 6].contains(args.count):
      try edit(name, Array(args.dropFirst(2)))
      return (true, args)
    case ("vault", 2...):
      try vaultCommand(Array(args.dropFirst()))
      return (true, args)
    case ("lock", 1):
      // Must work at once, whatever else is going on.
      try change(.lock)
      print("Every session and every approval of an agent for the vault has ended")
      if (try? AccessFile().rules())?.contains(where: { $0.minutes > 0 }) == true {
        print(
          "An agent that you approved for a credential in the login Keychain can go on until its minutes are "
            + "over. To stop it now, revoke its access")
      }
      return (true, args)
    case ("notices", _):
      try notices(Array(args.dropFirst()))
      return (true, args)
    case ("decoy", _):
      try decoy(Array(args.dropFirst()))
      return (true, args)
    case ("browser", _):
      try browser(Array(args.dropFirst()))
      return (true, args)
    case ("rotate", 2):
      guard try isIsolated(name) else { break }
      try change(.rotate(name: name, value: isCode(name) ? setupKey().stored : hiddenValue()))
      print("Updated \(name)")
      try remindOfDate(name)
      return (true, args)
    case ("rename", 3):
      let moving = try isIsolated(name)
      guard moving else {
        _ = try isolatesNew(args[2], login: true)
        // Without an answer, the new name could already be taken there.
        _ = try client()
        break
      }
      guard try !store.names().contains(args[2]) else {
        throw Failure("\(args[2]) already exists in the login Keychain")
      }
      if try isCode(name) { try Self.checkCodeName(args[2]) }
      try endingAccess(to: [name]) { try change(.rename(name: name, to: args[2])) }
      return (true, args)
    case ("delete", 3) where args[2] == "--yes":
      if name.hasPrefix("damaged:") {
        try change(.deleteDamaged(id: String(name.dropFirst(8))))
        return (true, args)
      }
      guard try isIsolated(name) else { break }
      try endingAccess(to: [name]) { try change(.delete(name: name)) }
      return (true, args)
    case ("protect", 2...3):
      guard try isIsolated(name) else { break }
      let rule = args.count == 3 ? try endpoint(args[2]).absoluteString : "touch"
      try change(.protect(name: name, rule: rule))
      return (true, args)
    case ("unprotect", 3) where args[2] == "--yes":
      guard try isIsolated(name) else { break }
      guard try !isCode(name) else {
        throw Denied("\(name) is an authenticator code, which always needs approval")
      }
      if let mode = try entry(name)?.mode, mode != .ask {
        throw Denied("\(name) opens as \(mode.rawValue). To change that, use secret edit \(name) --mode")
      }
      throw Denied("Isolated credentials always need approval. See secret move \(name) --to keychain")
    case ("broker", 2):
      guard try isIsolated(name) else { break }
      guard case .result(let text, _, _) = try request(.broker(name: name)) else {
        throw Failure("Unexpected answer from the secret service")
      }
      print(text)
      return (true, args)
    case ("otp", _):
      try otp(Array(args.dropFirst()))
      return (true, args)
    case ("login", _):
      try self.login(Array(args.dropFirst()))
      return (true, args)
    case ("access", 2...): return (try access(Array(args.dropFirst())), args)
    default: break
    }
    return (false, args)
  }

  // MARK: Authenticator codes

  static let otpNeedsService = Failure(
    "Authenticator codes need the isolated service. Run secret service install first")

  private func isCode(_ name: String) throws -> Bool { try entry(name)?.kind == .code }

  private func setupKey() throws -> OTP { try OTP(input: hiddenValue("Enter setup key: ", oneLine: true)) }

  func otp(_ args: [String]) throws {
    if args.first == "add" { return try addCode(Array(args.dropFirst())) }
    guard let name = args.first, args.count == 1 || args.dropFirst() == ["--copy"] else {
      throw Failure(usage)
    }
    try validate(name)
    let copying = args.count == 2
    guard try isIsolated(name) else {
      guard try store.names().contains(name) else { throw Failure("Unknown entry \(name)") }
      throw Failure("\(name) is not an authenticator code")
    }
    let purpose: ServiceRequest.CodePurpose =
      copying ? .copy : Console.showsOutput ? .show : .output
    guard case .code(let digits, let seconds) = try request(.code(name: name, purpose: purpose)) else {
      throw Failure("Unexpected answer from the secret service")
    }
    if !copying { print(digits) }
    fflush(stdout)
    try? FileHandle.standardError.write(contentsOf: Data("Valid for \(Self.duration(seconds))\n".utf8))
    if copying { try copyValue(digits) }
  }

  private func addCode(_ args: [String]) throws {
    guard let name = args.first, args.count == 1 || (args.count == 3 && args[1] == "--description") else {
      throw Failure(usage)
    }
    try validate(name)
    try Self.checkCodeName(name)
    try Self.checkLength(name)
    // Checked before asking, so nobody types a setup key for nothing.
    let taken = try isDamaged(name)
    guard try entry(name) == nil, !taken, try !store.names().contains(name) else {
      throw Failure("\(name) already exists")
    }
    let text = args.count == 3 ? args[2] : ""
    try Service.check(description: text)
    let otp = try setupKey()
    try change(.add(name: name, value: otp.stored, description: text, rule: EntryKind.codeRule))
    print("Saved \(name) as an isolated authenticator code")
    showFirstCode(otp, name: name)
  }

  func showFirstCode(_ otp: OTP, name: String) {
    let code = otp.code(at: Date())
    print("Current code: \(code.digits) (valid for \(Self.duration(code.seconds)))")
    print(
      """
      If the site asks for a code to finish the setup, use this one, or run secret otp \(name).
      If it refuses the code, check that this \(Words.computer)'s clock is right.
      Keep the site's recovery codes somewhere other than this \(Words.computer).
      """)
  }

  private static func checkCodeName(_ name: String) throws {
    guard name != "add" else { throw Failure("Choose another name, because secret otp add is a command") }
  }

  private static func duration(_ seconds: Int) -> String {
    "\(seconds) second\(seconds == 1 ? "" : "s")"
  }

  static func checkLength(_ name: String) throws {
    guard name.utf8.count <= Service.maximumName else {
      throw Failure(
        "\(name) is too long for an isolated credential. Use up to \(Service.maximumName) "
          + "characters. You can shorten it with secret rename")
    }
  }
}

/// Remembers moves that may have left two copies, for when the service cannot be asked.
enum Unfinished {
  /// With the encrypted vault, no file in the user's folder may tell a name, not even as a hash. So this
  /// only says that there may be such a move.
  static var isMarked: Bool { contains(nil) }
  private static func file(_ name: String?) -> URL {
    Audit.directory.appendingPathComponent("moving/" + (name.map(Vault.id) ?? "unfinished"))
  }
  static func contains(_ name: String?) -> Bool {
    FileManager.default.fileExists(atPath: file(name).path)
  }
  static func add(_ name: String?) throws {
    let file = file(name)
    try FileManager.default.createDirectory(
      at: file.deletingLastPathComponent(), withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700])
    try Data().write(to: file)
  }
  static func remove(_ name: String?) { try? FileManager.default.removeItem(at: file(name)) }
}
