import Foundation

extension String {
  /// `==` treats some different bytes, such as two forms of "é", as the same text.
  func hasSameBytes(as other: String) -> Bool { utf8.elementsEqual(other.utf8) }
}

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
  private var saved: (entries: [IsolatedEntry], damaged: [DamagedEntry])?

  init(_ store: Store, seconds: TimeInterval = 30) {
    self.store = store
    self.seconds = seconds
  }

  private lazy var service: Connection = {
    guard !store.native else { return .none }
    do {
      guard let client = try Platform.connect(seconds: seconds) else { return .none }
      // A stuck service must not hold up commands about login entries for long.
      client.seconds = min(seconds, 5)
      defer { client.seconds = seconds }
      guard case .status(_, let enrolled, _) = try client.send(.status) else {
        throw Failure("Unexpected answer from the secret service")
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

  func request(_ request: ServiceRequest) throws -> ServiceMessage {
    guard let client = try client() else {
      throw Failure("The service is not installed. Run secret service install")
    }
    if case .list = request {} else { saved = nil }
    return try client.perform(request) {
      try EnclaveKeys.prove($0, request: $1, uid: getuid())
    }
  }

  // MARK: Finding entries

  private func load() throws -> (entries: [IsolatedEntry], damaged: [DamagedEntry]) {
    if let saved { return saved }
    guard try client() != nil else { return ([], []) }
    var entries: [IsolatedEntry] = [], damaged: [DamagedEntry] = [], more = true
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
  func entry(_ name: String) throws -> IsolatedEntry? {
    try entries().first { $0.name == name }
  }
  func isDamaged(_ name: String) throws -> Bool {
    try load().damaged.contains { $0.id == Vault.id(name) }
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
      return false
    }
    try checkDamage(name)
    guard try entry(name) != nil else {
      if changing { Unfinished.remove(name) }
      return false
    }
    guard !inLogin else {
      throw Failure(
        "\(name) is in both places after an unfinished move. Compare them with secret info \(name). "
          + "Then finish with secret move \(name) --to service, or --to login")
    }
    return true
  }

  func checkDamage(_ name: String) throws {
    guard try isDamaged(name) else { return }
    throw Failure(
      "The isolated copy of \(name) is damaged. "
        + "Remove it with secret delete damaged:\(Vault.id(name)) --yes")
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
      if warn { note("Isolated credentials are not shown. \(error)") }
      return login
    }
  }

  /// Marks entries for people. Scripts keep getting plain names.
  func label(_ name: String) -> String {
    guard isatty(STDOUT_FILENO) == 1, (try? entry(name)) != nil else { return name }
    let both = (try? store.names().contains(name)) == true
    return name + (both ? " (in both places)" : " (isolated)")
  }

  func reportDamaged() {
    for entry in (try? load().damaged) ?? [] {
      note(
        "Damaged isolated credential \(entry.name ?? "with an unreadable name"). "
          + "Remove it with secret delete damaged:\(entry.id) --yes")
    }
  }

  private func note(_ text: String) {
    FileHandle.standardError.write(Data("secret: \(text)\n".utf8))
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

  private func change(_ request: ServiceRequest) throws {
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
        throw Failure("\(error). Add --login to use the login Keychain instead")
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

  /// Agents were allowed to use it under the weaker protection.
  func removeAccess(_ name: String) throws {
    let access = AccessFile()
    for rule in try access.rules() where rule.name == name {
      try FileManager.default.removeItem(at: access.file(rule.id))
      print("Removed agent access \(rule.id) (\(rule.agent.rawValue)) to \(name)")
    }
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

  private static let commands: Set = [
    "access", "add", "backup", "broker", "copy", "delete", "edit", "generate", "get", "import",
    "info", "move", "pick", "protect", "rename", "restore", "rotate", "set", "unprotect",
  ]
  private static let reading: Set = ["backup", "broker", "copy", "get", "info", "pick"]
  /// Whether this command holds the lock.
  private var changing = false

  private func lockChanges(_ args: [String]) throws {
    let preview = ["import", "restore"].contains(args[0]) && args.last != "--apply"
    guard !Self.reading.contains(args[0]), !preview, args.prefix(2) != ["access", "list"] else {
      return
    }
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
    var args = input
    let login = args.last == "--login" && ["add", "set", "generate", "import"].contains(command)
    if login { args.removeLast() }
    if case .none = service {} else { try lockChanges(args) }
    if command == "move" {
      try Move(places: self).run(Array(args.dropFirst()))
      return (nil, false)
    }
    if command == "delete", args.count == 5, args[2] == "--yes", args[3] == "--from" {
      switch args[4] {
      case "login":
        _ = try store.authorize(args[1], "delete")
        try removeAccess(args[1])
        try store.delete(args[1])
      case "service": try change(.delete(name: args[1]))
      default: throw Failure(usage)
      }
      Unfinished.remove(args[1])
      return (nil, false)
    }
    if case .none = service { return (args, login) }
    let done = try handle(command, args, login: login)
    return (done.handled ? nil : done.args, login)
  }

  private func handle(_ command: String, _ args: [String], login: Bool) throws -> (
    handled: Bool, args: [String]
  ) {
    let name = args.count > 1 ? args[1] : ""
    switch (command, args.count) {
    case ("get", 2):
      guard try isIsolated(name) else { break }
      print(try read([name], .show)[name]!)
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
      print("CLI policy", entry.rule)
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
    case ("rotate", 2):
      guard try isIsolated(name) else { break }
      try change(.rotate(name: name, value: hiddenValue()))
      print("Updated \(name)")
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
      try change(.rename(name: name, to: args[2]))
      return (true, args)
    case ("delete", 3) where args[2] == "--yes":
      if name.hasPrefix("damaged:") {
        try change(.deleteDamaged(id: String(name.dropFirst(8))))
        return (true, args)
      }
      guard try isIsolated(name) else { break }
      try change(.delete(name: name))
      return (true, args)
    case ("protect", 2...3):
      guard try isIsolated(name) else { break }
      let rule = args.count == 3 ? try endpoint(args[2]).absoluteString : "touch"
      try change(.protect(name: name, rule: rule))
      return (true, args)
    case ("unprotect", 3) where args[2] == "--yes":
      guard try isIsolated(name) else { break }
      throw Denied("Isolated credentials always need approval. See secret move \(name) --to login")
    case ("broker", 2), ("access", 4...):
      guard command == "broker" || name == "allow" else { break }
      let entry = command == "broker" ? name : args[3]
      guard try isIsolated(entry) else { break }
      throw Failure("secret \(command) is not available yet for isolated credentials")
    case ("backup", 2):
      do {
        let count = try entries().count
        guard count > 0 else { break }
        note(
          "\(count) isolated credential\(count == 1 ? " is" : "s are") not included in this backup")
      } catch { note("Isolated credentials are not included in this backup. \(error)") }
    default: break
    }
    return (false, args)
  }

  static func checkLength(_ name: String) throws {
    guard name.utf8.count <= Service.maximumName else {
      throw Failure(
        "\(name) is too long for an isolated credential. Use up to \(Service.maximumName) "
          + "characters. You can shorten it with secret rename")
    }
  }
}

/// Lets one command at a time change credentials. Two moves could otherwise each delete the copy
/// that the other one is relying on. Ends with the process.
enum ChangeLock {
  static func take() throws {
    try FileManager.default.createDirectory(
      at: Audit.directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let path = Audit.directory.appendingPathComponent("changes.lock").path
    let fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0o600)
    guard fd >= 0 else { throw Failure("Cannot open \(path)") }
    for _ in 0..<20 {
      if flock(fd, LOCK_EX | LOCK_NB) == 0 { return }
      usleep(100_000)
    }
    close(fd)
    throw Failure("Another secret command is changing credentials. Finish it, then try again")
  }
}

/// Remembers moves that may have left two copies, for when the service cannot be asked.
enum Unfinished {
  private static func file(_ name: String) -> URL {
    Audit.directory.appendingPathComponent("moving/" + Vault.id(name))
  }
  static func contains(_ name: String) -> Bool {
    FileManager.default.fileExists(atPath: file(name).path)
  }
  static func add(_ name: String) throws {
    let file = file(name)
    try FileManager.default.createDirectory(
      at: file.deletingLastPathComponent(), withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700])
    try Data().write(to: file)
  }
  static func remove(_ name: String) { try? FileManager.default.removeItem(at: file(name)) }
}

/// The program's name as the service will show it. Unusual characters become "+" and their code.
func programLabel(_ command: String) -> String {
  let name = command.split(separator: "/").last.map(String.init) ?? "+"
  let shown = name.unicodeScalars.map { scalar in
    let plain = scalar.isASCII && String(scalar).wholeMatch(of: #/[A-Za-z0-9._+-]/#) != nil
    return plain ? String(scalar) : "+" + String(format: "%02X", scalar.value)
  }.joined()
  return String(shown.prefix(64))
}
