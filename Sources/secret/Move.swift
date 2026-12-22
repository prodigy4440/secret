import Foundation
import Security

/// `secret move`. Each entry is copied, opened again and compared before the original is deleted,
/// so an interruption can leave two equal copies but never none.
struct Move {
  enum Step: String { case starting, saved, verified }
  let places: Places
  private var store: Store { places.store }

  func run(_ args: [String]) throws {
    let names = Array(args.dropLast(2))
    guard args.count >= 3, args[args.count - 2] == "--to", Set(names).count == names.count,
      names.count <= 64
    else { throw Failure("secret move NAME... --to service|login") }
    try names.forEach(validate)
    guard try places.client() != nil else {
      throw Failure("The service is not installed. Run secret service install")
    }
    let login = try store.names()
    for name in names {
      try places.checkDamage(name)
      guard login.filter({ $0 == name }).count < 2 else {
        throw Failure("\(name) is in two keychains. Remove one in Keychain Access first")
      }
    }
    switch args.last {
    case "service": try toService(names)
    case "login": try toLogin(names)
    default: throw Failure("secret move NAME... --to service|login")
    }
  }

  /// An entry without a rule gets the service's normal one, which asks every time.
  private func details(_ name: String) throws -> (description: String, rule: String) {
    let rule = try store.policy(name)
    let text = try store.attributes(name)[kSecAttrComment as String] as? String ?? ""
    return (text, rule.isEmpty ? "touch" : rule)
  }

  static func differ(_ name: String) -> Failure {
    Failure(
      "The two copies of \(name) differ, so neither was changed. Look at both with "
        + "secret info \(name), then delete one: secret delete \(name) --yes --from login, or --from service")
  }

  private func check(_ name: String, equals entry: IsolatedEntry) throws {
    let login = try details(name)
    guard login.description.hasSameBytes(as: entry.description),
      login.rule.hasSameBytes(as: entry.rule)
    else { throw Self.differ(name) }
  }

  /// History shows a refusal for every name it covered.
  private func approve<T>(_ names: [String], _ work: () throws -> T) throws -> T {
    do { return try work() } catch {
      for name in names { try store.audit.begin("move", name, native: false) }
      throw error
    }
  }

  /// Runs `work` for each name, and says how far it got if one fails.
  private func each(_ names: [String], _ work: (String) throws -> Void) throws {
    for (index, name) in names.enumerated() {
      do {
        try store.audit.begin("move", name, native: false)
        try Unfinished.add(name)
        try work(name)
        Unfinished.remove(name)
        store.audit.finish("success")
      } catch {
        let message =
          "Moved \(index) of \(names.count), then stopped at \(name): \(error). "
          + "No credential was lost."
        if error is Denied { throw Denied(message) }
        throw Failure(message)
      }
      print("Moved \(name)")
    }
  }

  // MARK: To the service

  private func toService(_ requested: [String]) throws {
    let login = Set(try store.names())
    var names: [String] = []
    for name in requested {
      guard login.contains(name) else {
        guard try places.entry(name) != nil else { throw Failure("Unknown entry \(name)") }
        print("\(name) is already isolated")
        continue
      }
      try Places.checkLength(name)
      let text = try details(name).description
      guard text.utf8.count <= 1024, !hasHiddenText(text) else {
        throw Failure("Shorten the description of \(name) first, with secret edit")
      }
      names.append(name)
    }
    guard !names.isEmpty else { return }
    print("Moving to the isolated service: \(names.joined(separator: ", "))")
    print(
      """
      Isolated credentials ask for Touch ID every time, and other programs cannot read them from disk.
      They cannot leave this Mac by themselves. If it is lost, erased or repaired, they are gone.
      secret backup does not include them yet, so keep another copy of anything you cannot replace.
      """)
    print("Type yes to continue: ", terminator: "")
    fflush(stdout)
    try approve(names) { guard readLine() == "yes" else { throw Denied("Cancelled") } }
    let list = names.joined(separator: ", ")
    // macOS cuts off long prompts, so the full list is above.
    let shown = list.utf8.count <= 100 ? list : "\(names.count) credentials"
    try approve(names) { try store.confirm("Move to the isolated service: \(shown)") }
    // Everything is read and checked before the first change.
    var originals: [String: BackupEntry] = [:]
    for name in names {
      do {
        let (description, rule) = try details(name)
        let entry = BackupEntry(
          name: name, value: try store.read(name), description: description, rule: rule)
        try entry.check()
        originals[name] = entry
      } catch {
        let message = "Nothing was moved. Problem with \(name): \(error)"
        if error is Denied { throw Denied(message) }
        throw Failure(message)
      }
    }
    try each(names) { name in
      let before = originals[name]!, value = before.value
      if let entry = try places.entry(name) {
        try check(name, equals: entry)
        _ = try places.request(.compare(name: name, value: value))
      } else {
        _ = try places.request(
          .add(name: name, value: value, description: before.description, rule: before.rule))
        try Platform.reached(.saved)
        guard case .lock(let lock, let handle) = try places.request(.reopen(name: name)) else {
          throw Failure("Unexpected answer from the secret service")
        }
        _ = try places.request(
          .verify(name: name, value: value, key: EnclaveKeys.unlock(lock, handle: handle)))
      }
      try Platform.reached(.verified)
      let after = try details(name)
      guard try store.read(name).hasSameBytes(as: value),
        after.description.hasSameBytes(as: before.description),
        after.rule.hasSameBytes(as: before.rule)
      else {
        throw Failure("It changed in the login Keychain during the move")
      }
      try places.removeAccess(name)
      try store.delete(name)
    }
    print("Programs could read these until now, so replace important ones at their provider.")
  }

  // MARK: To the login Keychain

  private func toLogin(_ requested: [String]) throws {
    let login = Set(try store.names())
    var names: [String] = []
    for name in requested {
      guard try places.entry(name) != nil else {
        guard login.contains(name) else { throw Failure("Unknown entry \(name)") }
        print("\(name) is already in the login Keychain")
        continue
      }
      names.append(name)
    }
    guard !names.isEmpty else { return }
    let entries = Dictionary(uniqueKeysWithValues: try places.entries().map { ($0.name, $0) })
    for name in names where login.contains(name) { try check(name, equals: entries[name]!) }
    // One approval releases all of them, and then allows only these entries to be deleted.
    try Platform.reached(.starting)
    let values = try approve(names) { try places.read(names, .move) }
    for name in names where try places.entry(name) != entries[name] {
      throw Failure("Nothing was moved. \(name) has changed, so run the command again")
    }
    try places.endingAccess(to: names) {
      try finish(names, entries: entries, values: values, login: login)
    }
  }

  private func finish(
    _ names: [String], entries: [String: IsolatedEntry], values: [String: String],
    login: Set<String>
  ) throws {
    try each(names) { name in
      let entry = entries[name]!, value = values[name]!
      if !login.contains(name) {
        let copy = BackupEntry(
          name: name, value: value, description: entry.description, rule: entry.rule)
        guard try store.create(copy) else {
          throw Failure("An entry with this name appeared in the login Keychain")
        }
        try Platform.reached(.saved)
      }
      try check(name, equals: entry)
      guard try store.read(name).hasSameBytes(as: value) else { throw Self.differ(name) }
      try Platform.reached(.verified)
      _ = try places.request(.finishMove(name: name))
    }
  }
}
