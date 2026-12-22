import Foundation

/// A login is not stored as one thing. It is the isolated password `NAME/password`, which can have
/// a username, and the authenticator code `NAME/otp` if there is one. Each keeps its own approval.
struct Login {
  /// `NAME/password` then fits the limit for isolated entries.
  static let maximumName = Service.maximumName - "/password".utf8.count

  let name: String
  var password: String { name + "/password" }
  var code: String { name + "/otp" }

  init(name: String) { self.name = name }

  /// Fails to match anything but the name of a login's password.
  init?(password entry: String) {
    guard entry.hasSuffix("/password") else { return nil }
    name = String(entry.dropLast("/password".count))
  }

  static let needsService = Failure(
    "Logins need the isolated service. Run secret service install first")

  static func check(name: String) throws {
    try validate(name)
    guard !["add", "delete", "edit", "list", "rename"].contains(name) else {
      throw Failure("Choose another name, because secret login \(name) is a command")
    }
    guard name.utf8.count <= maximumName else {
      throw Failure("Use up to \(maximumName) characters for the name of a login")
    }
  }

  func parts(code hasCode: Bool) -> [String] { hasCode ? [password, code] : [password] }

  static func removing(_ entry: String) -> String {
    guard let login = Login(password: entry) else {
      return "To do that, first rename it to a name that ends in /password"
    }
    return "Use secret login edit \(login.name) --username \"\""
  }

  static func leaving(_ entry: String) -> String {
    "\(entry) has a username, which the login Keychain cannot hold. Remove it first. " + removing(entry)
  }
}

extension Places {
  /// A login, with its username and whether it has a code.
  typealias FoundLogin = (login: Login, username: String?, hasCode: Bool)

  func logins() throws -> [FoundLogin] {
    let entries = try entries()
    let codes = Set(entries.filter { $0.kind == .code }.map(\.name))
    return entries.compactMap { entry in
      guard entry.kind == .password, let login = Login(password: entry.name) else { return nil }
      return (login, entry.username, codes.contains(login.code))
    }
  }

  private func login(_ name: String) throws -> FoundLogin {
    try validate(name)
    let login = Login(name: name)
    guard try isIsolated(login.password) else {
      let hint =
        try store.names().contains(login.password)
        ? "\(login.password) is in the login Keychain. Move it with "
          + "secret move \(login.password) --to service" : "Unknown entry \(login.password)"
      throw Failure("\(name) is not a login. \(hint)")
    }
    guard let found = try logins().first(where: { $0.login.name == name }) else {
      throw Failure("\(name) is not a login. \(login.password) is not a normal password")
    }
    try checkDamage(login.code)
    return found
  }

  /// Runs `secret login`.
  func login(_ args: [String]) throws {
    let name = args.count > 1 ? args[1] : ""
    switch (args.first, args.count) {
    case ("add", 2...3):
      guard args.count == 2 || args[2] == "--generate" else { throw Failure(usage) }
      try addLogin(name, generate: args.count == 3)
    case ("list", 1):
      let logins = try logins()
      if logins.isEmpty { note("No logins. Add one with secret login add NAME") }
      for (login, username, hasCode) in logins {
        print(
          ([login.name] + [username, hasCode ? "(code)" : nil].compactMap { $0 }).joined(separator: "  "))
      }
      reportDamaged()
    case ("edit", 4) where args[2] == "--username":
      try Service.check(username: args[3])
      try change(.setUsername(name: login(name).login.password, username: args[3]))
      print("Updated \(name)")
    case ("rename", 3):
      let (login, _, hasCode) = try login(name)
      try Login.check(name: args[2])
      let new = Login(name: args[2])
      let used = Set(try store.names())
      if let taken = [new.password, new.code].first(where: used.contains) {
        throw Failure("\(taken) already exists in the login Keychain")
      }
      try endingAccess(to: login.parts(code: hasCode)) {
        try change(.renameLogin(from: name, to: args[2], code: hasCode))
      }
      print("Renamed \(name) to \(args[2])")
    case ("delete", 3) where args[2] == "--yes":
      let (login, _, hasCode) = try login(name)
      if hasCode {
        print(
          "This also deletes the code. If the site still asks for one, you can be locked out. "
            + "Turn it off there first, or keep the site's recovery codes.")
      }
      try endingAccess(to: login.parts(code: hasCode)) {
        try change(.deleteLogin(name: name, code: hasCode))
      }
      print("Deleted \(name)")
    case (let name?, 1) where !["add", "edit", "rename", "delete"].contains(name):
      let (login, username, hasCode) = try login(name)
      print("Login", name)
      print("Username", username ?? "none")
      print("Password", login.password)
      print("Code", try hasCode ? login.code : "none. " + codeHint(login))
    case (let name?, 2) where args[1] == "--password":
      let login = try login(name).login
      try copyValue(read([login.password], .copy)[login.password]!)
    case (let name?, 2) where args[1] == "--otp":
      let (login, _, hasCode) = try login(name)
      guard hasCode else {
        throw try Failure("\(name) has no code. " + codeHint(login))
      }
      try otp([login.code, "--copy"])
    default: throw Failure(usage)
    }
  }

  private func codeHint(_ login: Login) throws -> String {
    if try contains(login.code) {
      return "\(login.code) is not an authenticator code. To add one, rename or delete that entry first"
    }
    return "Add one with secret otp add \(login.code)"
  }

  private func addLogin(_ name: String, generate: Bool) throws {
    try Login.check(name: name)
    guard isatty(STDIN_FILENO) == 1 else { throw Failure("Use an interactive terminal") }
    let login = Login(name: name)
    try checkFree(login)
    // Everything is asked and checked before anything is saved.
    print("Username (optional, visible without Touch ID): ", terminator: "")
    fflush(stdout)
    guard let username = readLine() else { throw Failure("Cancelled") }
    guard !moreTextFollows() else {
      tcflush(STDIN_FILENO, TCIFLUSH)
      throw Failure(
        "That was more than one line, so nothing was saved. If you pasted a password, it is now "
          + "visible on the screen, so clear it")
    }
    try Service.check(username: username)
    let value = generate ? try password(length: 32) : try hiddenValue("Password: ", oneLine: true)
    try BackupEntry(name: login.password, value: value, description: "", rule: "touch").check()
    let key = try hiddenValue(
      "Setup key for codes (optional, Return to skip): ", oneLine: true, optional: true)
    let otp = key.isEmpty ? nil : try OTP(input: key)
    try change(
      .add(name: login.password, value: value, description: "", rule: "touch", username: username))
    if let otp {
      do {
        try change(.add(name: login.code, value: otp.stored, description: "", rule: EntryKind.codeRule))
      } catch {
        throw Failure(
          "The username and password of \(name) are saved, but the code is not. \(error). "
            + "Add it with secret otp add \(login.code)"
            + (generate ? ". Copy the new password with secret login \(name) --password" : ""))
      }
    }
    print("Saved the login \(name)")
    if let otp { showFirstCode(otp, name: login.code) }
    if generate { try copyValue(value) }
  }

  private func checkFree(_ login: Login) throws {
    try checkDamage(login.password)
    try checkDamage(login.code)
    let used = Set(try store.names())
    if used.contains(login.password) {
      throw Failure(
        "\(login.password) already exists in the login Keychain. To use it as a login, run "
          + "secret move \(login.password) --to service")
    }
    guard !used.contains(login.code) else {
      throw Failure("\(login.code) already exists in the login Keychain")
    }
    if try entry(login.password) != nil {
      throw Failure(
        "\(login.password) already exists. To add a code, run secret otp add \(login.code). "
          + "To change the username, run secret login edit \(login.name) --username TEXT")
    }
    if try entry(login.code) != nil {
      throw Failure(
        "\(login.code) already exists. To add its password, run secret set \(login.password)")
    }
  }
}
