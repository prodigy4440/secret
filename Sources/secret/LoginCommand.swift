import Foundation
import VaultCore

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

  func show(_ sites: Sites?) {
    guard let sites else { return }
    print("Starts at", sites.start)
    for address in sites.signIn { print("Filled in only at", address) }
  }

  /// The options after `secret login edit NAME`. An empty start removes the addresses.
  private func sites(_ options: [String]) throws -> Sites? {
    var start: String?
    var signIn: [String] = []
    var rest = options[...]
    while let option = rest.popFirst() {
      guard let value = rest.popFirst() else { throw Failure(usage) }
      switch option {
      case "--start" where start == nil: start = value
      case "--sign-in": signIn.append(value)
      default: throw Failure(usage)
      }
    }
    guard let start else { throw Failure("Add --start with the address that a sign-in starts from") }
    guard !start.isEmpty else {
      guard signIn.isEmpty else { throw Failure(usage) }
      return nil
    }
    return try Sites(start: start, signIn: signIn)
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
    case ("edit", 4...) where ["--start", "--sign-in"].contains(args[2]):
      let sites = try sites(Array(args.dropFirst(2)))
      try change(.setSites(name: login(name).login.password, sites: sites))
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
      show(try entry(login.password)?.sites)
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
    guard Console.takesInput else { throw Failure("Use an interactive terminal") }
    let login = Login(name: name)
    try checkFree(login)
    // Everything is asked and checked before anything is saved.
    print("Username (optional, visible without an approval): ", terminator: "")
    fflush(stdout)
    guard let username = readLine() else { throw Failure("Cancelled") }
    guard !moreTextFollows() else {
      Console.discardInput()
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
