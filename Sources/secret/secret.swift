import Foundation
import VaultCore

/// For the parts of the help about the login Keychain and the files of v0.7.0, which only a Mac has.
private func mac(_ line: String) -> String { hasLoginKeychain ? line + "\n" : "" }
/// Everywhere else, an administrator sets up how to approve, and the user approves each use of an agent.
private func notMac(_ line: String) -> String { hasLoginKeychain ? "" : line + "\n" }
/// With `secret approve`, the user approves in a terminal. Without it, the service asks by itself.
private let howToApprove =
  Platform.agentsWait
  ? "Set up or change how to approve: security key, finger, passphrase"
  : "Set up or change your passphrase. You type it only on secret's own separate screen"

let usage = """
  secret mcp                            Run the local stdio server
  secret access list | revoke UUID      Manage MCP workspace rules
  secret access revoke --all | --agent AGENT | --workspace FOLDER
  secret access allow AGENT NAME [--broker | --fetch FIELD,FIELD | --action FILE | --otp]
                      \(hasLoginKeychain ? "[--minutes 0..15] " : "")[--expires 1h..90d] [--repo]
  \(Platform.agentsWait ? "secret approve                         Read what an agent asks for, and approve or refuse this one use\n" : "")\
  \(mac("secret --native COMMAND               Isolated biometric Keychain (provisioned builds only)"))\
  \(mac("secret unprotect NAME --yes            Remove explicit Touch ID after approval"))\
  secret init [PROFILE [--env KEY=NAME ...]]   Create .secret.toml once
  secret add [NAME]                     Create a new credential interactively
  secret setup                          Choose detected agent skills interactively
  \(mac("secret agents verify                  Verify installed MCP client signatures"))\
  secret agents list [--json]           Check PATH and skill files
  secret agents install [AGENT...]      Link selected or detected skills
  secret doctor | version [--check]     Optional trailing --json
  secret exists NAME | validate PROFILE Optional trailing --json
  secret generate NAME [LENGTH]         Create only, default 32 characters
  secret edit NAME --description TEXT
  secret rotate NAME                   Replace an existing value with hidden input
  secret set NAME [--description TEXT]   Save or replace using hidden input
  secret service install | status | check | update | enroll | uninstall
                                         Keep credentials in an encrypted vault, away from other programs
  \(notMac("\(Words.enroll)"))\
  \(notMac("                                       \(howToApprove)"))\
  \(hasDesktopKeyring ? "secret service export                  Copy credentials to the keyring of the desktop, to stop using secret\n" : "")\
  secret service downgrade\(hasLoginKeychain ? " [--cancel]" : "           ")    Go back to \(Words.olderVersion) with your credentials
  \(mac("secret vault import [--apply]          Move the login Keychain into the vault. Preview by default"))\
  secret vault default [ask | session [--minutes N] | open]
                                         How often new credentials ask for approval
  \(mac("secret vault forget-old                Delete the older files that an update left behind"))\
  secret edit NAME --mode ask | session [--minutes N] | open
  secret edit NAME --program PATH [--program PATH ...] [--only] | --program any
                                         Let only secret run with these programs use it
  secret edit NAME --expires YYYY-MM-DD | none
  secret lock                            End every session and agent approval now
  secret notices [--clear]               Show uses of open credentials
  secret review [--json]                 Expired access, expiry dates and credentials without use
  secret decoy add [NAME] | list | clear
                                         Made-up credentials that tell you when something asks for them
  \(mac("secret move NAME... --to service|keychain Move entries in or out of the service"))\
  \(mac("                                       New entries go to the service if it is installed. Add"))\
  \(mac("                                       --keychain to add, set, generate or import to avoid that"))\
  secret otp add NAME [--description TEXT]
                                         Save an authenticator setup key using hidden input
  secret otp NAME [--copy]               Show or copy the current code. Needs the service
  secret login add NAME [--generate]     Save a username, password and optional code together
  secret login list | NAME               Show usernames and what is saved. Needs the service
  secret login NAME --password | --otp   Copy one part after your approval
  secret login edit NAME --username TEXT | rename OLD NEW | delete NAME --yes
  secret login edit NAME --start HTTPS_URL [--sign-in HTTPS_URL]...
                                         Where the password may be filled in. --start "" removes it
  \(mac("secret browser install                 Let Chrome start secret, and say how to add the extension"))\
  \(mac("secret browser pair --name NAME        Connect one browser profile, after you click the extension there"))\
  \(mac("secret browser list | remove NAME | remove --all"))\
  \(mac("secret browser check LOGIN --browser NAME"))\
  \(mac("                                       Open the start page of a login and say what is there. Fills in nothing"))\
  secret info NAME | rename OLD NEW
  secret copy NAME | pick [QUERY]       Clipboard expires after 30s
  secret import FILE PREFIX [--apply]    Preview by default, never overwrite
  secret backup FILE \(hasLoginKeychain ? "[--keychain]" : "            ")        Encrypt every credential to a new file
  secret restore FILE [--apply]\(hasLoginKeychain ? " [--keychain]" : "")   Preview by default, never overwrite.
  \(mac("                                       --keychain leaves out the service"))\
  secret protect NAME [HTTPS_URL]        Require \(hasLoginKeychain ? "biometrics" : "an approval"), optional broker-only mode
  secret broker NAME                     Authenticated GET to registered URL
  secret history [--agent AGENT]         Show access attempts and results
  secret completions zsh|bash|fish|powershell
  secret list [PREFIX] [--json]   List names
  secret search TEXT [--json]     Find names
  secret get NAME                 Print the value
  secret delete NAME --yes        Remove an entry
  secret run --env KEY=NAME [--env KEY=NAME ...] -- COMMAND [ARGS...]
  secret run PROFILE -- COMMAND [ARGS...]    Read .secret.toml here
  secret run --clean-env [--keep VARIABLE ...] (PROFILE | --env KEY=NAME ...) -- COMMAND [ARGS...]
                                         Pass on only the credentials, a few basics and what you keep
  """

func mappings(_ options: [String], config: () throws -> String) throws -> [String: String] {
  var result = [String: String]()
  func add(_ key: String, _ name: String) throws {
    try validate(name)
    guard CleanRun.isVariable(key), !result.keys.map(CleanRun.same).contains(CleanRun.same(key))
    else { throw Failure("Invalid or duplicate variable") }
    result[key] = name
  }
  if options.count == 1 {
    var current = ""
    var seen = Set<String>()
    for line in try config().components(separatedBy: .newlines) {
      let s = line.prefix { $0 != "#" }.trimmingCharacters(in: .whitespaces)
      if s.isEmpty { continue }
      if let m = s.wholeMatch(of: #/\[([\w-]+)\]/#) {
        current = String(m.1)
        guard seen.insert(current).inserted else { throw Failure("Duplicate profile") }
      } else if let m = s.wholeMatch(of: #/(\w+)\s*=\s*"([^"]+)"/#), !current.isEmpty {
        if current == options[0] { try add(String(m.1), String(m.2)) }
      } else {
        throw Failure("Invalid .secret.toml entry")
      }
    }
  } else {
    for i in stride(from: 0, to: options.count, by: 2) {
      guard options[i] == "--env", i + 1 < options.count,
        let m = options[i + 1].wholeMatch(of: #/([^=]+)=(.+)/#)
      else { throw Failure(usage) }
      try add(String(m.1), String(m.2))
    }
  }
  guard !result.isEmpty else { throw Failure("Missing or empty profile") }
  return result
}

func launch(_ args: [String], store: Store, places: Places) throws -> Never {
  guard let split = args.firstIndex(of: "--"), split + 1 < args.count else { throw Failure(usage) }
  let (clean, options) = try CleanRun.split(Array(args[..<split]))
  let refs = try mappings(options) {
    try String(contentsOfFile: ".secret.toml", encoding: .utf8)
  }
  var variables = try clean?.variables(credentials: Set(refs.keys))
  let names = Set(refs.values).sorted()
  let isolated = try names.filter { try places.isIsolated($0) }
  let login = names.filter { !isolated.contains($0) }
  for name in login { _ = try store.authorize(name, "run") }
  var checked: ProgramCheck?
  if try isolated.contains(where: { try places.entry($0)?.programs != nil }) {
    // Without it, the service refuses and says what is allowed.
    do { checked = try ProgramCheck(args[split + 1]) } catch { places.note("\(error)") }
  }
  // Everything is read before anything is used, so a problem never starts the command.
  let purpose = ServiceRequest.Purpose.run(
    program: programLabel(args[split + 1]), identity: checked?.program.identity)
  var values = try places.read(isolated, purpose)
  for name in login { values[name] = try store.read(name) }
  for (key, name) in refs {
    guard let value = values[name] else { throw Failure("Cannot set environment") }
    if variables != nil {
      variables?.append(Array("\(key)=\(value)".utf8CString))
    } else {
      try Launch.set(key, to: value)
    }
  }
  places.mentionNotices()
  try Launch.replaceProgram(
    with: Array(args[(split + 1)...]), path: checked?.program.path, environment: variables
  ) {
    // As late as possible, because the file can still be replaced until it starts.
    try checked?.repeatCheck()
    store.audit.finish("injected")
  }
}

@main
struct CLI {
  static func main() {
    // Before anything else, because Linux gives this program a permission that must not last.
    do { try Platform.prepare() } catch { fail(error) }
    Task.detached {
      do { try await run(Array(CommandLine.arguments.dropFirst())) } catch { fail(error) }
      exit(0)
    }
    // With an async main, Swift would exit with success when the review window closes, before Touch ID.
    Platform.waitForCommand()
  }

  private static func fail(_ error: Error) -> Never {
    try? FileHandle.standardError.write(contentsOf: Data("secret: \(error)\n".utf8))
    exit(1)
  }

  static func run(_ args: [String]) async throws {
    #if os(macOS)
      // A browser starts it like this. Its output is only for the extension.
      if let origin = args.first, origin.hasPrefix("chrome-extension://") {
        return try BrowserHelper.serve(origin)
      }
    #endif
    // Runs without a store, because parts of it run as root or as the service account.
    if args.first == "service" {
      defer { Places(Store()).mentionAlerts() }
      return try ServiceCommand.run(
        Array(args.dropFirst()), setUpVault: { try Places(Store()).setUpVault() },
        offerImport: { try Move(places: Places(Store())).offerImport() },
        takeAlong: { file in
          let places = Places(Store())
          if let file { try places.backup(to: file, loginOnly: false) } else { try places.fillKeyring() }
        })
    }
    if args == ["vault", "forget-old"] {
      defer { Places(Store()).mentionAlerts() }
      return try Move.forgetOld()
    }
    let native = args.first == "--native"
    let store = Store(native: native)
    try store.checkBackend()
    do {
      try await execute(native ? Array(args.dropFirst()) : args, store: store)
      store.audit.finish("success")
    } catch {
      store.audit.finish(error is Denied ? "denied" : "failed")
      throw error
    }
  }

  static func execute(_ args: [String], store: Store) async throws {
    let places = Places(store)
    defer { places.mentionAlerts() }
    if let status = try await preflight(args, store: store, places: places) {
      places.mentionNotices()
      exit(status)
    }
    // Handles isolated entries. What remains is for the login Keychain.
    let (remaining, login) = try places.run(args)
    guard let args = remaining else {
      if args.first != "notices" { places.mentionNotices() }
      return
    }
    let name = args.dropFirst().first ?? ""
    switch (args.first ?? "--help", args.count) {
    case ("--help", _), ("help", _), ("-h", _): print(usage)
    case ("mcp", 1) where !store.native: try await MCPServer(store: store).serve()
    // Only started by itself. See `MCPServer.startAgain`.
    case ("mcp", 3) where !store.native && name == "--continue":
      try await MCPServer(store: store).serve(continuing: args[2])
    case ("approve", 1) where Platform.agentsWait: try Platform.approveForAgent()
    case ("access", _) where !store.native: try AccessFile().manage(Array(args.dropFirst()), store: store)
    case ("init", _):
      try initProject(Array(args.dropFirst()), at: URL(fileURLWithPath: ".secret.toml"))
    case ("add", 1...2):
      try addEntry(args.dropFirst().first, store: store, places: places, login: login)
    case ("otp", _):
      // `places` handles this command if the service is installed.
      guard !store.native, args.count > 1 else { throw Failure(usage) }
      throw Places.otpNeedsService
    case ("login", _):
      guard !store.native, args.count > 1 else { throw Failure(usage) }
      throw Login.needsService
    case ("setup", _), ("agents", _): try Agents().run(args)
    case ("run", _): try launch(Array(args.dropFirst()), store: store, places: places)
    case ("generate", 2...3):
      let length = args.count == 3 ? Int(args[2]) ?? 0 : 32
      let value = try password(length: length)
      _ = try store.authorize(name, "generate", creating: true)
      try places.freeName(name)
      try store.save(name, value, replace: false)
      print("Saved \(name)")
    case ("edit", 4) where args[2] == "--description":
      _ = try store.authorize(name, "edit")
      try store.change(name, .description(args[3]))
    case ("completions", 2): print(try completions(name))
    case ("__complete", _):
      let words = Array(args.dropFirst())
      let source = Store(native: words.first == "--native")
      let completion = Completion(
        names: {
          try source.checkBackend()
          return try Places(source, seconds: 2).allNames(warn: false)
        },
        codes: {
          try Places(source, seconds: 2).entries().filter { $0.kind == .code }.map(\.name)
        },
        logins: { try Places(source, seconds: 2).logins().map(\.login.name) },
        profiles: { try readProfiles(".secret.toml") },
        grants: {
          let isolated = (try? Places(source, seconds: 2).grants().rules) ?? []
          return (((try? AccessFile().rules()) ?? []) + isolated).map(\.id.uuidString)
        })
      for candidate in completion.candidates(for: words) { print(candidate) }
    case ("history", 3) where name == "--agent":
      guard let agent = Client(rawValue: args[2]) else { throw Failure(usage) }
      let lines = String(decoding: try places.history(), as: UTF8.self).split(separator: "\n")
      for line in lines {
        let fields = line.split(separator: " ")
        guard fields.count >= 3 else { continue }
        let components = fields[1].split(separator: "/")
        if components.count >= 2 && ["mcp", "allow", "revoke"].contains(components[0])
          && components[1] == agent.rawValue
        {
          print(line)
        }
      }
    case ("history", 1):
      try FileHandle.standardOutput.write(contentsOf: places.history())
    case ("info", 2):
      try validate(name)
      let details = try store.details(name)
      print("Name", name)
      print("Description", details.description)
      if let date = details.modified { print("Updated", date) }
      let rule = try store.policy(name)
      if store.native { print("Backend: native biometric Keychain") }
      print("CLI policy", rule.isEmpty ? (production(name) ? "touch" : "default") : rule)
    case ("unprotect", 3) where args.last == "--yes":
      try store.unprotect(name)
      print("Removed explicit protection from \(name)")
    case ("protect", 2...3):
      let rule = args.count == 3 ? try endpoint(args[2]).absoluteString : "touch"
      _ = try store.authorize(name, "protect", force: true, detail: rule)
      try store.change(name, .rule(rule))
    case ("broker", 2):
      let url = try endpoint(store.authorize(name, "broker"))
      let token = try store.read(name)
      do {
        let reply = try await store.fetch(url, token: token)
        let output = try JSONSerialization.data(
          withJSONObject: reply.json ?? [:], options: [.sortedKeys])
        try FileHandle.standardOutput.write(contentsOf: output + Data([10]))
      } catch {
        throw Failure("Broker request failed or response rejected")
      }
    case ("rename", 3):
      try validate(args[2])
      _ = try store.authorize(name, "rename", force: production(args[2]), detail: args[2])
      try store.audit.begin("rename-to", args[2], native: store.native)
      try places.freeName(args[2], renaming: name)
      try store.change(name, .name(args[2]))
    case ("copy", 2), ("pick", 1...2):
      let entry = args[0] == "copy" ? name : try pick(store.names(), query: name)
      _ = try store.authorize(entry, "copy")
      try copyValue(store.read(entry))
    case ("import", 3...4):
      guard args.count == 3 || args.last == "--apply" else { throw Failure(usage) }
      let rows = try parseEnv(String(contentsOfFile: name, encoding: .utf8), prefix: args[2])
      for (key, _) in rows { print(key) }
      if args.count == 3 {
        print("Preview only. Add --apply to import.")
        return
      }
      let existing = Set(try store.names().map { $0.lowercased() })
      guard !rows.contains(where: { existing.contains($0.0.lowercased()) }) else {
        throw Failure("Existing entry, import cancelled")
      }
      try places.checkGrants(for: rows.map(\.0))
      for (key, value) in rows {
        _ = try store.authorize(key, "import", creating: true)
        try places.freeName(key)
        try store.save(key, value, replace: false)
        store.audit.finish("success")
      }
    case ("backup", 2), ("backup", 3):
      guard args.count == 2 || args[2] == "--login" else { throw Failure(usage) }
      try places.backup(to: name, loginOnly: args.count == 3)
    case ("restore", 2...4):
      let options = Set(args.dropFirst(2))
      guard options.count == args.count - 2, options.isSubset(of: ["--apply", "--login"]) else {
        throw Failure(usage)
      }
      try places.restore(
        from: name, apply: options.contains("--apply"), toLogin: options.contains("--login"))
    case ("rotate", 2):
      try store.rotate(name) { try hiddenValue() }
      print("Updated \(name)")
    case ("set", 2), ("set", 4):
      guard args.count == 2 || args[2] == "--description" else { throw Failure(usage) }
      try validate(name)
      let value = try hiddenValue()
      let exists = try store.names().contains(name)
      _ = try store.authorize(name, "set", creating: !exists)
      try places.freeName(name)
      try store.save(name, value, replace: exists, description: args.count == 4 ? args[3] : nil)
      print("Saved \(name)")
    case ("get", 2):
      _ = try store.authorize(name, "get")
      print(try store.read(name))
    case ("delete", 3) where args.last == "--yes":
      _ = try store.authorize(name, "delete")
      try places.endAccess(to: name)
      try store.delete(name)
    default: throw Failure(usage)
    }
  }
}
