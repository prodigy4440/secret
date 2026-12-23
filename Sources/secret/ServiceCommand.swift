import Foundation
import VaultCore
import VaultMac

/// `secret service ...`. The user's half: it explains, asks and approves, and never runs as root.
enum ServiceCommand {
  static let usage = "secret service install | status | check | update | enroll | uninstall"

  static func run(_ args: [String]) throws {
    switch args {
    case ["install"]: try install()
    case ["status"]: try status()
    case ["update"]: try update()
    case ["enroll"]: try enroll()
    case ["downgrade"]: try downgrade()
    case ["downgrade", "--cancel"]:
      try expectDone(ServiceClient.installed().send(.request(.cancelDowngrade)))
      print("Everything is as before. The service can change credentials again.")
    case ["check"]:
      try approve()
      print("Touch ID works with isolated credentials.")
    case ["uninstall"]: try uninstall()
    // Started by launchd, or by the commands above.
    case ["run"]: try serve()
    case ["health"]:
      guard case .status(let version, _, let entries) = try ServiceClient.installed(seconds: 10).send(.status)
      else { throw Failure("Unexpected answer from the service") }
      print(version, entries)
    case ["admin-install"]: try Installer.install()
    case ["admin-update"]: try Installer.update()
    case ["admin-enroll"]: try Installer.enroll()
    case ["admin-confirm"]: try Installer.confirm()
    case ["admin-uninstall"]: try Installer.uninstall()
    case _ where args.count == 2 && args[0] == "store-keys":
      guard let uid = uid_t(args[1]), uid >= 500 else { throw Failure(usage) }
      try Installer.saveKeys(uid: uid)
    default: throw Failure(usage)
    }
  }

  private static func serve() throws -> Never {
    let record = try InstallRecord.installed()
    guard geteuid() == record.account, CodeHash.isRunning(record) else {
      throw Failure("Only macOS starts the service. See secret service status")
    }
    let vault = try Vault(
      root: URL(fileURLWithPath: Installer.data), sealing: Platform.sealing,
      isUpdating: { Installer.exists(Installer.program + ".old") })
    // Before the first answer, because an update counts what this version can read.
    vault.prepare()
    let host = ServiceHost(
      service: Service(vault: vault), listener: NSXPCListener(machServiceName: Installer.label),
      requirement: record.requirement)
    host.start()
    while true {
      withExtendedLifetime(host) { _ = sleep(3600) }
    }
  }

  // MARK: Commands

  private static func install() throws {
    try checkUser()
    guard !Installer.exists(Installer.record) else {
      throw Failure("The service is already installed. See secret service status")
    }
    try Platform.check()
    let (program, hashes) = try thisProgram()
    print(
      """
      This sets up a background service that keeps chosen credentials away from other programs.

      It will create:
        \(Installer.folder)
          a copy of this program (version \(version)), which only an administrator can change
        \(Installer.launchPath)
          starts the service when it is needed
        \(Installer.data)
          encrypted credentials, readable only by the service
        a hidden macOS account named \(Installer.account), with no password or login
        \(link)
          becomes a link to the copy above

      Program to approve: \(program)
      Code hash: \(hashes.joined(separator: "\n           "))

      Continue only if you trust this program. Your existing credentials are not changed.
      """)
    try ask("yes", "Type yes to continue: ")
    let keys = try EnclaveKeys.create()
    let admin = try administrator("install", program: program, hashes: hashes)
    try send(keys, to: admin)
    // The administrator's half undoes its work unless it receives "keep".
    guard admin.line() == "ready" else { throw stopped(admin, "The service was not installed") }
    do {
      print("Approve Touch ID to finish.")
      try approve()
    } catch {
      try? admin.input.close()
      _ = admin.wait()
      throw Failure("\(error). The service was not installed")
    }
    try? admin.input.write(contentsOf: Data("keep\n".utf8))
    guard admin.wait() == 0 else { throw Failure("The service was not installed") }
    print("The service is installed.")
    linkProgram()
  }

  private static func status() throws {
    let record = try InstallRecord.installed()
    print("Installed version \(record.version)")
    guard case .status(_, let enrolled, let entries) = try ServiceClient.installed().send(.status)
    else { throw Failure("Unexpected answer from the service") }
    print("Service is working")
    if Installer.exists(Installer.program + ".old") {
      print("An update is not finished. If none is running, run secret service update")
    }
    print(enrolled ? "Isolated credentials \(entries)" : "Not set up for you. Run secret service enroll")
    if enrolled { showLeftBehind() }
    if let vault = try? Command.check("/usr/bin/fdesetup", ["status"]),
      !vault.contains("FileVault is On")
    {
      print("FileVault is off. Turn it on to protect names and descriptions if this Mac is stolen")
    }
  }

  private static func update() throws {
    try checkUser()
    let old = try InstallRecord.installed()
    // An approved version that does not answer, or an unfinished update, needs the full update.
    if CodeHash.isRunning(old), !Installer.exists(Installer.program + ".old"),
      (try? ServiceClient.installed().send(.status)) != nil
    {
      print("Version \(old.version) is already approved.")
      return linkProgram()
    }
    try Platform.check()
    let (program, hashes) = try thisProgram()
    print(
      """
      Approved now: \(old.version)
           \(old.hashes.joined(separator: "\n     "))
      New: \(version), \(program)
           \(hashes.joined(separator: "\n     "))

      The new version will be able to use your isolated credentials after your approval.
      Continue only if you trust it.
      """)
    try ask("yes", "Type yes to continue: ")
    let admin = try administrator("update", program: program, hashes: hashes)
    guard admin.line() == "restored" else { throw stopped(admin, "The service was not updated") }
    // Nothing to compare with if the old version no longer works. Updating may be the repair.
    let before = try? Installer.health(quiet: true)
    try? admin.input.write(contentsOf: Data("continue\n".utf8))
    // The administrator's half returns to the old version unless it receives "keep".
    guard admin.line() == "ready" else { throw stopped(admin, "The service was not updated") }
    do {
      if let before {
        try confirm(entries: before.readable)
      } else {
        print("Your isolated credentials could not be compared, because the old version did not answer.")
      }
    } catch {
      try? admin.input.close()
      _ = admin.wait()
      throw Failure("\(error). The service was not updated")
    }
    try? admin.input.write(contentsOf: Data("keep\n".utf8))
    guard admin.wait() == 0 else {
      throw Failure("The update did not finish. Run secret service status")
    }
    print("Version \(version) is approved.")
    showLeftBehind()
    linkProgram()
  }

  /// After a return from v0.7.0, whose newer files replaced the encrypted vault.
  private static func showLeftBehind() {
    guard Platform.sealing,
      case .names(let names)? = try? ServiceClient.installed().send(.request(.leftBehind)), !names.isEmpty
    else { return }
    print("These credentials were only in the vault from before you went back to v0.7.0:")
    for name in names { print("  " + name) }
    print("They are kept for 14 days, but cannot be used. Restore them from a backup if you need them.")
  }

  /// The user's half of an update. Only this one can see the credentials as their owner.
  private static func confirm(entries: Int) throws {
    let client = try ServiceClient.installed()
    guard case .status(let now, let enrolled, let found) = try client.send(.status), now == version
    else { throw Failure("Unexpected answer from the service") }
    guard found >= entries else { throw Failure("Some of your isolated credentials are missing") }
    guard enrolled else { return }
    // Opens a new vault with this Mac's chip, which only the user's own half can do.
    switch try client.send(.request(.list(after: ""))) {
    case .entries: return
    case .failed(let text, _): throw Failure(text)
    default: throw Failure("Unexpected answer from the service")
    }
  }

  private static func enroll() throws {
    try checkUser()
    let client = try ServiceClient.installed()
    guard case .status(_, let enrolled, _) = try client.send(.status) else {
      throw Failure("Unexpected answer from the service")
    }
    try Platform.check()
    print("This creates a new Touch ID key. Your isolated credentials stay readable.")
    if enrolled, Platform.sealing {
      let key = try EnclaveKeys.createSigning()
      try confirm(.signing(key: key.key, handle: key.handle), "The Touch ID key was not changed")
    } else {
      let admin = try administrator("enroll")
      try send(EnclaveKeys.create(), to: admin)
      guard admin.wait() == 0 else { throw Failure("The Touch ID key was not changed") }
    }
    print("Approve Touch ID to check it.")
    try approve()
    print("Touch ID is ready for isolated credentials.")
  }

  /// Only the service can open the vault, and only an administrator can confirm the change. So the
  /// user proposes it, and the administrator's half repeats the code that the service gave.
  private static func confirm(_ change: Proposal, _ message: String) throws {
    let reply = try ServiceClient.installed().send(.request(.propose(change)))
    if case .failed(let text, _) = reply { throw Failure(text) }
    guard case .proposed(let code) = reply else { throw Failure("Unexpected answer from the service") }
    let admin = try administrator("confirm")
    try? admin.input.write(contentsOf: Data((code + "\n").utf8))
    guard admin.wait() == 0 else { throw Failure(message) }
  }

  private static func expectDone(_ reply: ServiceMessage) throws {
    if case .failed(let text, _) = reply { throw Failure(text) }
    guard reply == .done else { throw Failure("Unexpected answer from the service") }
  }

  /// Prepares the return to v0.7.0. Opens no value, and changes nothing that this version uses.
  private static func downgrade() throws {
    try checkUser()
    func plan() throws -> DowngradePlan {
      let reply = try ServiceClient.installed().send(.request(.downgradePlan))
      if case .failed(let text, _) = reply { throw Failure(text) }
      guard case .downgrade(let plan) = reply else { throw Failure("Unexpected answer from the service") }
      return plan
    }
    let before = try plan()
    if !before.isPrepared {
      print(
        """
        This prepares your credentials for v0.7.0, including those you added or changed since.

        With v0.7.0:
          every credential asks for approval each time
          allowed programs no longer apply
          expiry dates and last use are not included
          all agent access ends
        Until you go back or cancel, nothing in the vault can be changed.
        """)
      if !before.left.isEmpty {
        print("\nThese cannot be included, because they are damaged, decoys or need a newer version:")
        for name in before.left { print("  " + name) }
      }
      try ask("yes", "Type yes to continue: ")
      try confirm(.downgrade, "Nothing was prepared")
    }
    print("Your credentials are ready for v0.7.0.")
    let others = try plan().others
    guard others.isEmpty else {
      let names = others.map { getpwuid($0).map { String(cString: $0.pointee.pw_name) } ?? String($0) }
      throw Failure(
        "Not everybody is ready. These users of this Mac must also run secret service downgrade: "
          + names.joined(separator: ", "))
    }
    print("Now run this with the program of v0.7.0:")
    print("  ./secret service update")
    print("To stay with this version, run secret service downgrade --cancel")
  }

  private static func uninstall() throws {
    try checkUser()
    guard
      [Installer.folder, Installer.data, Installer.launchPath].contains(where: Installer.exists)
    else { throw Failure("The service is not installed") }
    print("This removes the background service, its account and its files.")
    // Only an interrupted install or uninstall has no approved copy to run.
    let admin: Command
    if Installer.exists(Installer.program), (try? InstallRecord.installed()) != nil {
      admin = try administrator("uninstall")
    } else {
      let (program, hashes) = try thisProgram()
      print("Code hash: \(hashes.joined(separator: "\n           "))")
      admin = try administrator("uninstall", program: program, hashes: hashes)
    }
    guard let line = admin.line(), line.hasPrefix("entries "), let entries = Int(line.dropFirst(8))
    else { throw stopped(admin, "The service was not removed") }
    let phrase = Installer.confirmation(entries)
    do {
      if entries > 0 {
        print(
          "\(entries) isolated credential\(entries == 1 ? "" : "s") will be permanently lost. This includes every user of this Mac."
        )
      }
      try ask(phrase, "Type \"\(phrase)\" to continue: ")
      try unlinkProgram()
    } catch {
      try? admin.input.close()
      _ = admin.wait()
      throw error
    }
    try? admin.input.write(contentsOf: Data((phrase + "\n").utf8))
    while let line = admin.line() { print(line) }
    guard admin.wait() == 0 else { throw Failure("The service was not removed completely. Try again") }
    print("The service was removed.")
  }

  // MARK: Helpers

  private static func checkUser() throws {
    guard geteuid() != 0 else { throw Failure("Run this as yourself, without sudo") }
  }

  private static func ask(_ answer: String, _ question: String) throws {
    FileHandle.standardOutput.write(Data(question.utf8))
    guard readLine() == answer else { throw Denied("Cancelled") }
  }

  /// The running program and its hashes. Its file could have been replaced since it started.
  private static func thisProgram() throws -> (path: String, hashes: [String]) {
    let path = try Installer.runningProgram()
    let hashes = try CodeHash.of(path)
    let record = InstallRecord(format: 1, version: version, hashes: hashes, account: 0)
    guard CodeHash.isRunning(record) else {
      throw Failure("\(path) changed while it was running. Start it again")
    }
    return (path, hashes)
  }

  /// `-k` makes sudo ask for the password now, even if another program used sudo a moment ago.
  /// Without `program`, runs the approved copy, which only an administrator can change.
  private static func administrator(
    _ step: String, program: String? = nil, hashes: [String] = []
  ) throws -> Command {
    print("macOS needs your administrator password.")
    let admin: Command
    if let program {
      guard let content = FileManager.default.contents(atPath: program) else {
        throw Failure("Cannot read \(program)")
      }
      let record = InstallRecord(format: 1, version: version, hashes: hashes, account: 0)
      admin = try Command(
        "/usr/bin/sudo",
        [
          "-k", "/bin/sh", "-c", Installer.script, "secret", "/private/var/root",
          String(content.count), record.requirement, "admin-" + step,
        ])
      try? admin.input.write(contentsOf: content)
    } else {
      admin = try Command("/usr/bin/sudo", ["-k", Installer.program, "service", "admin-" + step])
    }
    guard admin.line() == "start" else { throw stopped(admin, "Nothing was changed") }
    return admin
  }

  private static func send(_ keys: UserKeys, to admin: Command) throws {
    let line = try JSONEncoder().encode(keys).base64EncodedString() + "\n"
    try? admin.input.write(contentsOf: Data(line.utf8))
  }

  private static func stopped(_ admin: Command, _ message: String) -> Failure {
    try? admin.input.close()
    _ = admin.wait()
    return Failure(message)
  }

  private static func approve() throws {
    _ = try ServiceClient.installed().perform(.check) {
      try EnclaveKeys.prove($0, request: $1, uid: getuid())
    }
  }

  // MARK: The user's own command

  private static var link: String { NSHomeDirectory() + "/.local/bin/secret" }

  /// Done as the user, so root never follows a path in the user's home folder.
  private static func linkProgram() {
    let temporary = link + ".new-\(getpid())"
    try? FileManager.default.createDirectory(
      atPath: (link as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
    guard symlink(Installer.program, temporary) == 0, rename(temporary, link) == 0 else {
      unlink(temporary)
      return print("Could not link \(link). Use \(Installer.program)")
    }
  }

  /// Leaves a normal copy behind, so `secret` keeps working for the login Keychain.
  private static func unlinkProgram() throws {
    guard (try? FileManager.default.destinationOfSymbolicLink(atPath: link)) == Installer.program,
      Installer.exists(Installer.program)
    else { return }
    let temporary = link + ".new-\(getpid())"
    try FileManager.default.copyItem(atPath: Installer.program, toPath: temporary)
    guard chmod(temporary, 0o755) == 0, rename(temporary, link) == 0 else {
      unlink(temporary)
      throw Failure("Cannot restore \(link)")
    }
  }
}
