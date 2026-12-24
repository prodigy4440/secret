import Foundation
import VaultCore

/// `secret service ...`. The user's half: it explains, asks and approves, and never runs as root.
package enum ServiceCommand {
  /// Questions at the end of setup and of an update. They need the commands, which this part cannot use.
  private static var setUpVault: () throws -> Void = {}
  private static var offerImport: () throws -> Void = {}

  static let usage =
    "secret service install | status | check | update [--no-import] | enroll"
    // The files of v0.7.0 know only Touch ID.
    + (Platform.sealing ? " [--touch-id | --passphrase | --remove-touch-id | --remove-passphrase]" : "")
    + " | uninstall"

  package static func run(
    _ args: [String], setUpVault: @escaping () throws -> Void, offerImport: @escaping () throws -> Void,
    // Only the uninstall of other systems offers this.
    takeAlong _: @escaping (String?) throws -> Void
  ) throws {
    (self.setUpVault, self.offerImport) = (setUpVault, offerImport)
    switch args {
    case ["install"]: try install()
    case ["status"]: try status()
    case ["update"]: try update()
    // For scripts. The rest of the update is the same.
    case ["update", "--no-import"]: try update(importing: false)
    case ["enroll"]: try enroll(nil)
    case _ where args.count == 2 && args[0] == "enroll":
      guard Platform.sealing, let way = Way(rawValue: args[1]) else { throw Failure(usage) }
      try enroll(way)
    case ["downgrade"]: try downgrade()
    case ["downgrade", "--cancel"]:
      try expectDone(ServiceClient.installed().send(.request(.cancelDowngrade)))
      print("Everything is as before. The service can change credentials again.")
    case ["check"]:
      try approve()
      print("\(Platform.sealing ? "Approving" : "Touch ID") works with isolated credentials.")
    case ["uninstall"]: try uninstall()
    #if FIXTURE
      // Parts of `install` that need no administrator.
      case ["finish-setup"]: finishSetup()
      case ["finish-update"]: finishUpdate()
      case ["choose-ways"]:
        let ways = try chooseWays()
        print([ways.touchID ? "touch" : "", ways.passphrase ? "passphrase" : ""].joined(separator: " "))
    #endif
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
    case ["admin-downgrade"]: try Installer.downgrade()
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
      isUpdating: Installer.updateCheck())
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
    let ways = try chooseWays()
    let hasChip = Platform.hasChip || !Platform.sealing
    let keys = hasChip ? try EnclaveKeys.create(touchID: ways.touchID) : nil
    let admin = try administrator("install", program: program, hashes: hashes)
    try send(keys, to: admin)
    // The administrator's half undoes its work unless it receives "keep".
    guard admin.line() == "ready" else { throw stopped(admin, "The service was not installed") }
    do {
      if !hasChip {
        try createVault(during: admin)
      } else if ways.passphrase {
        try addPassphrase(during: admin)
      }
      print(Platform.sealing ? "Approve this to finish." : "Approve Touch ID to finish.")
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
    if Platform.sealing { finishSetup() }
  }

  /// Either one is enough later, and `enroll` can change them.
  private static func chooseWays() throws -> (touchID: Bool, passphrase: Bool) {
    guard Platform.sealing else { return (true, false) }
    guard Platform.hasTouchID else { return (false, true) }
    print(
      """

      How do you want to approve?
        1  Touch ID (recommended)
        2  A passphrase
        3  Both
      With both, either one is enough, so your credentials are only as safe as the weaker one. A program can
      show a false window and learn a passphrase, but not a fingerprint.
      """)
    try? FileHandle.standardOutput.write(contentsOf: Data("Type a number, or press Return for 1: ".utf8))
    switch readLine() {
    case "", "1": return (true, false)
    case "2": return (false, true)
    case "3": return (true, true)
    default: throw Denied("Cancelled")
    }
  }

  /// The service is already installed, so a problem here must not look like a failed installation.
  private static func finishSetup() {
    do { try setUpVault() } catch {
      print("\(error)")
      print("The service works. To continue later, run secret vault default and secret vault import")
    }
  }

  /// The last question of an update. By then the update has succeeded, whatever happens here.
  private static func finishUpdate() {
    guard Platform.sealing else { return }
    let later = "To move what is in the login Keychain into the vault, run secret vault import"
    do {
      guard try !Store().names().isEmpty else { return }
      // Without a terminal, nobody could answer.
      guard isatty(STDIN_FILENO) == 1 else { return print(later) }
      try offerImport()
    } catch {
      print("\(error)")
      print("The update is finished. \(later)")
    }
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

  private static func update(importing: Bool = true) throws {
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
    if importing { finishUpdate() }
  }

  /// After a return from v0.7.0, or if the vault's own version is damaged.
  private static func showLeftBehind() {
    guard Platform.sealing, let client = try? ServiceClient.installed() else { return }
    // Not worth a question.
    client.asks = false
    guard case .names(let names)? = try? client.send(.request(.leftBehind)), !names.isEmpty
    else { return }
    print("Another version of these credentials was left behind, for example by v0.7.0:")
    for name in names { print("  " + name) }
    print("It is kept for a while, but cannot be used. Check them, or restore them from a backup.")
  }

  /// The user's half of an update. Only this one can see the credentials as their owner.
  private static func confirm(entries: Int) throws {
    let client = try ServiceClient.installed()
    guard case .status(let now, let enrolled, let found) = try client.send(.status), now == version
    else { throw Failure("Unexpected answer from the service") }
    guard found >= entries else { throw Failure("Some of your isolated credentials are missing") }
    guard enrolled, Platform.sealing else { return }
    // Opens a new vault with this Mac's chip, which only the user's own half can do.
    switch try client.send(.request(.list(after: ""))) {
    case .entries: return
    case .failed(let text, _): throw Failure(text)
    default: throw Failure("Unexpected answer from the service")
    }
  }

  private enum Way: String {
    case touchID = "--touch-id"
    case passphrase = "--passphrase"
    case removeTouchID = "--remove-touch-id"
    case removePassphrase = "--remove-passphrase"
  }

  private static func enroll(_ chosen: Way?) throws {
    try checkUser()
    let client = try ServiceClient.installed()
    guard case .status(_, let enrolled, _) = try client.send(.status) else {
      throw Failure("Unexpected answer from the service")
    }
    try Platform.check()
    guard Platform.sealing else {
      print("This creates a new Touch ID key. Your isolated credentials stay readable.")
      try sendKeys(EnclaveKeys.create())
      return try checkApproval()
    }
    guard enrolled else {
      guard Platform.hasChip else {
        try createVault()
        try checkApproval()
        return finishSetup()
      }
      let hasTouchID = Platform.hasTouchID
      let ways =
        try chosen == nil
        ? chooseWays() : (touchID: hasTouchID, passphrase: chosen == .passphrase || !hasTouchID)
      try sendKeys(EnclaveKeys.create(touchID: ways.touchID))
      // `chooseWays` has already warned about using both.
      if ways.passphrase { try addPassphrase(besides: chosen == .passphrase && hasTouchID) }
      try checkApproval()
      return finishSetup()
    }
    let reply = try client.send(.request(.ways))
    if case .failed(let text, _) = reply { throw Failure(text) }
    guard case .ways(let touchID, let passphrase) = reply else {
      throw Failure("Unexpected answer from the service")
    }
    switch try chosen ?? choose(touchID: touchID, passphrase: passphrase) {
    case .touchID:
      guard Platform.hasTouchID else { throw Failure("Touch ID is not available") }
      print("This creates a new Touch ID key. Your isolated credentials stay readable.")
      let key = try EnclaveKeys.createSigning()
      try confirm(.signing(key: key.key, handle: key.handle), "The Touch ID key was not changed")
    case .passphrase: try addPassphrase(besides: touchID)
    case .removeTouchID: try confirm(.removeSigning, "Nothing was changed")
    case .removePassphrase: try confirm(.removePassphrase, "Nothing was changed")
    }
    try checkApproval()
  }

  private static func checkApproval() throws {
    print(Platform.sealing ? "Approve this to check it." : "Approve Touch ID to check it.")
    try approve()
    print(
      Platform.sealing
        ? "Isolated credentials are ready." : "Touch ID is ready for isolated credentials.")
  }

  private static func sendKeys(_ keys: UserKeys) throws {
    let admin = try administrator("enroll")
    try send(keys, to: admin)
    guard admin.wait() == 0 else { throw Failure("The Touch ID key was not changed") }
  }

  private static func choose(touchID: Bool, passphrase: Bool) throws -> Way {
    var ways: [(way: Way, text: String)] = []
    if Platform.hasTouchID { ways.append((.touchID, touchID ? "a new Touch ID key" : "use Touch ID")) }
    ways.append((.passphrase, passphrase ? "a new passphrase" : "use a passphrase"))
    if touchID, passphrase {
      ways += [(.removeTouchID, "stop using Touch ID"), (.removePassphrase, "stop using the passphrase")]
    }
    print("How do you want to approve?")
    for (index, way) in ways.enumerated() { print("  \(index + 1)  \(way.text)") }
    try? FileHandle.standardOutput.write(contentsOf: Data("Type a number: ".utf8))
    guard let number = readLine().flatMap(Int.init), ways.indices.contains(number - 1) else {
      throw Denied("Cancelled")
    }
    return ways[number - 1].way
  }

  private static func addPassphrase(besides touchID: Bool = false, during install: Command? = nil) throws {
    if touchID {
      print(
        """
        Touch ID and the passphrase will both work, so your credentials are only as safe as the
        weaker one. A program can show a false window and learn a passphrase, but not a fingerprint.
        """)
    }
    print("Type the new passphrase in the window that opens, never in a terminal.")
    if !Platform.hasChip { print("If you forget it, only a backup helps.") }
    try confirm(
      .passphrase(PassphraseWindow.new(hasChip: Platform.hasChip)), "The passphrase was not changed",
      during: install)
  }

  /// Without a chip, the passphrase does not only approve. It also locks the vault.
  private static func createVault(during install: Command? = nil) throws {
    print(
      """

      This Mac has no security chip, so a passphrase locks your credentials. Whoever copies them can
      try to guess it, so choose a long one. If you forget it, only a backup helps.
      You type it after each restart, after secret lock and to approve.
      This kind of Mac has not been tested on real hardware.

      Type the passphrase in the window that opens, never in a terminal.
      """)
    let passphrase = try PassphraseWindow.new(hasChip: false)
    try confirm(.create(passphrase), "The vault was not created", during: install)
    try expectDone(ServiceClient.installed().send(.unlock(passphrase)))
  }

  /// Only the service can open the vault, and only an administrator can confirm the change. So the
  /// user proposes it, and the administrator's half repeats the code that the service gave.
  /// While installing, the half that is already running does that.
  private static func confirm(_ change: Proposal, _ message: String, during install: Command? = nil) throws {
    let code = try propose(change)
    if let install {
      try? install.input.write(contentsOf: Data("confirm \(code)\n".utf8))
      guard install.line() == "confirmed" else { throw Failure(message) }
      return
    }
    let admin = try administrator("confirm")
    try? admin.input.write(contentsOf: Data((code + "\n").utf8))
    guard admin.wait() == 0 else { throw Failure(message) }
  }

  private static func propose(_ change: Proposal) throws -> String {
    let reply = try ServiceClient.installed().send(.request(.propose(change)))
    if case .failed(let text, _) = reply { throw Failure(text) }
    guard case .proposed(let code) = reply else { throw Failure("Unexpected answer from the service") }
    return code
  }

  private static func expectDone(_ reply: ServiceMessage) throws {
    if case .failed(let text, _) = reply { throw Failure(text) }
    guard reply == .done else { throw Failure("Unexpected answer from the service") }
  }

  /// Returns to v0.7.0 with the copy that the update kept. Without one, or while other users of this Mac
  /// are not ready, it only prepares the credentials, which changes nothing that this version uses.
  private static func downgrade() throws {
    try checkUser()
    let before = try downgradePlan()
    // Shown for the same reason as in an update. Only an administrator can change this file.
    let kept = before.others.isEmpty ? Installer.keptHashes() : nil
    var code = ""
    // Shown again if this was prepared earlier, perhaps days ago.
    if !before.isPrepared || kept != nil {
      print(
        """
        This \(kept == nil ? "prepares your credentials for" : "goes back to") v0.7.0\(kept == nil ? "" : " with your credentials"), including those you added or changed since.

        With v0.7.0:
          every credential asks for approval each time
          allowed programs no longer apply, and may stay lost after you return to this version
          expiry dates and last use are not included
          all agent access ends
        Until you go back or cancel, nothing in the vault can be changed.
        """)
      if !before.left.isEmpty {
        print("\nThese cannot be included, because they are damaged or need a newer version:")
        for name in before.left { print("  " + name) }
      }
      print("\nDecoys cannot be included either.")
      if let kept {
        print("\nv0.7.0 will then run for every user of this Mac. The update saved this copy of it:")
        for hash in kept { print("     " + hash) }
        print()
      }
      if before.isPrepared {
        print("Your credentials are ready for it already.")
      } else {
        print("Approve the next prompt to see which ones are decoys.")
      }
      print("Nothing changes before you have also entered your password.")
      try ask("yes", "Type yes to continue: ")
    }
    if !before.isPrepared {
      // Always asked, or this would tell any program whether there are some.
      let reply = try ServiceClient.installed().perform(.decoys) {
        try EnclaveKeys.prove($0, request: $1, uid: getuid())
      }
      guard case .names(let decoys) = reply else { throw Failure("Unexpected answer from the service") }
      print(decoys.isEmpty ? "You have no decoys." : decoys.map { "  " + $0 }.joined(separator: "\n"))
      if kept == nil {
        try confirm(.downgrade, "Nothing was prepared")
      } else {
        code = try propose(.downgrade)
      }
    }
    if kept != nil { return try goBack(code) }
    print("Your credentials are ready for v0.7.0.")
    let others = try downgradePlan().others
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

  private static func downgradePlan() throws -> DowngradePlan {
    let reply = try ServiceClient.installed().send(.request(.downgradePlan))
    if case .failed(let text, _) = reply { throw Failure(text) }
    guard case .downgrade(let plan) = reply else { throw Failure("Unexpected answer from the service") }
    return plan
  }

  /// `code` is empty if the credentials are ready already.
  private static func goBack(_ code: String) throws {
    let admin = try administrator("downgrade")
    try? admin.input.write(contentsOf: Data((code + "\n").utf8))
    guard admin.line() == "prepared" else { throw stopped(admin, "Nothing was changed") }
    print("Your credentials are ready. Installing v0.7.0...")
    guard admin.wait() == 0 else {
      if (try? InstallRecord.installed().version) == Installer.keptVersion {
        throw Failure("Installing v0.7.0 did not finish. Look at secret service status")
      }
      // If v0.7.0 has run, this version has already ended the preparation.
      let isPrepared = (try? downgradePlan().isPrepared) ?? true
      throw Failure(
        "v0.7.0 was not installed. "
          + (isPrepared
            ? "Your credentials may still be ready for it, and then nothing in the vault can be changed. Run "
              + "secret service downgrade to try again, or add --cancel to stay with this version"
            : "This version is running again, and all agent access has ended. Check your credentials with "
              + "secret list. If v0.7.0 changed something, approval settings and expiry dates may be lost"))
    }
    print("v0.7.0 is running with your credentials. Allow agents again where you need them.")
    print("To return to this version, run ./install.sh from its release.")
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
    try? FileHandle.standardOutput.write(contentsOf: Data(question.utf8))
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

  /// Nil without a chip, because the service then makes the key itself.
  private static func send(_ keys: UserKeys?, to admin: Command) throws {
    let line = try (keys.map { try JSONEncoder().encode($0).base64EncodedString() } ?? "") + "\n"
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
