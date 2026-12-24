import Foundation
import VaultCore

/// `secret service ...`. What changes the computer needs root, through sudo or the scripts of a package.
package enum ServiceCommand {
  private static let usage =
    "secret service install | status | update | downgrade | enroll [USER] | check | export | "
    + "uninstall [--delete-credentials]"

  package static func run(
    _ args: [String], setUpVault: @escaping () throws -> Void, offerImport: @escaping () throws -> Void,
    // Into this backup file, or without one into the keyring of the desktop.
    takeAlong: @escaping (String?) throws -> Void
  ) throws {
    switch args {
    case ["install"], ["update"]: try install(isUpdate: args == ["update"])
    case ["status"]: try status()
    case ["downgrade"]: try downgrade()
    case ["uninstall"]:
      if getuid() == 0 { try uninstall(deleting: false) } else { try leave(takeAlong) }
    case ["uninstall", "--delete-credentials"]:
      if getuid() != 0 { try sudo(args) }
      try uninstall(deleting: true)
    case ["check"]: try check()
    case ["export"]: try takeAlong(nil)
    case ["enroll"]: try enroll(nil)
    case _ where args.count == 2 && args[0] == "enroll": try enroll(args[1])
    // Only for the installer and the scripts of the packages, which ask nothing.
    case ["health"]:
      let reply = try Platform.connect(seconds: 10)?.send(.status)
      guard case .status(let version, _, let entries)? = reply else { throw unexpected }
      print(version, entries)
    case ["package-install"]: try installPackage()
    case ["package-remove"]: try removePackage()
    case _ where args.count == 2 && args[0] == "make-vault":
      guard let user = UserID(args[1]), user != 0 else { throw Failure(usage) }
      try LinuxService.makeVault(for: user)
    default: throw Failure(usage)
    }
  }

  private static let unexpected = Failure("Unexpected answer from the service")

  // MARK: Install and update

  private static func install(isUpdate: Bool) throws {
    if Installer.isUnfinished, isRunningInstalled {
      try Installer.begin()
      try Installer.recover()
      // Not always the version of this program, which may be the one that did not finish.
      guard let earlier = try InstallRecord.read(Installer.record) else {
        return print("What was left of the installation is removed. Now install secret again")
      }
      return print(
        "Version \(earlier.version) is running again. To update, install the newer release or package again")
    }
    if Installer.isPackaged { throw Failure(isUpdate ? packageUpdate : "secret is installed already") }
    if isUpdate, !Installer.isInstalled { throw Failure("secret is not installed. Use install") }
    try needRoot(isUpdate ? "update" : "install")
    if isRunningInstalled { throw Failure("To update, run install.sh in the folder of a newer release") }
    let holder = try Installer.apply(.running)
    print("Version \(version) is installed.")
    explain(holder)
    // The installed program goes on, because only that one can reach the service.
    if !isUpdate, Console.takesInput {
      fflush(stdout)
      try Launch.replaceProgram(
        with: [Installer.program, "service", "enroll"], path: Installer.program, environment: nil
      ) {}
    }
    print(howToEnroll)
  }

  private static let packageUpdate =
    "A package installed secret, so update it with the package manager, such as apt or dnf"

  private static var isRunningInstalled: Bool {
    var mine = stat(), installed = stat()
    return stat("/proc/self/exe", &mine) == 0 && stat(Installer.program, &installed) == 0
      && mine.st_ino == installed.st_ino && mine.st_dev == installed.st_dev
  }

  private static func explain(_ holder: ServiceKey.Holder?) {
    switch holder {
    case .chip:
      print(
        folded(
          "The security chip of this computer protects the credentials. If it is cleared or replaced, only a "
            + "backup helps, so make one with secret backup FILE"))
    case .passphrase(let reason): print(folded("\(reason), so a passphrase will lock the credentials."))
    case nil: break
    }
  }

  private static func installPackage() throws {
    guard Installer.isPackaged else { throw Failure(usage) }
    let isNew = !Installer.isInstalled
    do { explain(try Installer.apply(.running)) } catch {
      // The package manager goes on after this, and dnf even reports success. So the last lines say it.
      let state = Installer.isInstalled ? "was not updated. The earlier version stays" : "is NOT ready to use"
      throw Failure(
        folded("\(error)") + "\n" + folded("secret \(state). When this problem is solved, run") + "\n"
          + "  sudo \(Installer.packaged)/secret service package-install")
    }
    if isNew { print(howToEnroll) }
  }

  /// dnf shows only the first part of a longer line. A command has two spaces before it, and stays whole.
  static func folded(_ text: String, width: Int = 64) -> String {
    text.split(separator: "\n").map { $0.hasPrefix("  ") ? String($0) : foldedLine($0, width) }
      .joined(separator: "\n")
  }

  private static func foldedLine(_ text: Substring, _ width: Int) -> String {
    var lines = [""]
    for word in text.split(whereSeparator: \.isWhitespace) {
      if !lines[lines.count - 1].isEmpty, lines[lines.count - 1].count + 1 + word.count > width {
        lines.append("")
      }
      lines[lines.count - 1] += (lines[lines.count - 1].isEmpty ? "" : " ") + word
    }
    return lines.joined(separator: "\n")
  }

  private static func status() throws {
    if Installer.isUnfinished { print("A change to secret did not finish. \(howToFinish)") }
    guard
      case .status(let version, let isEnrolled, let entries)? = try Platform.connect(seconds: 10)?
        .send(.status)
    else { throw unexpected }
    print("The service is running, version \(version).")
    print(
      isEnrolled
        ? "You have \(entries) credential\(entries == 1 ? "" : "s")."
        : "It is not set up for you yet. Run sudo \(Installer.program) service enroll \(name(of: getuid()))")
    if let earlier = Installer.earlier { print("You can go back to version \(earlier.version).") }
  }

  /// Asks for an approval that changes nothing.
  private static func check() throws {
    guard let client = try Platform.connect(seconds: 30) else { throw Connection.NotRunning() }
    _ = try client.perform(
      .check, prove: { try Platform.prove($0, request: $1, seconds: max(1, $0.expires - Service.clock())) },
      unlock: { _, _ in Data() })
    print("Approving works with isolated credentials.")
  }

  /// For somebody who finds the service gone.
  static var howToFinish: String {
    "Run sudo \(Installer.program) service update"
  }

  // MARK: Set up a user

  private static let howToEnroll = "To set up a user, run sudo \(Installer.program) service enroll USER"

  /// The name is never taken from sudo without a question, because that would set up the wrong person's
  /// vault if somebody else uses sudo.
  private static func enroll(_ given: String?) throws {
    try needRoot("enroll USER")
    guard Installer.isInstalled else { throw Failure("secret is not installed") }
    if given == nil, let user = LinuxService.given("SUDO_UID").flatMap(UserID.init), user != 0 {
      print("sudo was used by \(name(of: user)).")
    }
    guard let wish = given ?? line("Name of the user to set up, or nothing to do it later: "), !wish.isEmpty
    else { return print(howToEnroll) }
    guard let found = getpwnam(wish)?.pointee, found.pw_uid != 0 else {
      throw Failure("This computer has no such user, or secret cannot be set up for them")
    }
    let user = found.pw_uid, name = String(cString: found.pw_name)
    try Installer.checkFolder(Installer.folder, for: name)
    print("This sets up secret for the user \(name), who has the number \(user).")
    try ask(name)
    try SetupPlace.setUp(user, name: name)
  }

  // MARK: Go back

  private static func downgrade() throws {
    guard let earlier = Installer.earlier else { throw Failure("There is no earlier version to go back to") }
    try needRoot("downgrade")
    print("This goes back from version \(version) to \(earlier.version), for every user of this computer.")
    print("Credentials stay as they are. If the earlier version cannot read them, nothing changes.")
    try ask("yes")
    try Installer.apply(.previous)
    print("Version \(earlier.version) is running. secret service downgrade brings back the newer one.")
    if Installer.isPackaged {
      print("The package manager still shows the newer version, and its next update replaces this one.")
    }
  }

  // MARK: Uninstall

  /// The user's half. Offers a way to take the credentials along, and then uses sudo.
  private static func leave(_ takeAlong: (String?) throws -> Void) throws {
    // A service that does not work must not keep anybody from removing it.
    let reply = try? Platform.connect(seconds: 10)?.send(.status)
    if case .status(_, true, let entries)? = reply, entries > 0 {
      print(
        """
        You have \(entries) credential\(entries == 1 ? "" : "s"). What do you want to do before secret is removed?
          1  Make an encrypted backup
          2  Copy them to the keyring of the desktop, where other programs can usually read them
          3  Nothing. They stay on this computer, encrypted, and a new installation finds them
        """)
      switch line("Type a number: ") {
      case "1":
        guard let file = line("Name of the new file: "), !file.isEmpty else { throw Denied("Cancelled") }
        try takeAlong(file)
      case "2": try takeAlong(nil)
      case "3": break
      default: throw Denied("Cancelled")
      }
    } else if reply == nil {
      print("The service does not answer, so no backup can be made now.")
    }
    if Installer.isPackaged {
      return print(
        "Now remove the package, for example with sudo apt remove secret or sudo dnf remove secret")
    }
    try sudo(["uninstall"])
  }

  private static func uninstall(deleting: Bool) throws {
    guard Installer.isInstalled || Installer.isUnfinished else { throw Failure("secret is not installed") }
    if Installer.isPackaged, !deleting {
      throw Failure("A package installed secret. Remove that, for example with apt remove secret")
    }
    let vaults = try Installer.vaults().filter { $0.entries > 0 }
    let count = vaults.reduce(0) { $0 + $1.entries }
    let all = "\(count) credential\(count == 1 ? "" : "s")"
    if deleting, count > 0 {
      print("This deletes \(all) from this computer for ever:")
      for vault in vaults { print("  \(name(of: vault.user)): \(vault.entries)") }
      print(
        "It also deletes their history and the ways to approve. Nothing can bring them back except a backup. "
          + "To make one, stop here and run secret backup FILE without sudo.")
      try ask("delete \(all)")
    } else {
      print("This removes secret from this computer, for every user.")
      if count > 0 { print(kept(all)) }
      try ask("yes")
    }
    // Somebody may have saved one while this question was open.
    guard try Installer.vaults().reduce(0, { $0 + $1.entries }) == count else {
      throw Failure("The number of credentials changed meanwhile. Nothing was removed")
    }
    try Installer.uninstall(deleting: deleting)
    print(deleting ? "secret and all credentials were removed." : removed)
    if Installer.isPackaged {
      print("Now remove its package too, for example with sudo apt remove secret")
    }
  }

  private static func removePackage() throws {
    guard Installer.isPackaged else { throw Failure(usage) }
    // The package has to go even if this cannot be read. Then everything stays.
    let count = Result { try Installer.vaults().reduce(0) { $0 + $1.entries } }
    try Installer.uninstall(deleting: false)
    print(folded(removed))
    switch count {
    case .success(0): break
    case .success(let count): print(folded(kept("\(count) credential\(count == 1 ? "" : "s")")))
    case .failure(let error):
      print(folded("\(error)"))
      print(folded(kept("credentials that cannot be read now")))
    }
  }

  private static let removed =
    "secret was removed. Its account \(Installer.account) stays, because the files of credentials belong to "
    + "it. Nobody can log in with it."

  /// The script of the Debian package says the same when it is purged.
  private static func kept(_ all: String) -> String {
    """
    What stays in \(Installer.data): \(all), encrypted. A new installation finds everything again.
    To delete everything for ever instead, run
      sudo rm -r \(Installer.data)
      sudo rm -f \(ServiceKey.file.path)
      sudo rm -f \(Installer.known)
    """
  }

  private static func name(of user: UserID) -> String {
    getpwuid(user).map { String(cString: $0.pointee.pw_name) } ?? "user \(user)"
  }

  // MARK: Asking

  private static func needRoot(_ command: String) throws {
    guard getuid() == 0 else {
      throw Failure(
        "Only an administrator can do this. Run it again with sudo, or sudo \(Installer.program) service "
          + command)
    }
  }

  /// Goes on as root. sudo asks for the password itself.
  private static func sudo(_ arguments: [String]) throws -> Never {
    let sudo = "/usr/bin/sudo"
    guard Installer.exists(sudo) else {
      throw Failure("Run this as root: \(Installer.program) service \(arguments.joined(separator: " "))")
    }
    fflush(stdout)
    try Launch.replaceProgram(
      with: [sudo, Installer.program, "service"] + arguments, path: sudo, environment: nil
    ) {}
  }

  private static func line(_ question: String) -> String? {
    print(question, terminator: "")
    fflush(stdout)
    return readLine()
  }

  private static func ask(_ word: String) throws {
    guard line("Type \"\(word)\" to continue: ") == word else { throw Denied("Nothing was changed") }
  }
}
