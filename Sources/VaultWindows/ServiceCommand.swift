import Foundation
import VaultCore
import WindowsCalls

/// `secret service ...`. What changes the computer needs a terminal that was opened as an administrator. The
/// installer for Windows only brings the files, and runs the same commands.
package enum ServiceCommand {
  private static let usage =
    "secret service install | status | update | downgrade | enroll [USER] | check | export | "
    + "uninstall [--delete-credentials]"
  private static let unexpected = Failure("Unexpected answer from the service")

  package static func run(
    _ args: [String], setUpVault: @escaping () throws -> Void, offerImport: @escaping () throws -> Void,
    // Into this backup file, or without one into a keyring of the desktop, which Windows does not have.
    takeAlong: @escaping (String?) throws -> Void
  ) throws {
    let here = Installer.here
    switch args {
    case ["install"], ["update"]: try install(here)
    case ["status"]: try status(here)
    case ["downgrade"]: try downgrade(here)
    case ["check"]: try check()
    case ["export"]: try takeAlong(nil)
    case ["enroll"]: try enroll(nil, here)
    case _ where args.count == 2 && args[0] == "enroll": try enroll(args[1], here)
    case ["uninstall"]: try leave(takeAlong)
    case ["uninstall", "--delete-credentials"]: try uninstall(here, deleting: true)
    // Only for the installer, which asks nothing and shows nothing that these say.
    case ["package-install"]: try logged { try install(here) }
    case ["package-undo"]: try logged { try undo(here) }
    case ["package-remove"]:
      try logged { try uninstall(here, deleting: false) }
      here.waitForPackage()
    default: throw Failure(usage)
    }
  }

  private static func needAdministrator() throws {
    guard win_is_administrator() != 0 else {
      throw Failure(
        "Only an administrator can do this. Open a terminal with \"Run as administrator\", and try again there"
      )
    }
  }

  /// Windows' log for applications is where an administrator can see why the installer failed.
  private static func logged(_ work: () throws -> Void) throws {
    do { try work() } catch {
      win_log_error(wide(ServiceAccount.name), wide("The installer: \(error)"))
      throw error
    }
  }

  // MARK: Install and update

  private static func install(_ here: Installer) throws {
    try needAdministrator()
    // Nothing is taken from another folder, because other programs may be able to change that one.
    guard Platform.programFolder?.windowsPath.lowercased() == here.package.windowsPath.lowercased() else {
      guard here.isUnfinished else {
        throw Failure("To install or update secret, open the installer for Windows of the version you want")
      }
      return try here.alone {
        try here.recover()
        print(
          here.isInstalled
            ? "The last change did not finish. The version before it is running again"
            : "What was left of the installation is removed. Now install secret again")
      }
    }
    try here.alone { try here.change(to: here.package, InstallRecord(version: VaultCore.version)) }
    print("Version \(VaultCore.version) is installed.")
    do { try SearchPath.set(here.bin, isThere: true) } catch {
      print("\(error). Use the full path: \(here.bin.appendingPathComponent("secret.exe").windowsPath)")
    }
    print("Now set up a user, in a new terminal: \(Words.enroll)")
  }

  private static func undo(_ here: Installer) throws {
    try needAdministrator()
    // An installation that failed by itself has left nothing.
    guard here.isInstalled || here.isUnfinished else { return }
    let vaults = Result { try Installer.savedVaults().filter { $0.entries > 0 } }
    try here.alone { try here.undo(InstallRecord(version: VaultCore.version)) }
    if !here.isInstalled { cleanUp(here, vaults) }
  }

  private static func status(_ here: Installer) throws {
    if here.isUnfinished { print("A change to secret did not finish. Run its installer again") }
    guard
      case .status(let version, let isEnrolled, let entries)? = try Platform.connect(seconds: 10)?
        .send(.status)
    else { throw unexpected }
    print("The service is running, version \(version).")
    print(
      isEnrolled
        ? "You have \(entries) credential\(entries == 1 ? "" : "s")."
        : "It is not set up for you yet. Run \(Words.enroll)")
    if let earlier = here.earlier { print("You can go back to version \(earlier.version).") }
  }

  /// Asks for an approval that changes nothing.
  private static func check() throws {
    guard let client = try Platform.connect(seconds: 30) else { throw unexpected }
    _ = try client.perform(.check, prove: { try Platform.prove($0, request: $1) }, unlock: { _, _ in Data() })
    print("Approving works with isolated credentials.")
  }

  private static func downgrade(_ here: Installer) throws {
    try needAdministrator()
    guard let earlier = here.earlier else { throw Failure("There is no earlier version to go back to") }
    print(
      "This goes back from version \(VaultCore.version) to \(earlier.version), for every user of this computer."
    )
    print("Credentials stay as they are. If the earlier version cannot read them, nothing changes.")
    try ask("yes")
    try here.alone { try here.goBack() }
    print("Version \(earlier.version) is running. secret service downgrade brings back the newer one.")
  }

  // MARK: Set up a user

  /// The passphrase is typed on the separate screen, which only appears for somebody who sits at the computer.
  private static func enroll(_ given: String?, _ here: Installer) throws {
    try needAdministrator()
    guard let wish = given ?? line("Name of the user to set up: "), !wish.isEmpty else {
      throw Denied("Cancelled")
    }
    let (error, sid) = readText { win_account_sid(wide(wish), &$0, UInt32($0.count)) }
    guard error == 0 else { throw Failure("This computer has no such user") }
    print(
      "Sets up secret for \(wish). Answer on the separate screen, which appears where \(wish) is signed in.")
    guard try ServiceClient.setUp(SetupRequest(user: sid, change: .passphrase)) == .done else {
      throw unexpected
    }
    print("secret is ready for \(wish). To try it, run secret service check in their own terminal.")
  }

  // MARK: Uninstall

  private static let removeIt = "Now remove secret in Windows' settings, under Apps > Installed apps"

  /// Offers a way to take the credentials along.
  private static func leave(_ takeAlong: (String?) throws -> Void) throws {
    // A service that does not work must not keep anybody from removing it.
    let reply = try? Platform.connect(seconds: 10)?.send(.status)
    if case .status(_, true, let entries)? = reply, entries > 0 {
      print(
        """
        You have \(entries) credential\(entries == 1 ? "" : "s"). What do you want to do before secret is removed?
          1  Make an encrypted backup
          2  Nothing. They stay on this computer, encrypted, and a new installation finds them
        """)
      switch line("Type a number: ") {
      case "1":
        guard let file = line("Name of the new file: "), !file.isEmpty else { throw Denied("Cancelled") }
        try takeAlong(file)
      case "2": break
      default: throw Denied("Cancelled")
      }
    } else if reply == nil {
      print("The service does not answer, so no backup can be made now.")
    }
    print(removeIt)
  }

  private static func uninstall(_ here: Installer, deleting: Bool) throws {
    try needAdministrator()
    guard here.isInstalled || here.isUnfinished else {
      // After `uninstall --delete-credentials`, Windows' installer still has its own files to remove.
      guard deleting else { return }
      throw Failure("secret is not installed")
    }
    // When only the program goes, a vault that cannot be read must not keep it.
    let vaults = Result { try Installer.savedVaults().filter { $0.entries > 0 } }
    guard deleting else {
      try here.alone { try here.uninstall() }
      cleanUp(here, vaults)
      return print("secret was removed.")
    }
    let count = try vaults.get().reduce(0) { $0 + $1.entries }
    let all = "\(count) credential\(count == 1 ? "" : "s")"
    print("This deletes \(all) of all users from this computer for ever.")
    print(
      "It also deletes their history and the ways to approve. Nothing can bring them back except a backup. "
        + "To make one, stop here and run secret backup FILE.")
    try ask("delete \(all)")
    try here.alone {
      // Somebody may have saved one while this question was open.
      guard try Installer.savedVaults().reduce(0, { $0 + $1.entries }) == count else {
        throw Failure("The number of credentials changed meanwhile. Nothing was removed")
      }
      let areKeysGone = try WindowsServices(here.bin).deleteCredentials()
      print("All credentials were deleted.")
      if !areKeysGone {
        print("Their keys are still in the security chip, but nothing is left that they open.")
      }
      try here.uninstall()
    }
    try? SearchPath.set(here.bin, isThere: false)
    print(removeIt)
  }

  /// After the program is gone. Credentials stay, and so does what cannot be read.
  private static func cleanUp(_ here: Installer, _ vaults: Result<[(user: UserID, entries: Int)], Error>) {
    try? SearchPath.set(here.bin, isThere: false)
    // This may run as the system, so it must not delete a folder that somebody else has made. Its owner could
    // let it lead to other files.
    let isOurs = (try? WindowsFiles(owner: ServiceAccount.sid).checkFolder(WindowsService.data)) != nil
    if case .success(let vaults) = vaults, vaults.isEmpty, isOurs {
      try? FileManager.default.removeItem(at: WindowsService.data)
    } else {
      print("What stays in \(WindowsService.data.windowsPath): all credentials, encrypted.")
    }
  }

  // MARK: Asking

  private static func line(_ question: String) -> String? {
    print(question, terminator: "")
    fflush(stdout)
    return readLine()
  }

  private static func ask(_ word: String) throws {
    guard line("Type \"\(word)\" to continue: ") == word else { throw Denied("Nothing was changed") }
  }
}
