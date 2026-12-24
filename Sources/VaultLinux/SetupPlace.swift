import Foundation
import VaultCore

/// Where `sudo secret service enroll` reaches the ways to approve, such as a security key. The commands and
/// the installer know nothing else about them.
enum SetupPlace {
  /// Sets up everything for this user, or changes the ways to approve. Runs completely as root, because
  /// another program of the user could control what the user starts. The caller has made sure of the user.
  static func setUp(_ user: UserID, name: String) throws {
    let isAtComputer = { LinuxComputer(hasChip: false).isAtComputer(user) }
    var approver = Platform.approver
    approver.isAtComputer = isAtComputer
    // Without a key of a security chip there is none yet, and the first passphrase makes it.
    _ = try Installer.makeVault(for: user)
    let setup = ApprovalSetup(for: user, name: name, approver: approver, exchange: Platform.exchange)
    try setup.setUp(hasReader: isAtComputer() && FingerprintReader.installed { _ in true } != nil)
  }
}
