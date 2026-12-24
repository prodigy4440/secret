import Foundation
import VaultCore

/// Where `sudo secret service enroll` reaches the ways to approve, such as a security key. The commands and
/// the installer know nothing else about them.
enum SetupPlace {
  /// Sets up everything for this user, or changes the ways to approve. Runs completely as root, because
  /// another program of the user could control what the user starts. The user was shown and confirmed.
  static func setUp(_ user: UserID, name: String) throws {
    #if FIXTURE
      // The part before the ways to approve, for Integration/install.sh.
      _ = try Installer.makeVault(for: user)
    #endif
    throw Platform.cannotAsk
  }
}
