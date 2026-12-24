import Foundation
import VaultCore

/// The keyring of the desktop, such as GNOME Keyring or KWallet. Both understand the Secret Service, and
/// `secret-tool` of the distribution talks to it, also when the keyring has to be opened first.
package struct Keyring {
  private static let tool = "/usr/bin/secret-tool"

  package init() throws {
    guard Installer.exists(Self.tool) else {
      throw Failure(
        "This needs secret-tool, which is in the package libsecret-tools (Ubuntu, Debian) or libsecret (Fedora)"
      )
    }
    guard Launch.value(of: "DBUS_SESSION_BUS_ADDRESS") != nil else {
      throw Failure("The keyring is only available in a desktop session")
    }
  }

  /// Replaces what an earlier export saved under the same name, and nothing else. Then reads it again.
  package func save(_ entry: BackupEntry) throws {
    let attributes = ["application", "secret", "name", entry.name]
    let more = entry.username.map { ["username", $0] } ?? []
    let label = entry.isCode ? "\(entry.name) (authenticator setup key)" : entry.name
    _ = try run(["store", "--label=\(label)"] + attributes + more, input: Data(entry.value.utf8))
    guard try run(["lookup"] + attributes + more) == Data(entry.value.utf8) else {
      throw Failure("The keyring did not keep \(entry.name). Those before it are there")
    }
  }

  private func run(_ arguments: [String], input: Data = Data()) throws -> Data {
    // It finds the keyring, and the screen for its question, through the variables of the desktop.
    var environment: [String: String] = [:]
    for name in [
      "DBUS_SESSION_BUS_ADDRESS", "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR", "HOME",
    ] {
      environment[name] = Launch.value(of: name).map { String(cString: $0) }
    }
    let result = try Command.run(Self.tool, arguments, input: input, environment: environment)
    guard result.status == 0 else {
      throw Failure("The keyring of the desktop did not accept this. Nothing was removed from secret")
    }
    return result.output
  }
}
