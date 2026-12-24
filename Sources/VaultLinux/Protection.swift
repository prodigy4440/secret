import Foundation
import VaultCore

/// The settings of the system that keep other programs out of the real `secret`.
package enum Protection {
  package static let setting = URL(fileURLWithPath: "/proc/sys/fs/suid_dumpable")

  /// With 1, any program of the user can read the memory of a program with special permissions.
  package static func check(_ setting: URL = setting) throws {
    let value = try? String(contentsOf: setting, encoding: .utf8).trimmingCharacters(in: .newlines)
    guard value == "0" || value == "2" else {
      throw Failure(
        "Linux does not protect programs from each other here. An administrator has to set "
          + "fs.suid_dumpable to 0, then try again")
    }
  }
}
