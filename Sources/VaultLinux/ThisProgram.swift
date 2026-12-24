import Foundation
import LinuxCalls
import VaultCore

/// What the installed `secret` does with its special group. Every start calls `prepare` first, and then
/// `connect`, or `giveUpGroup` if it needs no service. Until then it must not start another program.
package enum ThisProgram {
  /// All that this program itself needs to know. Libraries read other variables, some of which name
  /// files to load.
  static let kept: Set = ["HOME", "LANG", "TERM"]

  static let sandboxed =
    "Linux started secret without the permission that it needs, as in the sandbox of a coding agent. "
    + "Run this command outside the sandbox"

  /// Has to come before anything else. Returns the variables that the caller gave, for a program that
  /// `run` starts later.
  package static func prepare() throws -> [String: String] {
    // Linux does this already for a program with a special group, unless its settings say otherwise.
    guard secret_forbid_dumps() == 0 else { throw Failure("Cannot protect this program") }
    var given: [String: String] = [:]
    var next: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>? = environ
    while let line = next?.pointee {
      let parts = String(cString: line).split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
      // The first one counts, as for the C library.
      if parts.count == 2, given[String(parts[0])] == nil { given[String(parts[0])] = String(parts[1]) }
      next = next?.advanced(by: 1)
    }
    clearenv()
    for (name, value) in given where kept.contains(name) { setenv(name, value, 1) }
    return given
  }

  /// Connects to the service. The group is gone afterwards, whether that worked or not.
  package static func connect(to path: String, account: UserID) throws -> Connection {
    defer { giveUpGroup() }
    guard getegid() != getgid() else { throw Denied(sandboxed) }
    return try Connection.open(path, account: account)
  }

  /// Ends the program if the group stays, because everything it starts would then have it too.
  package static func giveUpGroup() {
    // Changing the group brings back the system's own setting for debuggers and core dumps.
    guard secret_drop_group() == 0, secret_forbid_dumps() == 0 else {
      fputs("secret: Cannot give up a permission\n", stderr)
      exit(1)
    }
  }
}
