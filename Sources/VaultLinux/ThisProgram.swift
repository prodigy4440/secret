import Foundation
import LinuxCalls
import VaultCore
import VaultUnix

/// What the installed `secret` does with its special group.
package enum ThisProgram {
  /// All that this program itself needs to know. Libraries read other variables, some of which name
  /// files to load.
  static let kept: Set = ["HOME", "LANG", "TERM"]

  static let sandboxed =
    "Linux started secret without the permission that it needs, as in the sandbox of a coding agent. "
    + "Run this command outside the sandbox"

  /// Moments at which Integration/linux.sh attacks.
  package enum Stage { case started, connected }

  /// Has to come before anything else. The group lasts only until this returns or fails, so nothing else
  /// can forget to give it up. A program needs the group only once, to connect.
  ///
  /// `account` is the service's own, normally the owner of the socket. What the caller gave stays in
  /// `Launch.given`, for a program that `run` starts later.
  package static func start(
    connectingTo socket: String?, account: UserID? = nil, reached: (Stage) -> Void = { _ in }
  ) throws -> Result<Connection, Error> {
    defer { giveUpGroup() }
    // Linux does this already for a program with a special group, unless its settings say otherwise.
    guard secret_forbid_dumps() == 0 else { throw Failure("Cannot protect this program") }
    clearVariables()
    reached(.started)
    guard let socket else { return .failure(Connection.NotRunning()) }
    return Result {
      let account = try account ?? LinuxService.account(socket)
      guard getegid() != getgid() else {
        // The old program loses its permission first, so this can also be the middle of an update.
        throw Installer.isUnfinished
          ? Failure("secret is being updated, or an update did not finish. \(ServiceCommand.howToFinish)")
          : Denied(sandboxed)
      }
      let connection = try Connection.open(socket, account: account)
      reached(.connected)
      return connection
    }
  }

  private static func clearVariables() {
    var given: [[CChar]] = []
    var next: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>? = environ
    while let line = next?.pointee {
      given.append(Array(UnsafeBufferPointer(start: line, count: strlen(line) + 1)))
      next = next?.advanced(by: 1)
    }
    Launch.given = given
    clearenv()
    for name in kept { if let value = Launch.value(of: name) { setenv(name, value, 1) } }
  }

  /// Ends the program if the group stays, because everything it starts would then have it too.
  private static func giveUpGroup() {
    // Changing the group brings back the system's own setting for debuggers and core dumps.
    guard secret_drop_group() == 0, secret_forbid_dumps() == 0 else {
      fputs("secret: Cannot give up a permission\n", stderr)
      exit(1)
    }
  }
}
