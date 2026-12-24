import Foundation
import VaultCore

// What Linux cannot do yet. Every name that the commands need is here, and refuses.

extension Platform {
  static let cannotAsk = Failure("secret cannot ask you to approve something on Linux yet")
  private static let cannotCheck = "secret cannot check other programs on Linux yet"

  // These two are only for texts so far.
  package static let hasChip = false
  package static let hasBiometrics = false

  package static func prove(
    _ challenge: Challenge, request: Data, seconds: TimeInterval = 60, cancellation: Cancellation? = nil
  ) throws -> Proof { throw cannotAsk }
  /// A client never gets such a key here. The service will have to use its own.
  package static func unlock(_ lock: Data, handle: Data) throws -> Data { throw cannotAsk }
  package static func review(_ text: String) throws { throw cannotAsk }
  package static func agent(_ process: Int32) throws -> Client { throw Denied(cannotCheck) }
  fileprivate static func checkProgram() throws { throw Failure(cannotCheck) }
}

package struct ProgramCheck {
  package let program: Program
  package init(_ command: String) throws { throw Failure("secret cannot check other programs on Linux yet") }
  package func repeatCheck() throws { try Platform.checkProgram() }
}

extension Client {
  package func verifyExecutable(_ url: URL) throws { try Platform.checkProgram() }
}

extension Web {
  package static let unavailable = Web(
    fetch: { _, _, _ in throw Failure("secret cannot send requests on Linux yet") },
    send: { _, _, _, _ in .notSent })
}

package func copyValue(_ value: String, seconds: UInt32 = 30) throws {
  throw Failure("secret cannot use the clipboard on Linux yet")
}
