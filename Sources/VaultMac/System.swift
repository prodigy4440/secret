import Foundation
import LocalAuthentication
import Security
import VaultCore
@_exported import VaultUnix

// What the commands need from a Mac, besides `Store`, `ServiceClient`, `ServiceCommand`, `ProgramCheck` and
// `copyValue`. Each system has a part with these names.

extension Platform {
  /// macOS checks who calls the service by itself, so there is nothing to do.
  /// Only Linux needs this, where a program can connect only once.
  package static let needsAnotherStart = false
  package static func startAgain(_ arguments: [String], state: Data) {}
  package static func state(in file: String) -> Data? { nil }

  package static func prepare() throws {}

  /// Whether a fingerprint can approve something now. Unlike `hasTouchID`, it says nothing about keys.
  package static var hasBiometrics: Bool {
    LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
  }

  /// Touch ID and the passphrase have windows that no agent can answer.
  package static let agentsWait = false
  package static func approveForAgent() throws { throw Failure("Touch ID asks by itself on a Mac") }

  /// Shows the service's text to the user, and returns what proves their approval to the service.
  package static func prove(
    _ challenge: Challenge, request: Data, seconds: TimeInterval = 60, cancellation: Cancellation? = nil
  ) throws -> Proof {
    try EnclaveKeys.prove(
      challenge, request: request, uid: getuid(), seconds: seconds, cancellation: cancellation)
  }

  /// Opens a lock of the vault with this Mac's chip. Needs no approval.
  package static func unlock(_ lock: Data, handle: Data) throws -> Data {
    try EnclaveKeys.unlock(lock, handle: handle)
  }

  /// Keeps the main thread available while a command runs on another one, which ends the program.
  /// Closing the review window stops the main run loop, so it is started again.
  package static func waitForCommand() -> Never {
    while true { CFRunLoopRun() }
  }
}

/// The attributes of a login entry, without the Keychain's own names for them.
extension Store {
  package enum Change {
    case description(String)
    case rule(String)
    case name(String)
  }

  package func change(_ name: String, _ change: Change) throws {
    switch change {
    case .description(let text): try update(name, [kSecAttrComment as String: text])
    case .rule(let rule): try update(name, [kSecAttrGeneric as String: Data(rule.utf8)])
    case .name(let new): try update(name, [kSecAttrAccount as String: new])
    }
  }

  /// For `secret broker`, with the token that was just read.
  package func fetch(_ url: URL, token: String) async throws -> Web.Reply {
    try await Broker().fetch(url, token: token)
  }

  package func details(_ name: String) throws -> (description: String, modified: Date?) {
    let attributes = try attributes(name)
    return (
      attributes[kSecAttrComment as String] as? String ?? "",
      attributes[kSecAttrModificationDate as String] as? Date
    )
  }
}
