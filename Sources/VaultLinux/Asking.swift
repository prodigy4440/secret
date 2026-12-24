import Foundation
import VaultCore

// How the commands ask the user. The part for a Mac has the same names.

extension Platform {
  /// Only for texts. What the service can use is its own business.
  package static let hasChip = false
  /// Whether the fingerprint reader could approve something here and now.
  package static var hasBiometrics: Bool {
    isAtComputer && FileManager.default.fileExists(atPath: "/usr/bin/fprintd-verify")
  }
  private static var isAtComputer: Bool { LinuxComputer(hasChip: false).isAtComputer(getuid()) }

  static var approver: Approver {
    var approver = Approver(isAtComputer: { isAtComputer })
    approver.terminal = Approver.terminal(for: Array(CommandLine.arguments.dropFirst()))
    return approver
  }
  /// Whether a request of an agent waits until the user runs `secret approve`. The server of an agent has no
  /// terminal of its own.
  package static let agentsWait = true
  package static func approveForAgent() throws {
    guard let client = try connect(seconds: 30) else { throw Connection.NotRunning() }
    try AgentApproval(client: client, approver: approver).run()
  }

  package static func prove(
    _ challenge: Challenge, request: Data, seconds: TimeInterval = 60, cancellation: Cancellation? = nil
  ) throws -> Proof {
    try approver.prove(challenge, request: request, seconds: seconds, cancellation: cancellation)
  }

  /// The service opens every credential itself, and this program never gets a key.
  package static func unlock(_ lock: Data, handle: Data) throws -> Data { Data() }

  package static func review(_ text: String) throws { try approver.review(text) }
}
