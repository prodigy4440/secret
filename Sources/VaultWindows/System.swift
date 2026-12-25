import Foundation
import VaultCore

// What the commands need from Windows. The parts for a Mac and for Linux have the same names.

package enum Platform {
  package static let sealing = true
  /// The service asks by itself, so nothing waits for `secret approve`.
  package static let agentsWait = false
  /// Windows Hello is not used.
  package static let hasBiometrics = false

  /// Only for texts. What the service can use is its own business.
  package static var hasChip: Bool { ChipKeys().isAvailable }

  /// Comes before anything else, because values are in this program's memory later.
  /// Does not return in the programs that the service consists of.
  package static func prepare() throws {
    try WindowsService.protectProcess()
    try ServiceProgram.run(Array(CommandLine.arguments.dropFirst()))
  }

  /// Fails without the service, because credentials are nowhere else.
  package static func connect(seconds: TimeInterval) throws -> ServiceClient? {
    let client = try ServiceClient.installed(seconds: seconds)
    client.seconds = seconds
    return client
  }

  /// How long to wait for an answer. The service asks the user before it answers, so a command that has time
  /// for a question waits longer than any question.
  static func patience(_ seconds: TimeInterval) -> TimeInterval { seconds < 30 ? seconds : max(seconds, 300) }

  private static let notHere = Failure(
    "secret asks for your approval on its own separate screen, and never in a terminal")

  /// Another program could control this one, so the service refuses every approval that comes from here.
  package static func prove(
    _ challenge: Challenge, request: Data, seconds: TimeInterval = 60, cancellation: Cancellation? = nil
  ) throws -> Proof { throw notHere }
  package static func approveForAgent() throws { throw notHere }

  /// The service opens every credential itself, and this program never gets a key.
  package static func unlock(_ lock: Data, handle: Data) throws -> Data { Data() }

  // Agents come next. The service will ask about them on its own screen too. Until then, both fail, so no
  // agent gets anything.
  private static let noAgents = Failure("Agents cannot use secret on Windows yet")
  package static func review(_ text: String) throws { throw noAgents }
  package static func agent(_ process: Int32) throws -> Client { throw noAgents }

  // A connection to the service can always be made again, so no program has to take the place of this one.
  package static let needsAnotherStart = false
  package static func startAgain(_ arguments: [String], state: Data) {}
  package static func state(in file: String) -> Data? { nil }

  /// The commands run on other threads, and end the program themselves.
  package static func waitForCommand() -> Never { while true { Thread.sleep(forTimeInterval: 3600) } }
}

extension Client {
  package func verifyExecutable(_ url: URL) throws { throw Denied("found, but not verified") }
}

/// Which program a command starts. The service cannot limit a credential to programs of Windows yet, so
/// nothing gets a credential that has such a limit.
package struct ProgramCheck {
  package let program: Program
  package init(_ command: String) throws {
    throw Failure("Limiting a credential to certain programs isn't available on Windows yet")
  }
  package func repeatCheck() throws {}
}

/// Windows has no keyring that programs of a desktop share, as Linux does.
package struct Keyring {
  package init() throws {
    throw Failure(
      "Exporting to a desktop keyring isn't available on Windows. Use secret backup FILE instead")
  }
  package func save(_ entry: BackupEntry) throws {}
}
