import Foundation
import VaultCore
@_exported import VaultUnix

// Stands in until Linux has its own service. It has every name that the commands need, and refuses.

private let unavailable = Failure("secret cannot keep credentials on Linux yet")

package enum Platform {
  package static let sealing = true
  package static let hasChip = false
  package static let hasBiometrics = false
  package static func connect(seconds: TimeInterval) throws -> ServiceClient? { throw unavailable }
  package static func prove(
    _ challenge: Challenge, request: Data, seconds: TimeInterval = 60, cancellation: Cancellation? = nil
  ) throws -> Proof { throw unavailable }
  package static func unlock(_ lock: Data, handle: Data) throws -> Data { throw unavailable }
  package static func review(_ text: String) throws { throw unavailable }
  package static func agent(_ process: Int32) throws -> Client { throw Denied(unavailable.description) }
  /// Not `dispatchMain`, which ends the main thread. Hidden input is read there.
  package static func waitForCommand() -> Never {
    while true { RunLoop.main.run(mode: .default, before: .distantFuture) }
  }
}

package final class ServiceClient {
  package var seconds: TimeInterval = 30
  package var asks = true
  package func send(_ message: ClientMessage) throws -> ServiceMessage { throw unavailable }
  package func perform(
    _ request: ServiceRequest, prove: (Challenge, Data) throws -> Proof,
    unlock: (_ lock: Data, _ handle: Data) throws -> Data
  ) throws -> ServiceMessage { throw unavailable }
}

package enum ServiceCommand {
  package static func run(
    _ args: [String], setUpVault: @escaping () throws -> Void, offerImport: @escaping () throws -> Void
  ) throws { throw unavailable }
}

package struct ProgramCheck {
  package let program: Program
  package init(_ command: String) throws { throw unavailable }
  package func repeatCheck() throws {}
}

extension Client {
  package func verifyExecutable(_ url: URL) throws { throw unavailable }
}

extension Service {
  /// Keeps counting during sleep.
  package static func clock() -> TimeInterval {
    var now = timespec()
    clock_gettime(CLOCK_BOOTTIME, &now)
    return TimeInterval(now.tv_sec) + TimeInterval(now.tv_nsec) / 1e9
  }
}

package func copyValue(_ value: String, seconds: UInt32 = 30) throws { throw unavailable }
