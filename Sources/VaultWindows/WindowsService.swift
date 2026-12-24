import Foundation
import VaultCore
import WindowsCalls

/// The service's program, as Windows starts it.
package enum WindowsService {
  /// The installer makes it, and only the service, the system and administrators may open it.
  package static var data: URL {
    URL(fileURLWithPath: ProcessInfo.processInfo.environment["ProgramData"] ?? "C:\\ProgramData")
      .appendingPathComponent(ServiceAccount.name)
  }

  nonisolated(unsafe) private static var make: (() throws -> PipeHost)?
  nonisolated(unsafe) private static var host: PipeHost?

  /// Returns when Windows stops the service. `make` runs only if the service has the right account and no
  /// more rights than it needs.
  package static func run(_ make: @escaping () throws -> PipeHost) throws {
    self.make = make
    let error = win_service_run(
      wide(ServiceAccount.name),
      {
        // Windows' own errors, which an administrator sees when the service does not start: access denied,
        // the service failed, and all pipes are busy.
        guard (try? ServiceAccount.check()) != nil else { return 5 }
        guard let host = try? WindowsService.make!() else { return 1064 }
        guard (try? host.start()) != nil else { return 231 }
        WindowsService.host = host
        return 0
      }, { WindowsService.host?.stop() })
    guard error == 0 else { throw Failure("Only Windows starts the service") }
  }
}
