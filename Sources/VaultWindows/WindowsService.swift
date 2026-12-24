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

  /// For the service and for every other program that holds a value. Comes before everything else.
  package static func protectProcess() throws {
    guard win_protect_process() == 0 else { throw Failure("Windows does not protect this program") }
  }

  /// Windows' log for applications is the only place where an administrator can see it.
  private static func fail(_ code: UInt32, _ error: Error) -> UInt32 {
    // Other errors can carry paths or other details.
    let reason = (error as? Failure)?.description ?? "The service could not start"
    win_log_error(wide(ServiceAccount.name), wide(reason))
    return code
  }

  /// Returns when Windows stops the service. `make` runs only if the service has the right account and no
  /// more rights than it needs. It cannot use keys, which Microsoft warns against while a service starts.
  package static func run(_ make: @escaping () throws -> PipeHost) throws {
    try protectProcess()
    self.make = make
    let error = win_service_run(
      wide(ServiceAccount.name),
      {
        // Windows' own errors, which an administrator sees when the service does not start: access denied,
        // the service failed, and all pipes are busy.
        do { try ServiceAccount.check() } catch { return WindowsService.fail(5, error) }
        do { WindowsService.host = try WindowsService.make!() } catch {
          return WindowsService.fail(1064, error)
        }
        do { try WindowsService.host!.start() } catch { return WindowsService.fail(231, error) }
        return 0
      }, { WindowsService.host?.stop() })
    guard error == 0 else { throw Failure("Only Windows starts the service") }
  }
}
