import Foundation
import VaultCore
import WindowsCalls

/// What a service does between its start and its end.
package protocol ServicePart: AnyObject {
  func start() throws
  func stop()
}

/// The service's program, as Windows starts it.
package enum WindowsService {
  /// The installer makes it, and only the service, the system and administrators may open it.
  package static var data: URL {
    URL(fileURLWithPath: ProcessInfo.processInfo.environment["ProgramData"] ?? "C:\\ProgramData")
      .appendingPathComponent(ServiceAccount.name)
  }

  nonisolated(unsafe) private static var make: (() throws -> any ServicePart)?
  nonisolated(unsafe) private static var part: (any ServicePart)?
  nonisolated(unsafe) private static var account = (name: ServiceAccount.name, sid: ServiceAccount.sid)

  /// For the service and for every other program that holds a value. Comes before everything else.
  package static func protectProcess() throws {
    guard win_protect_process() == 0 else { throw Failure("Windows does not protect this program") }
  }

  /// Windows' log for applications is the only place where an administrator can see it.
  private static func fail(_ code: UInt32, _ error: Error) -> UInt32 {
    // Other errors can carry paths or other details.
    let reason = (error as? Failure)?.description ?? "The service could not start"
    win_log_error(wide(account.name), wide(reason))
    return code
  }

  /// Returns when Windows stops the service. `make` runs only if the service has the right account and no
  /// more rights than it needs. It cannot use keys, which Microsoft warns against while a service starts.
  package static func run(
    name: String = ServiceAccount.name, sid: String = ServiceAccount.sid,
    _ make: @escaping () throws -> any ServicePart
  ) throws {
    try protectProcess()
    // Only the system may open this process. A helper that a website has taken over has the same account, and
    // its low level alone does not keep it from ending this one: Windows counts that as neither reading nor
    // writing. Without the last part, the account could always change this.
    guard win_limit_own_process(wide("D:P(A;;GA;;;SY)(A;;0x100000;;;OW)")) == 0 else {
      throw Failure("Windows does not protect this program")
    }
    account = (name, sid)
    self.make = make
    let error = win_service_run(
      wide(name),
      {
        // Windows' own errors, which an administrator sees when the service does not start: access denied,
        // the service failed, and all pipes are busy.
        do { try ServiceAccount.check(WindowsService.account.sid) } catch {
          return WindowsService.fail(5, error)
        }
        do { WindowsService.part = try WindowsService.make!() } catch {
          return WindowsService.fail(1064, error)
        }
        do { try WindowsService.part!.start() } catch { return WindowsService.fail(231, error) }
        return 0
      }, { WindowsService.part?.stop() })
    guard error == 0 else { throw Failure("Only Windows starts the service") }
  }
}
