import Foundation
import VaultCore
@_exported import VaultUnix

// What the commands need from Linux. The part for a Mac has the same names.

package enum Platform {
  package static let sealing = true
  /// The one connection, or why there is none.
  private static var link: Result<ServiceLink, Error> = .failure(Connection.NotRunning())

  /// Has to come before anything else. Connects at once, whatever the command is, so that the special
  /// group is gone before the first file is opened and long before another program starts.
  package static func prepare() throws {
    let arguments = Array(CommandLine.arguments.dropFirst())
    // These two never come back. They stay on the main thread, because Swift has as many threads for
    // asynchronous work as there are processors, and waiting on the only one would stop everything.
    if [["service", "run"], ["service", "web"]].contains(arguments) {
      _ = try ThisProgram.start(connectingTo: nil)
      // The real requests go here.
      if arguments[1] == "web" { try WebHelper.serve(web: .direct) }
      try LinuxService.serve(web: .helper())
    }
    link = try ThisProgram.start(connectingTo: LinuxService.socket).map(ServiceLink.init)
  }

  /// Fails without the service, because credentials are nowhere else.
  package static func connect(seconds: TimeInterval) throws -> ServiceClient? {
    do {
      let client = try link.get().client()
      client.seconds = seconds
      client.asks = seconds >= 30
      return client
    } catch let error as Connection.NotRunning {
      throw Failure(ServiceKey.problem() ?? error.description)
    }
  }

  /// Not `dispatchMain`, which ends the main thread. Hidden input is read there.
  package static func waitForCommand() -> Never {
    while true { _ = RunLoop.main.run(mode: .default, before: .distantFuture) }
  }
}

/// `secret service ...`
package enum ServiceCommand {
  package static func run(
    _ args: [String], setUpVault: @escaping () throws -> Void, offerImport: @escaping () throws -> Void
  ) throws {
    switch args {
    case ["status"]:
      guard
        case .status(let version, let isEnrolled, let entries)? = try Platform.connect(seconds: 10)?
          .send(.status)
      else { throw Failure("Unexpected answer from the service") }
      print("The service is running, version \(version).")
      print(isEnrolled ? "You have \(entries) credentials." : "It is not set up for you yet.")
    default: throw Failure("On Linux, only secret service status works yet")
    }
  }
}
