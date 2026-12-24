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

  /// For what an administrator does for a user.
  static func exchange(_ message: Data, seconds: TimeInterval) throws -> Data {
    do { return try link.get().exchange(message, seconds: seconds) } catch let error as Connection.NotRunning
    {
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
      print(
        isEnrolled
          ? "You have \(entries) credentials."
          : "It is not set up for you yet. Run \(Words.enroll), with your name")
    case _ where args.count == 2 && args[0] == "enroll": try enroll(args[1])
    case ["enroll"]: throw Failure("Run \(Words.enroll), with the name of the user to set up")
    case ["check"]:
      guard let client = try Platform.connect(seconds: 30) else { throw Connection.NotRunning() }
      _ = try client.perform(
        .check, prove: { try Platform.prove($0, request: $1, seconds: max(1, $0.expires - Service.clock())) },
        unlock: { _, _ in Data() })
      print("Approving works with isolated credentials.")
    default: throw Failure("On Linux, secret service has only status, check and enroll so far")
    }
  }

  /// The name has to be given. What sudo says about its caller would be the wrong person, if somebody else
  /// uses it.
  private static func enroll(_ name: String) throws {
    guard getuid() == 0 else { throw Failure("Only an administrator can do this. Use sudo") }
    guard let found = getpwnam(name)?.pointee, found.pw_uid != 0 else {
      throw Failure("This computer has no such user, or secret cannot be set up for them")
    }
    try SetupPlace.setUp(found.pw_uid, name: String(cString: found.pw_name))
  }
}
