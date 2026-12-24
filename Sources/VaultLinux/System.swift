import Foundation
import LinuxCalls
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

  /// Whether this program could reach the service again after another start.
  package static var needsAnotherStart: Bool {
    switch link {
    case .success(let link): guard link.isLost else { return false }
    // Perhaps there was no service yet, or it was being updated.
    case .failure: break
    }
    // Not in the sandbox of an agent, where every start would be without the special group.
    var info = stat()
    return secret_cannot_gain() == 0 && stat(Installer.program, &info) == 0 && info.st_mode & S_ISGID != 0
  }

  /// A connection needs the special group, and this program gave it up for ever. So the installed program
  /// takes its place in the same process, gets the group from the kernel like after every other start, and
  /// gives it up again before it reads `state`. The client notices nothing. Returns only if that failed.
  package static func startAgain(_ arguments: [String], state: Data) {
    let file = secret_memory_file()
    guard file >= 0 else { return }
    defer { close(file) }
    let handle = FileHandle(fileDescriptor: file, closeOnDealloc: false)
    guard (try? handle.write(contentsOf: state)) != nil, lseek(file, 0, SEEK_SET) == 0 else { return }
    Launch.startAgain(Installer.program, ["secret"] + arguments + ["\(file)"])
  }

  /// What `startAgain` left for this start. Any program of the user can write this too.
  package static func state(in file: String) -> Data? {
    guard let file = Int32(file), file > 2 else { return nil }
    return try? FileHandle(fileDescriptor: file, closeOnDealloc: true).read(upToCount: 64 << 20)
  }

  /// Not `dispatchMain`, which ends the main thread. Hidden input is read there.
  package static func waitForCommand() -> Never {
    while true { _ = RunLoop.main.run(mode: .default, before: .distantFuture) }
  }
}
