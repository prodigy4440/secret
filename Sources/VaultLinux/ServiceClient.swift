import Foundation
import VaultCore

/// The service may or may not have acted on the message.
package struct Unanswered: Error, CustomStringConvertible {
  package let description = "The secret service did not answer. Run secret service status"
}

/// The client's side of one connection.
package final class ServiceClient {
  private let connection: Connection
  private let lock = NSLock()
  private var isBroken = false
  /// Tab completion must not make the user wait.
  package var seconds: TimeInterval = 30

  init(_ connection: Connection) { self.connection = connection }

  /// Connects to the installed service. The program has given up its special group afterwards, so this
  /// works only once, and has to come before it starts another program.
  package static func installed(_ path: String = LinuxService.socket) throws -> ServiceClient {
    do {
      return ServiceClient(try Program.connect(to: path, account: LinuxService.account(path)))
    } catch let error as Connection.NotRunning {
      throw Failure(ServiceKey.problem() ?? error.description)
    }
  }

  /// Sends one message and waits for its answer.
  package func exchange(_ message: ClientMessage) throws -> ServiceMessage {
    let data = try Wire.encode(message)
    return try lock.withLock {
      guard !isBroken else { throw Unanswered() }
      do {
        try connection.send(data, seconds: seconds)
        let reply = try connection.receive(limit: 4 * Wire.limit, start: seconds, seconds: seconds)
        return try Wire.decode(ServiceMessage.self, from: reply)
      } catch {
        // A late answer must not be taken for the next one.
        isBroken = true
        connection.shut()
        if error is Connection.Closed, let problem = ServiceKey.problem() { throw Failure(problem) }
        throw Unanswered()
      }
    }
  }
}
