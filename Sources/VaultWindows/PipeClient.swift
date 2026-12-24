import Foundation
import VaultCore
import WindowsCalls

/// The service may or may not have acted on the message.
package struct Unanswered: Error, CustomStringConvertible {
  package let description = "The secret service did not answer. Run secret service status"
}

/// The connection of a command to the service. Sends one message at a time.
package final class PipeClient {
  private let pipe: Pipe
  private let seconds: TimeInterval
  /// After a missing answer, the next one could belong to the wrong message.
  private var isBroken = false

  /// Only tests, which connect within one account, use another name and owner.
  package init(name: String? = nil, owner: String = ServiceAccount.sid, seconds: TimeInterval = 30) throws {
    self.seconds = seconds
    do { pipe = try Pipe.connect(name ?? Pipe.name, owner: owner, seconds: seconds) } catch let error
      as Pipe.Broken
    {
      switch Int(error.code) {
      case win_missing: throw Failure("The secret service is not running")
      case win_wrong_owner, win_denied:
        throw Failure("Another program answers instead of the secret service. Nothing was sent to it")
      default: throw Unanswered()
      }
    }
  }

  package func send(_ message: ClientMessage) throws -> ServiceMessage {
    let data = try Wire.encode(message)
    guard !isBroken else { throw Unanswered() }
    do {
      try pipe.send(data, seconds: seconds)
      // An answer can be larger than a request, because it can hold a website's reply.
      let reply = try pipe.receive(limit: 4 * Wire.limit, seconds: seconds)
      return try Wire.decode(ServiceMessage.self, from: reply)
    } catch {
      isBroken = true
      throw Unanswered()
    }
  }
}
