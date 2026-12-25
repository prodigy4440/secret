import Foundation
import VaultCore
import WindowsCalls

/// The connection of a command to the service. Passes on one message at a time.
final class PipeConnection {
  private let pipe: Pipe
  /// After a missing answer, the next one could belong to the wrong message.
  private var isBroken = false

  init(_ pipe: Pipe) { self.pipe = pipe }

  /// The service brings no question to the screen for a message that starts like this.
  static let quiet: UInt8 = 0

  func exchange(_ message: Data, seconds: TimeInterval) throws -> Data {
    guard !isBroken else { throw Unanswered() }
    do {
      try pipe.send(message, seconds: seconds)
      // An answer can be larger than a request, because it can hold a website's reply.
      return try pipe.receive(limit: 4 * Wire.limit, seconds: seconds)
    } catch {
      isBroken = true
      throw error
    }
  }
}

extension ServiceClient {
  /// The service may ask the user before it answers, so this waits longer than any question. Only tests,
  /// which connect within one account, use another name and owner.
  package static func installed(
    name: String? = nil, owner: String = ServiceAccount.sid, seconds: TimeInterval = 300
  ) throws -> ServiceClient {
    let pipe: Pipe
    do { pipe = try Pipe.connect(name ?? Pipe.name, owner: owner, seconds: min(seconds, 30)) } catch let error
      as Pipe.Broken
    {
      switch Int(error.code) {
      case win_missing: throw Failure("The secret service is not running")
      case win_wrong_owner, win_denied:
        throw Failure("Another program answers instead of the secret service. Nothing was sent to it")
      default: throw Unanswered()
      }
    }
    let connection = PipeConnection(pipe)
    final class Later { weak var client: ServiceClient? }
    let later = Later()
    let client = ServiceClient(
      clock: Service.clock,
      // The service does both itself, because this program could be controlled by another one.
      openVault: { _ in throw Failure(ChipKeys.failed) },
      askPassphrase: { _ in throw Denied(ServiceClient.noDesktop) },
      exchange: { message, seconds in
        // Tab completion, and what a command adds at its end, must not bring up the screen.
        let mayAsk = seconds >= Platform.longEnough && later.client?.asks ?? true
        return try connection.exchange(
          mayAsk ? message : Data([PipeConnection.quiet]) + message,
          seconds: mayAsk ? Platform.patience(seconds) : seconds)
      })
    later.client = client
    client.seconds = seconds
    return client
  }
}
