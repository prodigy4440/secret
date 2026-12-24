import Foundation
import VaultCore
import WindowsCalls

/// The connection of a command to the service. Passes on one message at a time.
private final class PipeConnection {
  private let pipe: Pipe
  /// After a missing answer, the next one could belong to the wrong message.
  private var isBroken = false

  init(_ pipe: Pipe) { self.pipe = pipe }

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
    let client = ServiceClient(
      clock: Service.clock,
      // The service does both itself, because this program could be controlled by another one.
      openVault: { _ in throw Failure(ChipKeys.failed) },
      askPassphrase: { _ in throw Denied(ServiceClient.noDesktop) },
      exchange: { try connection.exchange($0, seconds: Platform.patience($1)) })
    client.seconds = seconds
    client.asks = false
    return client
  }
}
