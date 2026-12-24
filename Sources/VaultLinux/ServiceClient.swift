import Foundation
import VaultCore
import VaultUnix

/// The one connection of this program. It cannot open another one, because it has given up the special
/// group by then. So every `ServiceClient` uses this one, one after the other.
package final class ServiceLink: @unchecked Sendable {
  private let connection: Connection
  private let lock = NSLock()
  private var isBroken = false

  package init(_ connection: Connection) { self.connection = connection }

  func exchange(_ message: Data, seconds: TimeInterval) throws -> ServiceMessage {
    try lock.withLock {
      guard !isBroken else { throw Unanswered() }
      do {
        try connection.send(message, seconds: seconds)
        let reply = try connection.receive(limit: 4 * Wire.limit, start: seconds, seconds: seconds)
        return try Wire.decode(ServiceMessage.self, from: reply)
      } catch {
        // A late answer must not be taken for the next one.
        end()
        if error is Connection.Closed, let problem = ServiceKey.problem() { throw Failure(problem) }
        throw Unanswered()
      }
    }
  }

  /// Ends everything that was approved on this connection, as closing it would. An empty message says so,
  /// and gets no answer.
  func startOver() {
    lock.withLock {
      guard !isBroken else { return }
      do { try connection.send(Data(), seconds: 5) } catch { end() }
    }
  }

  private func end() {
    isBroken = true
    connection.shut()
  }
}

/// What a command uses of the connection. When nobody needs it any more, its approvals end.
package final class ServiceClient: ServiceAsking {
  private let link: ServiceLink
  /// Whether the user may be asked for something. Not for tab completion, which nobody would expect to ask.
  package var asks = true
  /// Tells the user about something that did not stop the request.
  package var warn: (String) -> Void = {
    try? FileHandle.standardError.write(contentsOf: Data("secret: \($0)\n".utf8))
  }
  /// Tab completion must not make the user wait.
  package var seconds: TimeInterval = 30

  package init(_ link: ServiceLink) { self.link = link }
  deinit { link.startOver() }

  /// The service opens a vault itself if the computer has a key for it.
  package func send(_ message: ClientMessage) throws -> ServiceMessage {
    let reply = try exchange(message)
    if case .locked = reply { throw asks ? Platform.cannotAsk : Failure("The vault is locked") }
    return reply
  }

  /// Sends one message and waits for its answer.
  package func exchange(_ message: ClientMessage) throws -> ServiceMessage {
    try link.exchange(Wire.encode(message), seconds: seconds)
  }
}
