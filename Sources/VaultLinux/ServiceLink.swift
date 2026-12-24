import Foundation
import VaultCore

/// The one connection of this program. It cannot open another one, because it has given up the special
/// group by then. So every `ServiceClient` uses this one, one after the other.
package final class ServiceLink: @unchecked Sendable {
  private let connection: Connection
  private let lock = NSLock()
  private var isBroken = false

  package init(_ connection: Connection) { self.connection = connection }

  /// When nobody needs a client any more, everything that was approved for it ends, as if it had closed the
  /// connection.
  package func client() -> ServiceClient {
    final class Use {
      let link: ServiceLink
      init(_ link: ServiceLink) { self.link = link }
      deinit { link.startOver() }
    }
    let use = Use(self)
    return ServiceClient(
      clock: Service.clock,
      // The service opens a vault itself if the computer has a key for it.
      openVault: { _ in throw Failure("Only the service has the key of the vault") },
      askPassphrase: { try Platform.approver.askPassphrase($0) },
      exchange: { try use.link.exchange($0, seconds: $1) })
  }

  func exchange(_ message: Data, seconds: TimeInterval) throws -> Data {
    guard getuid() == 0, let user = Self.confirmed(in: message) else {
      return try send(message, seconds: seconds)
    }
    return try Installer.remembering(user) { try send(message, seconds: seconds) }
  }

  /// Whose change an administrator confirms. Every new vault with a passphrase comes from such a message.
  static func confirmed(in message: Data) -> UserID? {
    switch try? Wire.decode(ClientMessage.self, from: message) {
    case .confirm(let user, _), .asUser(_, .confirm(let user, _)): return user
    default: return nil
    }
  }

  private func send(_ message: Data, seconds: TimeInterval) throws -> Data {
    try lock.withLock {
      guard !isBroken else { throw Unanswered() }
      do {
        try connection.send(message, seconds: seconds)
        return try connection.receive(limit: 4 * Wire.limit, start: seconds, seconds: seconds)
      } catch {
        // A late answer must not be taken for the next one.
        end()
        if error is Connection.Closed, let problem = ServiceKey.problem() {
          throw ServiceClient.NotStarted(problem)
        }
        throw Unanswered()
      }
    }
  }

  /// An empty message ends what was approved, and gets no answer.
  private func startOver() {
    lock.withLock {
      guard !isBroken else { return }
      do { try connection.send(Data(), seconds: 5) } catch { end() }
    }
  }

  /// Whether it can never be used again, for example because the service was started again.
  var isLost: Bool { lock.withLock { isBroken || connection.isClosed } }

  private func end() {
    isBroken = true
    connection.shut()
  }
}
