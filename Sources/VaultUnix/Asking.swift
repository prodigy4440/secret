import Foundation
import VaultCore

/// The client's side of a connection to the service, whatever carries its messages.
package protocol ServiceAsking {
  /// Tells the user about something that did not stop the request.
  var warn: (String) -> Void { get }
  /// Opens the vault first if the service asks for it.
  func send(_ message: ClientMessage) throws -> ServiceMessage
}

extension ServiceAsking {
  package typealias Prove = (Challenge, Data) throws -> Proof
  package typealias Unlock = (_ lock: Data, _ handle: Data) throws -> Data

  /// Sends a request and, if the service asks, the user's approval of it.
  package func perform(
    _ request: ServiceRequest, prove: Prove, unlock: Unlock
  ) throws -> ServiceMessage {
    let message = ClientMessage.request(request)
    var reply = try send(message)
    if case .challenge = reply {
      // A wrong passphrase brings the same question again.
      while case .challenge(let challenge) = reply {
        let proof: Proof
        do { proof = try prove(challenge, Wire.encode(message)) } catch {
          _ = try? send(.cancel)
          throw error
        }
        reply = try send(.proof(proof))
      }
    } else if case .unlock(let id, let locks, let handle) = reply {
      let keys: [Data]
      do { keys = try locks.map { try unlock($0, handle) } } catch {
        _ = try? send(.cancel)
        throw error
      }
      reply = try send(.unlocked(id: id, keys: keys))
    }
    if case .warning(let text, let rest) = reply {
      warn(text)
      reply = rest
    }
    if case .failed(let text, let denied) = reply {
      if denied { throw Denied(text) }
      throw Failure(text)
    }
    return reply
  }
}
