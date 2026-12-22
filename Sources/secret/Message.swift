import CryptoKit
import Foundation

/// What a client may ask the service to do. The user ID is never part of a message.
enum ServiceRequest: Codable, Equatable {
  enum Purpose: Codable, Equatable {
    case show, copy
    /// To the login Keychain. Afterwards `finishMove` may delete these entries.
    case move
    case run(program: String)
  }
  /// One page, starting after this name. Empty for the first page.
  case list(after: String)
  case add(name: String, value: String, description: String, rule: String)
  case read(names: [String], purpose: Purpose)
  case delete(name: String)
  case deleteDamaged(id: String)
  case rename(name: String, to: String)
  case describe(name: String, text: String)
  case rotate(name: String, value: String)
  case protect(name: String, rule: String)
  /// Removes one entry that an approved move has just released on this connection.
  case finishMove(name: String)
  /// The next two let the client prove that an entry it has just added can be opened again.
  case reopen(name: String)
  case verify(name: String, value: String, key: Data)
  /// Whether an entry holds this value. Never says what it holds.
  case compare(name: String, value: String)
  /// Changes nothing. Setup uses it to prove that approvals work.
  case check
}

enum ClientMessage: Codable, Equatable {
  case request(ServiceRequest)
  case proof(Proof)
  case cancel
  case status
}

enum ServiceMessage: Codable, Equatable {
  case challenge(Challenge)
  case entries([IsolatedEntry], damaged: [DamagedEntry], more: Bool)
  case values([String])
  case lock(Data, unlockingHandle: Data)
  case status(version: String, enrolled: Bool, entries: Int)
  case done
  case failed(String, denied: Bool)
}

struct IsolatedEntry: Codable, Equatable {
  let name: String
  let description: String
  let rule: String
  /// Whole milliseconds since 1970.
  let modified: Int
}

/// An entry that cannot be read. Its name is known only if that part of the file survived.
struct DamagedEntry: Codable, Equatable {
  let id: String
  let name: String?
}

/// Asks the client to show `text`, sign it, and recover the key for each listed entry.
struct Challenge: Codable, Equatable {
  let id: UUID
  let text: String
  let nonce: Data
  /// Seconds on this Mac's continuous clock.
  let expires: TimeInterval
  let signingHandle: Data
  let unlockingHandle: Data
  /// One public key for each entry to unlock.
  let locks: [Data]
}

struct Proof: Codable, Equatable {
  let id: UUID
  let signature: Data
  /// The key for each entry, in the order of `locks`.
  let keys: [Data]
}

/// Versioned JSON with exactly one accepted spelling. Anything that would not be written the same
/// way again is refused, which covers unknown fields, repeated fields and newer versions.
enum Wire {
  static let limit = 1_048_576
  private struct Envelope<Body: Codable>: Codable {
    let version: Int
    let body: Body
  }

  static func encode<Body: Codable>(_ body: Body) throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    let data = try encoder.encode(Envelope(version: 1, body: body))
    guard data.count <= limit else { throw Failure("Message is too large") }
    return data
  }

  static func decode<Body: Codable>(_ type: Body.Type, from data: Data) throws -> Body {
    guard data.count <= limit,
      let envelope = try? JSONDecoder().decode(Envelope<Body>.self, from: data),
      envelope.version == 1, let again = try? encode(envelope.body), again == data
    else { throw Failure("Unsupported message") }
    return envelope.body
  }
}
