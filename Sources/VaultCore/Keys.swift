#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
import Foundation

/// Public halves of a user's two Secure Enclave keys, plus the encrypted handles needed to use
/// them. Only this Mac's Secure Enclave can use a handle. On other systems, the first one belongs to a
/// security key or Windows Hello, and its handle is the credential's ID.
package struct UserKeys: Codable, Equatable {
  package let signing: Data
  package let signingHandle: Data
  /// Nil for Touch ID, and left out of files and messages then.
  package let signingKind: SecurityKey.Kind?
  /// True if the fingerprint reader of this computer can approve too, and left out otherwise.
  package let finger: Bool?
  package let unlocking: Data
  package let unlockingHandle: Data

  package init(
    signing: Data, signingHandle: Data, signingKind: SecurityKey.Kind? = nil, finger: Bool? = nil,
    unlocking: Data, unlockingHandle: Data
  ) {
    self.signing = signing
    self.signingHandle = signingHandle
    self.signingKind = signingKind
    self.finger = finger
    self.unlocking = unlocking
    self.unlockingHandle = unlockingHandle
  }
}

/// Derives the key that encrypts one entry, or the index key. `lock` is the public half of a key made
/// only for that.
package enum Lock {
  /// Gives each kind a different key, so that one can never be used as the other.
  package enum Purpose: String {
    case entry = "local.secret.entry.v1"
    case index = "local.secret.index.v1"
  }

  package static func key(
    _ recipient: P256.KeyAgreement.PublicKey, lock: Data, for purpose: Purpose = .entry,
    agree: (P256.KeyAgreement.PublicKey) throws -> SharedSecret
  ) throws -> Data {
    let shared = try agree(P256.KeyAgreement.PublicKey(x963Representation: lock))
    return shared.hkdfDerivedSymmetricKey(
      using: SHA256.self, salt: lock + recipient.x963Representation,
      sharedInfo: Data(purpose.rawValue.utf8), outputByteCount: 32
    ).withUnsafeBytes { Data($0) }
  }
}

/// An encrypted value. Its details are readable, but cannot change without being noticed.
package struct StoredEntry: Codable, Equatable {
  package struct Details: Codable, Equatable {
    package let uid: UserID
    package var name: String
    package var description: String
    package var rule: String
    /// Only for a password. Left out of the file if there is none, as in v0.6.0.
    package var username: String?
    /// Only for a password. New in v0.9.0. v0.8 refuses an entry that has them, and v0.7.0 ignores them.
    package var sites: Sites?
    /// Whole milliseconds since 1970.
    package let created: Int
    package var modified: Int
    /// New after every change.
    package var revision: UUID
    /// New in v0.8.0. v0.7.0 ignores these, so it can still read the entry. An entry without them
    /// needs an approval every time.
    package var kind: Kind?
    package var mode: Mode?
    package var minutes: Int?
    package var programs: [Program]?

    package init(
      uid: UserID, name: String, description: String, rule: String, username: String? = nil, created: Int,
      modified: Int, revision: UUID, kind: Kind? = nil, limits: Limits? = nil
    ) {
      self.uid = uid
      self.name = name
      self.description = description
      self.rule = rule
      self.username = username
      self.created = created
      self.modified = modified
      self.revision = revision
      self.kind = kind
      mode = limits?.mode
      minutes = limits?.minutes
      programs = limits?.programs
    }

    package static func now() -> Int { Int(Date().timeIntervalSince1970 * 1000) }
  }
  package let version: Int
  /// Kept as the original bytes, so a later macOS that writes JSON differently can still verify it.
  package let details: Data
  package let lock: Data
  package let box: Data

  package init(_ value: String, details: Details, for recipient: Data) throws {
    let recipient = try P256.KeyAgreement.PublicKey(x963Representation: recipient)
    let once = P256.KeyAgreement.PrivateKey()
    version = 1
    lock = once.publicKey.x963Representation
    self.details = try JSONEncoder().encode(details)
    let key = try Lock.key(recipient, lock: lock) { _ in
      try once.sharedSecretFromKeyAgreement(with: recipient)
    }
    guard
      let box = try AES.GCM.seal(
        Data(value.utf8), using: SymmetricKey(data: key), authenticating: self.details
      ).combined
    else { throw Failure("Cannot encrypt the entry") }
    self.box = box
  }

  /// Fails unless the value and every detail are exactly as saved.
  package func open(with key: Data) throws -> String {
    guard key.count == 32, let box = try? AES.GCM.SealedBox(combined: box),
      let data = try? AES.GCM.open(
        box, using: SymmetricKey(data: key), authenticating: details),
      let value = String(data: data, encoding: .utf8)
    else { throw Failure("The entry is damaged") }
    return value
  }
}
