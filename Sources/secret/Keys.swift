import CryptoKit
import Foundation

/// Public halves of a user's two Secure Enclave keys, plus the encrypted handles needed to use
/// them. Only this Mac's Secure Enclave can use a handle.
struct UserKeys: Codable, Equatable {
  let signing: Data
  let signingHandle: Data
  let unlocking: Data
  let unlockingHandle: Data
}

/// Derives the key that encrypts one entry. `lock` is the public half of a key made for that entry.
enum Lock {
  static func key(
    _ recipient: P256.KeyAgreement.PublicKey, lock: Data,
    agree: (P256.KeyAgreement.PublicKey) throws -> SharedSecret
  ) throws -> Data {
    let shared = try agree(P256.KeyAgreement.PublicKey(x963Representation: lock))
    return shared.hkdfDerivedSymmetricKey(
      using: SHA256.self, salt: lock + recipient.x963Representation,
      sharedInfo: Data("local.secret.entry.v1".utf8), outputByteCount: 32
    ).withUnsafeBytes { Data($0) }
  }
}

/// An encrypted value. Its details are readable, but cannot change without being noticed.
struct StoredEntry: Codable, Equatable {
  struct Details: Codable, Equatable {
    let uid: uid_t
    var name: String
    var description: String
    var rule: String
    /// Only for a password. Left out of the file if there is none, as in v0.6.0.
    var username: String?
    /// Whole milliseconds since 1970.
    let created: Int
    var modified: Int
    /// New after every change.
    var revision: UUID

    static func now() -> Int { Int(Date().timeIntervalSince1970 * 1000) }
  }
  let version: Int
  /// Kept as the original bytes, so a later macOS that writes JSON differently can still verify it.
  let details: Data
  let lock: Data
  let box: Data

  init(_ value: String, details: Details, for recipient: Data) throws {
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
  func open(with key: Data) throws -> String {
    guard key.count == 32, let box = try? AES.GCM.SealedBox(combined: box),
      let data = try? AES.GCM.open(
        box, using: SymmetricKey(data: key), authenticating: details),
      let value = String(data: data, encoding: .utf8)
    else { throw Failure("The entry is damaged") }
    return value
  }
}
