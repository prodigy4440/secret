import CryptoKit
import Foundation
import LocalAuthentication
import Security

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

/// The client's side of an approval, using this Mac's Secure Enclave.
enum EnclaveKeys {
  static func create() throws -> UserKeys {
    let signing = try createSigning()
    let unlocking = try SecureEnclave.P256.KeyAgreement.PrivateKey()
    return UserKeys(
      signing: signing.key, signingHandle: signing.handle,
      unlocking: unlocking.publicKey.x963Representation,
      unlockingHandle: unlocking.dataRepresentation)
  }

  /// Also used alone after fingerprints change. The unlocking key must then stay the same.
  static func createSigning() throws -> (key: Data, handle: Data) {
    guard SecureEnclave.isAvailable,
      let fingerprint = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        [.privateKeyUsage, .biometryCurrentSet], nil)
    else { throw Failure("This Mac has no Secure Enclave") }
    let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: fingerprint)
    return (key.publicKey.x963Representation, key.dataRepresentation)
  }

  /// Shows the service's text with Touch ID. Nothing is unlocked unless the user approves.
  static func prove(
    _ challenge: Challenge, request: Data, uid: uid_t, seconds: TimeInterval = 60,
    cancellation: Cancellation? = nil, context: LAContext = LAContext()
  ) throws -> Proof {
    context.localizedFallbackTitle = ""
    context.localizedReason = challenge.text
    cancellation?.onCancel { context.invalidate() }
    let timeout = DispatchWorkItem { context.invalidate() }
    DispatchQueue.global().asyncAfter(deadline: .now() + seconds, execute: timeout)
    defer { timeout.cancel() }
    let statement = try Approval.statement(challenge, request: request, uid: uid)
    guard
      let signing = try? SecureEnclave.P256.Signing.PrivateKey(
        dataRepresentation: challenge.signingHandle, authenticationContext: context),
      let signature = try? signing.signature(for: statement), cancellation?.isCancelled != true
    else { throw Denied("Authentication failed") }
    return Proof(
      id: challenge.id, signature: signature.rawRepresentation,
      keys: try challenge.locks.map { try unlock($0, handle: challenge.unlockingHandle) })
  }

  /// Needs no fingerprint, so changing enrolled fingerprints never makes entries unreadable.
  static func unlock(_ lock: Data, handle: Data) throws -> Data {
    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: handle)
    return try Lock.key(key.publicKey, lock: lock) {
      try key.sharedSecretFromKeyAgreement(with: $0)
    }
  }
}
