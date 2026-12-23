#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
import Foundation
import VaultCore

/// Stands in for the user's Secure Enclave. Exists only in tests.
package struct SoftwareKeys {
  package init() {}

  package let signing = P256.Signing.PrivateKey()
  package let unlocking = P256.KeyAgreement.PrivateKey()
  package var record: UserKeys {
    UserKeys(
      signing: signing.publicKey.x963Representation, signingHandle: Data("signing".utf8),
      unlocking: unlocking.publicKey.x963Representation, unlockingHandle: Data("unlocking".utf8))
  }
  package func proof(_ challenge: Challenge, request: Data, uid: UserID) throws -> Proof {
    let statement = try Approval.statement(challenge, request: request, uid: uid)
    return Proof(
      id: challenge.id, signature: try signing.signature(for: statement).rawRepresentation,
      keys: try challenge.locks.map { try open($0) })
  }
  package func open(_ lock: Data, for purpose: Lock.Purpose = .entry) throws -> Data {
    try Lock.key(unlocking.publicKey, lock: lock, for: purpose) {
      try unlocking.sharedSecretFromKeyAgreement(with: $0)
    }
  }
}
