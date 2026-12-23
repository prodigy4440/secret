import CryptoKit
import Foundation
import LocalAuthentication
import Security
import VaultCore

// The parts that need this Mac's hardware. The CI build replaces this file, so no other build
// contains software keys.

package enum Platform {
  /// Separate accounts and code hashes protect nothing if macOS does not enforce them.
  package static func check() throws {
    let status = try Command.check("/usr/bin/csrutil", ["status"])
    guard status.contains("status: enabled.") else {
      throw Failure("System Integrity Protection is off. The service cannot protect credentials")
    }
    guard SecureEnclave.isAvailable,
      LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    else { throw Failure("Touch ID is not available") }
  }

  static let web = Web()
  package static let computer: any Computer = MacComputer()

  /// Nil if there is no service on this Mac.
  package static func connect(seconds: TimeInterval) throws -> ServiceClient? {
    guard Installer.exists(Installer.record) else { return nil }
    return try ServiceClient.installed(seconds: seconds)
  }

  /// Releases keep the files of v0.7.0 until v0.8.0 is complete, because the new format can still
  /// change.
  package static let sealing = false

  /// The CI build stops here to test that every stage can be undone.
  static func reached(_ stage: Installer.Stage) throws {}
}

/// The client's side of an approval, using this Mac's Secure Enclave.
package enum EnclaveKeys {
  package static func create() throws -> UserKeys {
    let signing = try createSigning()
    let unlocking = try SecureEnclave.P256.KeyAgreement.PrivateKey()
    return UserKeys(
      signing: signing.key, signingHandle: signing.handle,
      unlocking: unlocking.publicKey.x963Representation,
      unlockingHandle: unlocking.dataRepresentation)
  }

  /// Also used alone after fingerprints change. The unlocking key must then stay the same.
  package static func createSigning() throws -> (key: Data, handle: Data) {
    guard SecureEnclave.isAvailable,
      let fingerprint = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        [.privateKeyUsage, .biometryCurrentSet], nil)
    else { throw Failure("This Mac has no Secure Enclave") }
    let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: fingerprint)
    return (key.publicKey.x963Representation, key.dataRepresentation)
  }

  /// Shows the service's text with Touch ID. Nothing is unlocked unless the user approves.
  package static func prove(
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
  package static func unlock(_ lock: Data, handle: Data, for purpose: Lock.Purpose = .entry) throws
    -> Data
  {
    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: handle)
    return try Lock.key(key.publicKey, lock: lock, for: purpose) {
      try key.sharedSecretFromKeyAgreement(with: $0)
    }
  }
}
