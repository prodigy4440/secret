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
    // The files of v0.7.0 know no passphrase.
    guard sealing || hasTouchID else { throw Failure("Touch ID is not available") }
  }

  /// Without one, the passphrase itself locks the vault.
  package static var hasChip: Bool { SecureEnclave.isAvailable }

  /// False without a chip, a sensor or a fingerprint, or while the Mac's lid is closed.
  package static var hasTouchID: Bool {
    hasChip && LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
  }

  /// What a browser starts as its helper.
  package static let browserHelper = Installer.program

  /// Fails unless a supported browser, with the signature of its maker, has started this program.
  package static func checkBrowser() throws { try BrowserProgram.check(getppid()) }

  static let web = Web()
  package static let computer: any Computer = MacComputer()

  /// Nil if there is no service on this Mac.
  package static func connect(seconds: TimeInterval) throws -> ServiceClient? {
    guard Installer.exists(Installer.record) else { return nil }
    return try ServiceClient.installed(seconds: seconds)
  }

  /// Whether credentials are kept in the encrypted vault. The test build can also keep the files of
  /// v0.7.0, to test the change between them.
  package static let sealing = true

  /// The CI build stops here to test that every stage can be undone.
  static func reached(_ stage: Installer.Stage) throws {}
}

/// The client's side of an approval, using this Mac's Secure Enclave.
package enum EnclaveKeys {
  /// Without Touch ID, a passphrase must be set up right afterwards.
  package static func create(touchID: Bool = true) throws -> UserKeys {
    let signing = touchID ? try createSigning() : (key: Data(), handle: Data())
    let unlocking = try SecureEnclave.P256.KeyAgreement.PrivateKey()
    return UserKeys(
      signing: signing.key, signingHandle: signing.handle,
      unlocking: unlocking.publicKey.x963Representation,
      unlockingHandle: unlocking.dataRepresentation)
  }

  /// Also used alone after fingerprints change. The unlocking key must then stay the same.
  package static func createSigning() throws -> (key: Data, handle: Data) {
    guard SecureEnclave.isAvailable, let fingerprint else { throw Failure("This Mac has no Secure Enclave") }
    let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: fingerprint)
    return (key.publicKey.x963Representation, key.dataRepresentation)
  }

  private static var fingerprint: SecAccessControl? {
    SecAccessControlCreateWithFlags(
      nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], nil)
  }

  /// Whether the user approved with Touch ID, or wants to use the passphrase.
  private static func asksForPassphrase(_ challenge: Challenge, _ context: LAContext) throws -> Bool {
    // After a wrong passphrase, the user is still typing.
    guard !challenge.signingHandle.isEmpty, challenge.note == nil, Platform.hasTouchID else { return true }
    context.localizedFallbackTitle = "Use Passphrase…"
    let done = DispatchSemaphore(value: 0)
    final class Result: @unchecked Sendable { var error: Error? }
    let result = Result()
    // Not evaluateAccessControl, because macOS then leaves out the button. This alone approves nothing:
    // the key still signs only after a fingerprint, for which it accepts this one.
    context.evaluatePolicy(
      .deviceOwnerAuthenticationWithBiometrics, localizedReason: challenge.text
    ) {
      result.error = $1
      done.signal()
    }
    done.wait()
    switch (result.error as? LAError)?.code {
    case .userFallback, .biometryLockout, .biometryNotAvailable, .biometryNotEnrolled,
      // A keyboard with Touch ID that has gone away.
      .biometryDisconnected, .biometryNotPaired:
      return true
    default:
      guard result.error == nil else { throw Denied("Authentication failed") }
      // Should the key ask again, only a fingerprint helps.
      context.localizedFallbackTitle = ""
      return false
    }
  }

  /// Shows the service's text with Touch ID or in the passphrase window. Nothing is unlocked unless the
  /// user approves.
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
    if challenge.takesPassphrase, try asksForPassphrase(challenge, context) {
      let passphrase = try PassphraseWindow.ask(
        challenge.text, note: challenge.note, seconds: max(1, challenge.expires - Service.clock()),
        cancellation: cancellation)
      return Proof(
        id: challenge.id, passphrase: passphrase,
        keys: try challenge.locks.map { try unlock($0, handle: challenge.unlockingHandle) })
    }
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
    // Without a chip, the service opens it itself.
    if handle.isEmpty { return Data() }
    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: handle)
    return try Lock.key(key.publicKey, lock: lock, for: purpose) {
      try key.sharedSecretFromKeyAgreement(with: $0)
    }
  }
}
