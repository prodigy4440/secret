// Replaces Sources/secret/Platform.swift in the CI build, which has no Touch ID.
import CryptoKit
import Foundation

enum Platform {
  static let marker = "secret-fixture-software-keys"
  static func check() throws {}

  /// service.sh names a stage, and whether to fail, stop dead or wait there.
  static func reached(_ stage: Installer.Stage) throws {
    let plan = try? String(contentsOfFile: "/private/tmp/\(marker)-stage", encoding: .utf8)
    if plan == "fail \(stage.rawValue)" { throw Failure("Stopped at \(stage.rawValue)") }
    if plan == "kill \(stage.rawValue)" { kill(getpid(), SIGKILL) }
    if plan == "wait \(stage.rawValue)" { sleep(6) }
  }
}

enum EnclaveKeys {
  static func create() throws -> UserKeys {
    let signing = try createSigning()
    let unlocking = P256.KeyAgreement.PrivateKey()
    return UserKeys(
      signing: signing.key, signingHandle: signing.handle,
      unlocking: unlocking.publicKey.x963Representation, unlockingHandle: unlocking.rawRepresentation)
  }
  static func createSigning() throws -> (key: Data, handle: Data) {
    let key = P256.Signing.PrivateKey()
    return (key.publicKey.x963Representation, key.rawRepresentation)
  }
  static func prove(_ challenge: Challenge, request: Data, uid: uid_t) throws -> Proof {
    guard access("/private/tmp/\(Platform.marker)-cancel", F_OK) != 0 else {
      throw Denied("Authentication failed")
    }
    let signing = try P256.Signing.PrivateKey(rawRepresentation: challenge.signingHandle)
    let unlocking = try P256.KeyAgreement.PrivateKey(rawRepresentation: challenge.unlockingHandle)
    let statement = try Approval.statement(challenge, request: request, uid: uid)
    return Proof(
      id: challenge.id, signature: try signing.signature(for: statement).rawRepresentation,
      keys: try challenge.locks.map { lock in
        try Lock.key(unlocking.publicKey, lock: lock) {
          try unlocking.sharedSecretFromKeyAgreement(with: $0)
        }
      })
  }
}
