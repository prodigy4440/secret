// Replaces Sources/secret/Platform.swift in the CI build, which has no Touch ID.
import CryptoKit
import Foundation
import Security

enum Platform {
  static let marker = "secret-fixture-software-keys"
  static func check() throws {}

  private static let setting = ProcessInfo.processInfo.environment
  private static var hosts: [ServiceHost] = []

  /// isolated.py runs the service inside this program. Otherwise uses the installed one.
  static func connect(seconds: TimeInterval) throws -> ServiceClient? {
    guard let path = setting["FIXTURE_SERVICE"] else {
      return Installer.exists(Installer.record) ? try ServiceClient.installed(seconds: seconds) : nil
    }
    if path == "hang" {
      // Nothing ever answers, as with a service that is stuck.
      let silent = NSXPCListener.anonymous()
      let client = ServiceClient(
        connection: NSXPCConnection(listenerEndpoint: silent.endpoint), requirement: nil)
      client.seconds = seconds
      return client
    }
    if path == "broken" { throw Failure("Simulated service problem") }
    let vault = try Vault(root: URL(fileURLWithPath: path))
    if !vault.isEnrolled(uid: getuid()) { try vault.enroll(EnclaveKeys.create(), uid: getuid()) }
    let new = ServiceHost(service: Service(vault: vault), listener: .anonymous(), requirement: nil)
    new.start()
    hosts.append(new)
    return ServiceClient(
      connection: NSXPCConnection(listenerEndpoint: new.listener.endpoint), requirement: nil)
  }

  static func reached(_ step: Move.Step) throws {
    if setting["FIXTURE_STOP_MOVE"] == step.rawValue { _exit(9) }
    if setting["FIXTURE_PAUSE_MOVE"] == step.rawValue {
      FileManager.default.createFile(atPath: "paused", contents: nil)
      while access("paused", F_OK) == 0 { usleep(20_000) }
    }
    // Another program changes the login Keychain at the last moment.
    if step == .verified, let name = setting["FIXTURE_CHANGE_MOVE"] {
      try Store().update(name, [kSecValueData as String: Data("after".utf8)])
    }
    if step == .verified, let name = setting["FIXTURE_DESCRIBE_MOVE"] {
      try Store().update(name, [kSecAttrComment as String: "after"])
    }
    // A program that ignores the lock changes the isolated entry before the approval.
    if step == .starting, let name = setting["FIXTURE_PROTECT_MOVE"] {
      _ = try Places(Store()).request(.protect(name: name, rule: "https://service.example/me"))
    }
  }

  /// Shows what the user would see.
  fileprivate static func prompt(_ text: String) throws {
    FileHandle.standardError.write(Data("Service prompt: \(text)\n".utf8))
    if setting["FIXTURE_SERVICE_DENY"] != nil { throw Denied("Authentication failed") }
    if setting["FIXTURE_SERVICE_DIES"] != nil { hosts.forEach { $0.stop() } }
  }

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
    try Platform.prompt(challenge.text)
    let signing = try P256.Signing.PrivateKey(rawRepresentation: challenge.signingHandle)
    let statement = try Approval.statement(challenge, request: request, uid: uid)
    return Proof(
      id: challenge.id, signature: try signing.signature(for: statement).rawRepresentation,
      keys: try challenge.locks.map { try unlock($0, handle: challenge.unlockingHandle) })
  }
  static func unlock(_ lock: Data, handle: Data) throws -> Data {
    // As if this Mac could not open what it has just saved.
    if ProcessInfo.processInfo.environment["FIXTURE_WRONG_KEY"] != nil { return Data(count: 32) }
    let key = try P256.KeyAgreement.PrivateKey(rawRepresentation: handle)
    return try Lock.key(key.publicKey, lock: lock) {
      try key.sharedSecretFromKeyAgreement(with: $0)
    }
  }
}
