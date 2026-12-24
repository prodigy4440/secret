import Crypto
import Foundation
import LinuxCalls
import VaultCore

/// The key that opens every vault on a computer with a security chip. systemd keeps it encrypted with the
/// chip, and gives it only to the service when it starts. Without a chip there is none, and the passphrase
/// locks each vault.
package struct ServiceKey {
  package static let name = "secret.index-key"
  /// Where systemd looks for it. A missing file is no error there, one that cannot be opened is.
  package static let file = URL(fileURLWithPath: "/etc/credstore.encrypted/" + name)

  static let lost =
    "The key of this computer does not open your vault. Perhaps its security chip was cleared or replaced. "
    + "Nothing was deleted. Restore your credentials from a backup if the key does not come back"
  static let unopened =
    "The security chip of this computer is missing, or was cleared, so the service cannot start. "
    + "Nothing was deleted. Restore your credentials from a backup if the chip does not come back"
  /// Marks a vault that this kind of key opens.
  private static let handle = Data("systemd".utf8)

  private let secret: Data
  init(secret: Data) { self.secret = secret }

  /// `folder` is where systemd put it. Nil if this computer has no such key.
  package static func given(_ folder: String?) throws -> ServiceKey? {
    guard let folder else { return nil }
    let file = URL(fileURLWithPath: folder).appendingPathComponent(name)
    guard FileManager.default.fileExists(atPath: file.path) else { return nil }
    guard let secret = try? Data(contentsOf: file), secret.count == 32 else {
      throw Failure("The key of the service is damaged")
    }
    return ServiceKey(secret: secret)
  }

  // MARK: Vaults

  /// Each user has another one, so that one user's vault never opens with what belongs to another.
  private func key(for uid: UserID) throws -> P256.KeyAgreement.PrivateKey {
    // Almost every number is a valid key. The next one is taken for the few that are not.
    for count in 0..<16 {
      let bytes = HKDF<SHA256>.deriveKey(
        inputKeyMaterial: SymmetricKey(data: secret),
        info: Data("local.secret.linux.v1/\(uid)/\(count)".utf8),
        outputByteCount: 32)
      if let key = try? P256.KeyAgreement.PrivateKey(rawRepresentation: bytes.withUnsafeBytes { Data($0) }) {
        return key
      }
    }
    throw Failure("Cannot make the key of the vault")
  }

  func keys(for uid: UserID) throws -> UserKeys {
    UserKeys(
      signing: Data(), signingHandle: Data(), unlocking: try key(for: uid).publicKey.x963Representation,
      unlockingHandle: Self.handle)
  }

  /// Makes a new vault for this user. A way to approve has to be set up right afterwards.
  package func enroll(_ uid: UserID, in vault: Vault) throws { try vault.enroll(keys(for: uid), uid: uid) }

  /// What opens these locks of a vault.
  package func open(_ locks: [VaultLock], uid: UserID) -> [Data] {
    locks.compactMap { try? derive($0.lock, uid: uid, for: .index) }
  }

  /// What opens the value of one credential, after its use was approved.
  package func derive(_ lock: Data, uid: UserID, for purpose: Lock.Purpose = .entry) throws -> Data {
    let key = try key(for: uid)
    return try Lock.key(key.publicKey, lock: lock, for: purpose) {
      try key.sharedSecretFromKeyAgreement(with: $0)
    }
  }

  // MARK: Setup

  package enum Holder: Equatable {
    case chip
    /// The text says why the chip is not used.
    case passphrase(String)
  }

  /// Makes a key that only this computer can open. Needs root. Only tests use another chip or another way
  /// to lock it.
  package static func setUp(
    at file: URL = file, lockedWith kind: String = "host+tpm2", chip: String = "/dev/tpmrm0"
  ) throws -> Holder {
    // Replacing it would lose every vault.
    guard !FileManager.default.fileExists(atPath: file.path) else { throw Failure("There is a key already") }
    let secret = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
    // Not bound to a version of the system (PCRs), because an update would then lock everybody out.
    let options = ["--name=" + name, "--with-key=" + kind, "--tpm2-pcrs="]
    let locked: Data
    do {
      locked = try run("/usr/bin/systemd-creds", ["encrypt"] + options + ["-", "-"], input: secret)
    } catch {
      guard !FileManager.default.fileExists(atPath: chip) else {
        // The passphrase alone would be weaker, so that must not happen by accident.
        throw Failure(
          "This computer has a security chip, but systemd could not use it. Nothing was changed. "
            + "systemd-creds has-tpm2 shows what is missing")
      }
      return .passphrase("This computer has no security chip")
    }
    // Before it is saved, because a vault may depend on it from then on.
    guard try run("/usr/bin/systemd-creds", ["decrypt", "--name=" + name, "-", "-"], input: locked) == secret
    else { throw Failure("The new key cannot be opened again") }
    let folder = file.deletingLastPathComponent(), files = DiskFiles()
    // An interrupted setup leaves one behind.
    for old in (try? files.list(folder)) ?? []
    where old.hasPrefix(".tmp-") && UUID(uuidString: String(old.dropFirst(5))) != nil {
      unlink(folder.appendingPathComponent(old).path)
    }
    try files.write(locked, to: file, replacing: false) { _ in }
    return .chip
  }

  /// Why the service could not start, if systemd could not open its key.
  static func problem() -> String? {
    let facts = try? run(
      "/usr/bin/systemctl", ["show", LinuxService.unit, "--property=Result,ExecMainStatus"])
    return facts.flatMap { problem(in: String(decoding: $0, as: UTF8.self)) }
  }

  /// systemd ends a service with this number if it cannot prepare what the service was to be given.
  static func problem(in facts: String) -> String? {
    facts.split(separator: "\n").contains("ExecMainStatus=243") ? unopened : nil
  }

  private static func run(_ program: String, _ arguments: [String], input: Data = Data()) throws -> Data {
    let process = Process(), given = Pipe(), output = Pipe()
    process.executableURL = URL(fileURLWithPath: program)
    process.arguments = arguments
    // The current one may be closed to this user, and then nothing would start.
    process.currentDirectoryURL = URL(fileURLWithPath: "/")
    process.standardInput = given
    process.standardOutput = output
    process.standardError = FileHandle.nullDevice
    // Little enough to fit. Written first, because a program that ends without reading it would end this one.
    try given.fileHandleForWriting.write(contentsOf: input)
    try process.run()
    try? given.fileHandleForWriting.close()
    let result = try output.fileHandleForReading.readToEnd() ?? Data()
    process.waitUntilExit()
    guard process.terminationStatus == 0 else { throw Failure("\(program) failed") }
    return result
  }
}
