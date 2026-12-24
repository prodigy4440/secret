import XCTest

@testable import VaultCore

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

/// Reads the vault in docs/vault-vectors.json. If this fails, existing vaults cannot be read. Change
/// the code, not the file.
final class VectorTests: XCTestCase {
  private struct Vectors: Decodable {
    let user: UserID, credential: String, value: String, privateKey: Data, indexKey: Data
    let files: [String: Data]
    let backup: Data, backupPassphrase: String
    /// The same private key, as a computer without a security chip keeps it.
    let passphrase: String, lockFile: Data
    let securityKey: SecurityKeyVector
  }
  private struct SecurityKeyVector: Codable {
    let authenticatorData: Data, clientData: Data, credential: Data, publicKey: Data
    /// The file, for the same vault.
    let settings: Data
    let signature: Data, statement: Data
  }

  private func published() throws -> Vectors {
    let source = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
      .deletingLastPathComponent().deletingLastPathComponent()
    return try JSONDecoder().decode(
      Vectors.self, from: Data(contentsOf: source.appendingPathComponent("docs/vault-vectors.json")))
  }

  static let backup: [BackupEntry] = {
    var session = BackupEntry(
      name: "app/dev/key", value: "made-up välue", description: "note ✓", rule: "touch", isolated: true,
      username: "zoé")
    session.limits = Limits(
      mode: .session, minutes: 60,
      programs: [
        Program(path: "/opt/made-up", identity: "made-up identity"),
        Program(path: #"/opt/made up "é""#, identity: #"identifier "made-up" and anchor apple"#),
      ])
    session.expires = "2027-03-01"
    var open = BackupEntry(
      name: "app/token", value: "made_up", description: "", rule: "https://example.invalid", isolated: true)
    open.limits = Limits(mode: .open)
    var code = BackupEntry(
      name: "app/dev/otp",
      value:
        "otpauth://totp/secret?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=30",
      description: "", rule: "otp", isolated: true)
    code.limits = .strictest
    var decoy = BackupEntry(
      name: "app/root-key", value: "made-up-decoy", description: "", rule: "touch", isolated: true)
    decoy.limits = Limits(mode: .open)
    decoy.isDecoy = true
    var broker = BackupEntry(
      name: "app/root-token", value: "made-up-token", description: "", rule: "https://example.invalid",
      isolated: true)
    broker.limits = .strictest
    broker.isDecoy = true
    return [
      session, open, code, decoy, broker,
      BackupEntry(name: "plain", value: "made up", description: "", rule: ""),
    ]
  }()

  func testThePublishedBackupCanBeRead() throws {
    let vectors = try published()
    XCTAssertEqual(try Backup.open(vectors.backup, passphrase: vectors.backupPassphrase), Self.backup)
  }

  func testThePublishedSecurityKeyIsAccepted() throws {
    let vectors = try published(), vector = vectors.securityKey
    XCTAssertEqual(SecurityKey.clientData(for: vector.statement), vector.clientData)
    let content = try Record.open(
      vector.settings, .settings, id: String(repeating: "0", count: 32),
      key: SymmetricKey(data: vectors.indexKey))
    let settings = try Settings.decode(content)
    XCTAssertEqual(settings.signing, vector.publicKey)
    XCTAssertEqual(settings.signingHandle, vector.credential)
    XCTAssertEqual(settings.signingKind, .securityKey)
    let keys = UserKeys(
      signing: vector.publicKey, signingHandle: vector.credential, signingKind: settings.signingKind,
      unlocking: Data(), unlockingHandle: Data())
    let proof = Proof(
      id: UUID(), signature: vector.signature, authenticatorData: vector.authenticatorData, keys: [])
    XCTAssertTrue(Approval.isSigned(proof, statement: vector.statement, by: keys))
  }

  func testThePublishedVaultCanBeRead() throws {
    let vectors = try published()
    let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? Disk.remove(root) }
    let folder = root.appendingPathComponent("vault")
    for folder in [root, folder] + ["records", "notes", "history"].map(folder.appendingPathComponent) {
      try Disk.system.makeFolder(folder)
    }
    for (name, data) in vectors.files {
      try Disk.system.write(data, to: folder.appendingPathComponent(name), replacing: false) { _ in }
      // Every system writes the same first line.
      let (line, bytes, _) = try Record.split(data)
      XCTAssertEqual(Record.line(line), bytes, name)
    }

    let chip = try P256.KeyAgreement.PrivateKey(rawRepresentation: vectors.privateKey)
    func derive(_ lock: Data, _ purpose: Lock.Purpose) throws -> Data {
      try Lock.key(chip.publicKey, lock: lock, for: purpose) {
        try chip.sharedSecretFromKeyAgreement(with: $0)
      }
    }
    let (line, bytes, _) = try Record.split(vectors.lockFile)
    XCTAssertEqual(Record.line(line), bytes)
    let locked = try PassphraseLock(file: vectors.lockFile)
    XCTAssertEqual(
      try locked.open(Passphrase.bytes(vectors.passphrase))?.rawRepresentation, vectors.privateKey)

    let vault = SealedVault(folder: folder, files: Disk.system, uid: vectors.user)
    let lock = try vault.locks()[0]
    XCTAssertEqual(try vault.locks().count, 1)
    XCTAssertEqual(lock.handle, Data("made-up unlocking handle".utf8))
    let key = try derive(lock.lock, .index)
    XCTAssertEqual(try lock.open(with: key).withUnsafeBytes { Data($0) }, vectors.indexKey)
    try vault.unlock(lock, with: key)

    let entry = try vault.credential("app/dev/key")
    XCTAssertEqual(entry.id, vectors.credential)
    XCTAssertEqual(try entry.stored.open(with: derive(entry.stored.lock, .entry)), vectors.value)
    let program = Program(path: "/opt/made-up", identity: "made-up identity")
    XCTAssertEqual(entry.details.limits, Limits(mode: .session, minutes: 60, programs: [program]))
    XCTAssertEqual(entry.limits, Limits(mode: .session, minutes: 5, programs: [program]))
    XCTAssertEqual(entry.details.kind, .password)
    XCTAssertEqual(entry.details.username, "zoé")
    XCTAssertEqual(entry.details.description, "note ✓")
    XCTAssertEqual(entry.details.created, 1_800_000_000_000)
    XCTAssertEqual(entry.note?.expires, "2027-03-01")
    XCTAssertEqual(entry.note?.used, 1_800_000_000_500)
    XCTAssertEqual(entry.note?.use, "run")

    let settings = try vault.settings()
    XCTAssertEqual(settings.limits, Limits(mode: .session, minutes: 15))
    XCTAssertEqual(settings.signingHandle, Data("made-up signing handle".utf8))
    let grants = try vault.grants()
    XCTAssertEqual(grants.grants.map(\.credential), [vectors.credential])
    XCTAssertEqual(grants.grants.first?.rule.url, "https://example.invalid")
    XCTAssertEqual(try vault.unresolved().attempts, ["made-up attempt"])
    let history = try vault.history()
    XCTAssertEqual(
      history.lines,
      [
        "2027-01-15T08:00:00Z run app/dev/key success", "2027-01-15T08:00:01Z show app/dev/key denied",
      ])
    XCTAssertTrue(history.warnings.isEmpty)
  }
}
