import CommonCrypto
import CryptoKit
import Foundation
import Security
import VaultCore

package struct BackupEntry: Equatable {
  package let name: String
  package let value: String
  package let description: String
  package let rule: String
  /// Whether it belongs in the isolated service.
  package var isolated = false
  /// Only for an isolated password.
  package var username: String?

  package var isCode: Bool { EntryKind(rule: rule) == .code }

  package init(
    name: String, value: String, description: String, rule: String, isolated: Bool = false,
    username: String? = nil
  ) {
    self.name = name
    self.value = value
    self.description = description
    self.rule = rule
    self.isolated = isolated
    self.username = username
  }

  /// Everything a restore would write, checked before the first write.
  package func check() throws {
    try validate(name)
    guard (1...8192).contains(value.utf8.count), !value.contains("\0") else {
      throw Failure("Expected 1–8192 bytes of text")
    }
    guard !isolated || !rule.isEmpty else { throw Failure("Isolated entries always need approval") }
    if let username {
      try Service.check(username: username)
      guard isolated, !username.isEmpty, EntryKind(rule: rule) == .password else {
        throw Failure("Only an isolated password can have a username")
      }
    }
    switch EntryKind(rule: rule) {
    case .password: return
    case .code:
      guard isolated else {
        throw Failure(
          "Authenticator codes are kept only in the isolated service. Set this one up again at its site, "
            + "then remove this copy with secret delete \(name) --yes")
      }
      _ = try OTP(stored: value)
      return
    case .brokerOnly: _ = try endpoint(rule)
    }
    guard (try? validateBearer(value)) != nil else {
      throw Failure("Its value is not a token, which its URL rule needs. Rotate or delete it")
    }
  }

  /// `toLogin` when an isolated entry goes to the login Keychain instead.
  package func protection(toLogin: Bool = false) -> String {
    // Codes never go there.
    if isolated && (!toLogin || isCode) {
      switch EntryKind(rule: rule) {
      case .password: return username == nil ? " (isolated)" : " (isolated, with a username)"
      case .brokerOnly: return " (isolated, broker only)"
      case .code: return " (isolated, code)"
      }
    }
    if EntryKind(rule: rule) != .password { return " (broker only)" }
    if username != nil { return " (Touch ID, without its username)" }
    return rule == "touch" || production(name) ? " (Touch ID)" : ""
  }
}

/// One line of JSON settings, then AES-256-GCM data. The settings line is authenticated too.
package enum Backup {
  static let maximumSize = 64 * 1_048_576
  static let rounds = 600_000...10_000_000
  /// `place` is new in version 2, which is used only if there are isolated entries. Older versions
  /// of secret refuse it instead of putting those entries in the login Keychain. Version 3 adds
  /// codes and usernames, and is used only if there are any, for the same reason.
  private struct Row: Codable {
    enum Place: String, Codable { case login, service }
    let name: String
    let value: String
    let description: String
    let rule: String
    let place: Place?
    let username: String?
  }
  private static let unsupported = Failure("Not a supported secret backup")

  package static func check(passphrase: String) throws {
    guard passphrase.count >= 12, normalized(passphrase).count <= 1024 else {
      throw Failure("Use a passphrase of 12 characters or more, up to 1,024 bytes")
    }
  }

  /// Keyboards can produce the same letter as different bytes, so use one standard form.
  private static func normalized(_ passphrase: String) -> [CChar] {
    passphrase.precomposedStringWithCanonicalMapping.utf8.map { CChar(bitPattern: $0) }
  }

  package static func key(_ passphrase: String, salt: Data, rounds: Int) throws -> Data {
    var password = normalized(passphrase)
    defer { password.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) } }
    var key = Data(count: 32)
    let status = key.withUnsafeMutableBytes { key in
      salt.withUnsafeBytes { salt in
        CCKeyDerivationPBKDF(
          CCPBKDFAlgorithm(kCCPBKDF2), password, password.count,
          salt.bindMemory(to: UInt8.self).baseAddress, salt.count,
          CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), UInt32(rounds),
          key.bindMemory(to: UInt8.self).baseAddress, key.count)
      }
    }
    guard status == kCCSuccess else { throw Failure("Cannot derive the backup key") }
    return key
  }

  package static func seal(_ entries: [BackupEntry], passphrase: String, rounds: Int = 600_000) throws
    -> Data
  {
    try check(entries)
    let version = entries.contains(where: needsVersion3) ? 3 : entries.contains(where: \.isolated) ? 2 : 1
    let rows = entries.map {
      Row(
        name: $0.name, value: $0.value, description: $0.description, rule: $0.rule,
        place: version == 1 ? nil : $0.isolated ? .service : .login,
        username: $0.username)
    }
    return try encrypt(
      JSONEncoder().encode(["entries": rows]), passphrase: passphrase, rounds: rounds,
      version: version)
  }

  private static func needsVersion3(_ entry: BackupEntry) -> Bool { entry.isCode || entry.username != nil }

  static func encrypt(_ content: Data, passphrase: String, rounds: Int, version: Int = 1) throws
    -> Data
  {
    guard Self.rounds.contains(rounds) else { throw unsupported }
    var salt = Data(count: 16)
    let status = salt.withUnsafeMutableBytes {
      SecRandomCopyBytes(kSecRandomDefault, $0.count, $0.baseAddress!)
    }
    guard status == errSecSuccess else { throw Failure("Cannot create a random salt") }
    let settings: [String: Any] = [
      "format": "secret-backup", "version": version, "rounds": rounds,
      "salt": salt.base64EncodedString(),
    ]
    let header =
      try JSONSerialization.data(
        withJSONObject: settings, options: [.sortedKeys, .withoutEscapingSlashes]) + Data([10])
    let key = SymmetricKey(data: try key(passphrase, salt: salt, rounds: rounds))
    guard let sealed = try AES.GCM.seal(content, using: key, authenticating: header).combined else {
      throw Failure("Cannot encrypt the backup")
    }
    guard header.count + sealed.count <= maximumSize else { throw Failure("Backup is too large") }
    return header + sealed
  }

  package static func open(_ file: Data, passphrase: String) throws -> [BackupEntry] {
    let file = Data(file)
    guard file.count <= maximumSize, let end = file.prefix(1024).firstIndex(of: 10),
      let json = try? JSONSerialization.jsonObject(with: file[..<end]) as? [String: Any],
      Set(json.keys) == ["format", "version", "rounds", "salt"],
      json["format"] as? String == "secret-backup",
      let version = whole(json["version"]), (1...3).contains(version),
      let rounds = whole(json["rounds"]), Self.rounds.contains(rounds),
      let salt = (json["salt"] as? String).flatMap({ Data(base64Encoded: $0) }), salt.count == 16
    else { throw unsupported }
    let key = SymmetricKey(data: try key(passphrase, salt: salt, rounds: rounds))
    guard let box = try? AES.GCM.SealedBox(combined: file[(end + 1)...]),
      let content = try? AES.GCM.open(box, using: key, authenticating: file[...end])
    else { throw Failure("Wrong passphrase or damaged backup") }
    guard let json = try? JSONSerialization.jsonObject(with: content) as? [String: Any],
      Set(json.keys) == ["entries"], let rows = json["entries"] as? [[String: String]],
      rows.allSatisfy({
        let keys = ["name", "value", "description", "rule"] + (version == 1 ? [] : ["place"])
        return Set($0.keys).subtracting(version == 3 ? ["username"] : []) == Set(keys)
      }),
      // JSONSerialization drops an invisible first character (U+FEFF). JSONDecoder keeps it.
      let found = try? JSONDecoder().decode([String: [Row]].self, from: content)["entries"]
    else { throw unsupported }
    let entries = found.map {
      BackupEntry(
        name: $0.name, value: $0.value, description: $0.description, rule: $0.rule,
        isolated: $0.place == .service, username: $0.username)
    }
    guard version == 3 || !entries.contains(where: needsVersion3) else { throw unsupported }
    try check(entries)
    return entries
  }

  private static func check(_ entries: [BackupEntry]) throws {
    guard Set(entries.map(\.name)).count == entries.count else {
      throw Failure("Backup has a repeated name")
    }
    for entry in entries { try entry.check() }
  }

  private static func whole(_ json: Any?) -> Int? {
    guard let number = json as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() else {
      return nil
    }
    return Int(exactly: number)
  }

  /// Any existing item counts, including a link that points nowhere.
  private static func isFree(_ path: String) -> Bool {
    var info = stat()
    return lstat(path, &info) != 0 && errno == ENOENT
  }

  /// The path with every link resolved, for the Touch ID prompt.
  package static func fullPath(_ path: String) -> String? {
    guard let resolved = realpath(path, nil) else { return nil }
    defer { free(resolved) }
    return String(validatingUTF8: resolved)
  }

  package static func target(_ path: String) throws -> URL {
    // The path appears in the Touch ID prompt, so it must read exactly as it is.
    guard !path.isEmpty, !hasHiddenText(path) else { throw Failure("Use a plain file path") }
    guard !path.hasPrefix("-") else { throw Failure("Use ./ before a file name that starts with -") }
    let url = URL(fileURLWithPath: path)
    var isFolder: ObjCBool = false
    guard let folder = fullPath(url.deletingLastPathComponent().path),
      FileManager.default.fileExists(atPath: folder, isDirectory: &isFolder), isFolder.boolValue
    else { throw Failure("The backup folder does not exist") }
    let target = URL(fileURLWithPath: folder).appendingPathComponent(url.lastPathComponent)
    guard !hasHiddenText(target.path) else { throw Failure("Use a plain file path") }
    guard isFree(target.path) else { throw Failure("A file already exists at \(target.path)") }
    return target
  }

  /// Writes a private file, proves it opens, then moves it into place without replacing anything.
  package static func write(_ data: Data, to target: URL, verify: (Data) throws -> Bool) throws {
    let temporary = target.deletingLastPathComponent()
      .appendingPathComponent(".secret-backup-\(UUID().uuidString)").path
    let fd = Darwin.open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
    guard fd >= 0 else { throw Failure("Cannot write to the backup folder") }
    defer { unlink(temporary) }
    let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    do {
      try file.write(contentsOf: data)
      try file.synchronize()
      try file.close()
    } catch { throw Failure("Cannot write the backup") }
    guard try verify(read(temporary)) else { throw Failure("The backup could not be verified") }
    if renamex_np(temporary, target.path, UInt32(RENAME_EXCL)) == 0 { return }
    // Some drives, such as exFAT, cannot refuse to replace a file in one step.
    guard errno == ENOTSUP || errno == EINVAL, isFree(target.path),
      rename(temporary, target.path) == 0
    else { throw Failure("Cannot save the backup at \(target.path)") }
  }

  package static func read(_ path: String) throws -> Data {
    var info = stat()
    guard stat(path, &info) == 0, info.st_mode & S_IFMT == S_IFREG else {
      throw Failure("Cannot read \(path)")
    }
    guard info.st_size <= maximumSize else { throw unsupported }
    guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)) else {
      throw Failure("Cannot read \(path)")
    }
    return data
  }
}
