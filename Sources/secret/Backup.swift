import CommonCrypto
import CryptoKit
import Foundation
import Security

struct BackupEntry: Codable, Equatable {
  let name: String
  let value: String
  let description: String
  let rule: String

  /// Everything a restore would write, checked before the first write.
  func check() throws {
    try validate(name)
    guard (1...8192).contains(value.utf8.count), !value.contains("\0") else {
      throw Failure("Expected 1–8192 bytes of text")
    }
    guard !rule.isEmpty, rule != "touch" else { return }
    _ = try endpoint(rule)
    guard (try? validateBearer(value)) != nil else {
      throw Failure("Its value is not a token, which its URL rule needs. Rotate or delete it")
    }
  }

  var protection: String {
    if !rule.isEmpty && rule != "touch" { return " (broker only)" }
    return rule == "touch" || production(name) ? " (Touch ID)" : ""
  }
}

/// One line of JSON settings, then AES-256-GCM data. The settings line is authenticated too.
enum Backup {
  static let maximumSize = 64 * 1_048_576
  static let rounds = 600_000...10_000_000
  private static let unsupported = Failure("Not a supported secret backup")

  static func check(passphrase: String) throws {
    guard passphrase.count >= 12, normalized(passphrase).count <= 1024 else {
      throw Failure("Use a passphrase of 12 characters or more, up to 1,024 bytes")
    }
  }

  /// Keyboards can produce the same letter as different bytes, so use one standard form.
  private static func normalized(_ passphrase: String) -> [CChar] {
    passphrase.precomposedStringWithCanonicalMapping.utf8.map { CChar(bitPattern: $0) }
  }

  static func key(_ passphrase: String, salt: Data, rounds: Int) throws -> Data {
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

  static func seal(_ entries: [BackupEntry], passphrase: String, rounds: Int = 600_000) throws
    -> Data
  {
    try check(entries)
    return try encrypt(
      JSONEncoder().encode(["entries": entries]), passphrase: passphrase, rounds: rounds)
  }

  static func encrypt(_ content: Data, passphrase: String, rounds: Int) throws -> Data {
    guard Self.rounds.contains(rounds) else { throw unsupported }
    var salt = Data(count: 16)
    let status = salt.withUnsafeMutableBytes {
      SecRandomCopyBytes(kSecRandomDefault, $0.count, $0.baseAddress!)
    }
    guard status == errSecSuccess else { throw Failure("Cannot create a random salt") }
    let settings: [String: Any] = [
      "format": "secret-backup", "version": 1, "rounds": rounds,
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

  static func open(_ file: Data, passphrase: String) throws -> [BackupEntry] {
    let file = Data(file)
    guard file.count <= maximumSize, let end = file.prefix(1024).firstIndex(of: 10),
      let json = try? JSONSerialization.jsonObject(with: file[..<end]) as? [String: Any],
      Set(json.keys) == ["format", "version", "rounds", "salt"],
      json["format"] as? String == "secret-backup", whole(json["version"]) == 1,
      let rounds = whole(json["rounds"]), Self.rounds.contains(rounds),
      let salt = (json["salt"] as? String).flatMap({ Data(base64Encoded: $0) }), salt.count == 16
    else { throw unsupported }
    let key = SymmetricKey(data: try key(passphrase, salt: salt, rounds: rounds))
    guard let box = try? AES.GCM.SealedBox(combined: file[(end + 1)...]),
      let content = try? AES.GCM.open(box, using: key, authenticating: file[...end])
    else { throw Failure("Wrong passphrase or damaged backup") }
    guard let json = try? JSONSerialization.jsonObject(with: content) as? [String: Any],
      Set(json.keys) == ["entries"], let rows = json["entries"] as? [[String: String]],
      rows.allSatisfy({ Set($0.keys) == ["name", "value", "description", "rule"] }),
      // JSONSerialization drops an invisible first character (U+FEFF). JSONDecoder keeps it.
      let entries = try? JSONDecoder().decode([String: [BackupEntry]].self, from: content)["entries"]
    else { throw unsupported }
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
  static func fullPath(_ path: String) -> String? {
    guard let resolved = realpath(path, nil) else { return nil }
    defer { free(resolved) }
    return String(validatingUTF8: resolved)
  }

  static func target(_ path: String) throws -> URL {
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
  static func write(_ data: Data, to target: URL, verify: (Data) throws -> Bool) throws {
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

  static func read(_ path: String) throws -> Data {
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

extension Store {
  func backup(to path: String) throws {
    guard !native else { throw Failure("Native entries cannot be backed up") }
    let target = try Backup.target(path)
    let names = try names()
    guard !names.isEmpty else { throw Failure("No credentials to back up") }
    for name in names where (try? validate(name)) == nil {
      throw Failure("Rename or delete this entry in Keychain Access first: \(name.debugDescription)")
    }
    let passphrase = try hiddenValue("Backup passphrase: ")
    try Backup.check(passphrase: passphrase)
    guard try hiddenValue("Repeat passphrase: ") == passphrase else {
      throw Failure("The passphrases do not match")
    }
    for name in names { try audit.begin("backup", name, native: false) }
    let scope = names.contains(where: production) ? ", including production," : ""
    try confirm("Export all \(names.count) credentials\(scope) to \(target.path)")
    print("macOS may ask for permission once per entry.")
    // Those dialogs can take minutes, so notice a value or rule that changes meanwhile.
    let changed = { (name: String) in
      try self.attributes(name)[kSecAttrModificationDate as String] as? Date
    }
    let before = try names.map(changed)
    let entries = try names.map { name in
      do {
        let entry = BackupEntry(
          name: name, value: try read(name),
          description: try attributes(name)[kSecAttrComment as String] as? String ?? "",
          rule: try policy(name))
        try entry.check()
        return entry
      } catch {
        // A partial backup could be mistaken for a complete one.
        let message = "Nothing was backed up. Problem with \(name): \(error)"
        if error is Denied { throw Denied(message) }
        throw Failure(message)
      }
    }
    guard try self.names() == names, try names.map(changed) == before else {
      throw Failure("Entries changed during the backup. Run it again.")
    }
    let data = try Backup.seal(entries, passphrase: passphrase)
    try Backup.write(data, to: target) {
      try Backup.open($0, passphrase: passphrase) == entries
    }
    print("Backed up \(names.count) credentials to \(target.path)")
    print("Keep the passphrase safe. The backup cannot be opened without it.")
  }

  /// `isolated` names are treated as existing, so a name never ends up in two places.
  func restore(from path: String, apply: Bool, isolated: [String] = []) throws {
    guard !native else { throw Failure("Native entries cannot be restored") }
    guard let source = Backup.fullPath(path) else { throw Failure("Cannot read the backup file") }
    guard !hasHiddenText(source) else { throw Failure("Use a plain file path") }
    let data = try Backup.read(source)
    let entries = try Backup.open(data, passphrase: hiddenValue("Backup passphrase: "))
    let existing = Set(try names()).union(isolated)
    for entry in entries {
      // The live entry's rule may differ from the one in the file, so do not show it as fact.
      let isNew = !existing.contains(entry.name)
      print(isNew ? "new     \(entry.name)\(entry.protection)" : "exists  \(entry.name)")
    }
    let new = entries.filter { !existing.contains($0.name) }
    guard apply else { return print("Preview only. Add --apply to restore new entries.") }
    for entry in entries where existing.contains(entry.name) {
      try audit.begin("restore", entry.name, native: false)
    }
    audit.finish("skipped")
    guard !new.isEmpty else { return print("Nothing to restore.") }
    do {
      if biometrics {
        try confirm("Restore \(new.count) credentials from \(source)")
      } else {
        try acceptUnusable(new.filter { !$0.protection.isEmpty })
      }
    } catch {
      for entry in new { try audit.begin("restore", entry.name, native: false) }
      throw error
    }
    var restored = 0
    for entry in new {
      do {
        try audit.begin("restore", entry.name, native: false)
        if try create(entry) {
          restored += 1
          audit.finish("success")
        } else {
          print("Skipped \(entry.name), which appeared during the restore")
          audit.finish("skipped")
        }
      } catch {
        let message =
          "Restored \(restored) of \(new.count), then stopped at \(entry.name): \(error)."
          + " Run the command again to continue."
        if error is Denied { throw Denied(message) }
        throw Failure(message)
      }
    }
    print("Restored \(restored) of \(new.count) credentials")
  }

  private func acceptUnusable(_ entries: [BackupEntry]) throws {
    guard !entries.isEmpty else { return }
    print("Touch ID is unavailable. Until it works, secret cannot use these entries on this Mac:")
    for entry in entries { print("  \(entry.name)\(entry.protection)") }
    print("Type yes to restore anyway: ", terminator: "")
    fflush(stdout)
    guard readLine() == "yes" else { throw Denied("Cancelled") }
  }
}
