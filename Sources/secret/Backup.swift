import CommonCrypto
import CryptoKit
import Foundation
import Security

struct BackupEntry: Equatable {
  let name: String
  let value: String
  let description: String
  let rule: String
  /// Whether it belongs in the isolated service.
  var isolated = false
  /// Only for an isolated password.
  var username: String?

  var isCode: Bool { EntryKind(rule: rule) == .code }

  /// Everything a restore would write, checked before the first write.
  func check() throws {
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
  func protection(toLogin: Bool = false) -> String {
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
enum Backup {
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

  static func open(_ file: Data, passphrase: String) throws -> [BackupEntry] {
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

extension Places {
  /// Saves both places, or with `loginOnly` just the login Keychain. Never saves only a part
  /// without being asked, because that could be mistaken for a complete backup.
  func backup(to path: String, loginOnly: Bool) throws {
    guard !store.native else { throw Failure("Native entries cannot be backed up") }
    let target = try Backup.target(path)
    let names = try store.names()
    let isolated = try loginOnly ? [] : entriesToBackUp(besides: names)
    guard !names.isEmpty || !isolated.isEmpty else { throw Failure("No credentials to back up") }
    for name in names where (try? validate(name)) == nil {
      throw Failure("Rename or delete this entry in Keychain Access first: \(name.debugDescription)")
    }
    if loginOnly {
      do {
        let count = try entries().count + damagedEntries().count
        if count > 0 {
          note(
            "\(count) isolated credential\(count == 1 ? " is" : "s are") not included in this backup")
        }
      } catch { note("Isolated credentials are not included in this backup. \(error)") }
    }
    let passphrase = try hiddenValue("Backup passphrase: ")
    try Backup.check(passphrase: passphrase)
    guard try hiddenValue("Repeat passphrase: ") == passphrase else {
      throw Failure("The passphrases do not match")
    }
    for name in names { try store.audit.begin("backup", name, native: false) }
    let risky = names.contains(where: production)
    if isolated.isEmpty {
      let scope = risky ? ", including production," : ""
      try store.confirm("Export all \(names.count) credentials\(scope) to \(target.path)")
    } else {
      // The service writes this prompt. One approval covers both places.
      _ = try request(.export(login: names.count, production: risky, path: target.path))
    }
    let released = try isolated.map { entry in
      BackupEntry(
        name: entry.name, value: try export(entry.name), description: entry.description,
        rule: entry.rule, isolated: true, username: entry.username)
    }
    let all = try (store.readAll(names) + released).sorted { $0.name < $1.name }
    forget()
    guard try loginOnly || entriesToBackUp(besides: names) == isolated else {
      throw Failure("Entries changed during the backup. Run it again.")
    }
    let data = try Backup.seal(all, passphrase: passphrase)
    try Backup.write(data, to: target) {
      try Backup.open($0, passphrase: passphrase) == all
    }
    let included = isolated.isEmpty ? "" : " (\(isolated.count) isolated)"
    print("Backed up \(all.count) credentials\(included) to \(target.path)")
    let codes = isolated.filter { $0.kind == .code }.count
    if codes > 0 {
      print(
        "It includes \(codes) authenticator setup key\(codes == 1 ? "" : "s"). Anyone with the file and its "
          + "passphrase can make your sign-in codes.")
    }
    print("Keep the passphrase safe. The backup cannot be opened without it.")
  }

  private func entriesToBackUp(besides login: [String]) throws -> [IsolatedEntry] {
    let found: [IsolatedEntry]
    do { found = try entries() } catch {
      throw Failure(
        "Nothing was backed up. \(error). Add --keychain to back up only the login Keychain")
    }
    if let damaged = try damagedEntries().first {
      throw Failure(
        "Nothing was backed up, because an isolated credential is damaged. "
          + "Remove it with secret delete damaged:\(damaged.id) --yes")
    }
    if let both = found.first(where: { login.contains($0.name) }) {
      throw Failure(
        "Nothing was backed up. \(both.name) is in both places after an unfinished move. "
          + "Finish it with secret move \(both.name) --to service, or --to keychain")
    }
    return found
  }

  private func export(_ name: String) throws -> String {
    do {
      guard case .lock(let lock, let handle) = try request(.reopen(name: name)),
        case .values(let values) = try request(
          .exportValue(name: name, key: EnclaveKeys.unlock(lock, handle: handle))),
        values.count == 1
      else { throw Failure("Unexpected answer from the secret service") }
      return values[0]
    } catch { throw Backup.stopped(at: name, error) }
  }

  /// Adds missing entries where they came from. With `toLogin`, isolated ones go to the login
  /// Keychain instead, for a Mac that cannot use the service.
  func restore(from path: String, apply: Bool, toLogin: Bool) throws {
    guard !store.native else { throw Failure("Native entries cannot be restored") }
    let isolated = try namesToKeep(applying: apply)
    guard let source = Backup.fullPath(path) else { throw Failure("Cannot read the backup file") }
    guard !hasHiddenText(source) else { throw Failure("Use a plain file path") }
    let data = try Backup.read(source)
    let entries = try Backup.open(data, passphrase: hiddenValue("Backup passphrase: "))
    let existing = Set(try store.names()).union(isolated)
    var new: [BackupEntry] = []
    var kept: [String] = []
    var skipped: [BackupEntry] = []
    var missingUsername = false
    for entry in entries {
      // The live entry's rule may differ from the one in the file, so do not show it as fact.
      if existing.contains(entry.name) {
        // Usernames are not secret. This one would otherwise stay lost without a word.
        if let username = entry.username, lacksUsername(entry.name) {
          print("exists  \(entry.name) (username in the file: \"\(username)\")")
          missingUsername = true
        } else {
          print("exists  \(entry.name)")
        }
        kept.append(entry.name)
      } else if (try? isDamaged(entry.name)) == true {
        print(
          "damaged \(entry.name). To restore it, first run "
            + "secret delete damaged:\(Vault.id(entry.name)) --yes")
        kept.append(entry.name)
      } else if entry.isolated && (toLogin ? entry.isCode : !isInstalled) {
        print("skipped \(entry.name)\(entry.protection())")
        skipped.append(entry)
      } else {
        print("new     \(entry.name)\(entry.protection(toLogin: toLogin))")
        new.append(entry)
      }
    }
    explain(skipped, toLogin: toLogin)
    if missingUsername {
      print(
        "To add a username again, run secret login edit NAME --username TEXT. A password in the login "
          + "Keychain needs secret move NAME/password --to service first.")
    }
    guard apply else { return print("Preview only. Add --apply to restore new entries.") }
    for name in kept { try store.audit.begin("restore", name, native: false) }
    store.audit.finish("skipped")
    guard !new.isEmpty else { return print("Nothing to restore.") }
    do {
      if store.biometrics {
        let place = toLogin && new.contains(where: \.isolated) ? " to the login Keychain" : ""
        try store.confirm("Restore \(new.count) credentials\(place) from \(source)")
      } else {
        try acceptUnusable(new.filter { !$0.protection().isEmpty }, toLogin: toLogin)
      }
    } catch {
      for entry in new { try store.audit.begin("restore", entry.name, native: false) }
      throw error
    }
    var restored = 0
    for entry in new {
      do {
        try store.audit.begin("restore", entry.name, native: false)
        if entry.isolated && !toLogin {
          try addChecked(entry)
        } else if try !store.create(entry) {
          print("Skipped \(entry.name), which appeared during the restore")
          store.audit.finish("skipped")
          continue
        }
        restored += 1
        store.audit.finish("success")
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

  private func lacksUsername(_ name: String) -> Bool {
    if (try? store.names().contains(name)) == true { return true }
    guard let live = try? entry(name) else { return false }
    return live.kind == .password && live.username == nil
  }

  private func explain(_ skipped: [BackupEntry], toLogin: Bool) {
    guard !skipped.isEmpty else { return }
    let count = skipped.count
    let what =
      skipped.allSatisfy(\.isCode)
      ? "authenticator code\(count == 1 ? "" : "s")" : "isolated credential\(count == 1 ? "" : "s")"
    var text = "\(count) \(what) need\(count == 1 ? "s" : "") the service. "
    text += isInstalled ? "Restore" : "Run secret service install, then restore"
    text += toLogin ? " again without --keychain." : " again."
    if !toLogin, !skipped.allSatisfy(\.isCode) {
      text +=
        " On a Mac that cannot use it, add --keychain to keep them in the login Keychain, where other "
        + "programs can ask for them."
      if skipped.contains(where: { $0.isCode || $0.username != nil }) {
        text += " Codes and usernames cannot be kept there."
      }
    }
    print(text)
  }

  private func addChecked(_ entry: BackupEntry) throws {
    _ = try request(
      .add(
        name: entry.name, value: entry.value, description: entry.description, rule: entry.rule,
        username: entry.username))
    do { try verify(entry.name, entry.value) } catch {
      throw Failure(
        "It was saved but could not be checked. \(error). "
          + "Remove it first with secret delete \(entry.name) --yes")
    }
  }

  private func acceptUnusable(_ entries: [BackupEntry], toLogin: Bool) throws {
    guard !entries.isEmpty else { return }
    print("Touch ID is unavailable. Until it works, secret cannot use these entries on this Mac:")
    for entry in entries { print("  \(entry.name)\(entry.protection(toLogin: toLogin))") }
    print("Type yes to restore anyway: ", terminator: "")
    fflush(stdout)
    guard readLine() == "yes" else { throw Denied("Cancelled") }
  }
}

extension Backup {
  static func stopped(at name: String, _ error: Error) -> Error {
    let message = "Nothing was backed up. Problem with \(name): \(error)"
    return error is Denied ? Denied(message) : Failure(message)
  }
}

extension Store {
  /// Every login entry, for a backup that the user has just approved.
  fileprivate func readAll(_ names: [String]) throws -> [BackupEntry] {
    guard !names.isEmpty else { return [] }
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
      } catch { throw Backup.stopped(at: name, error) }
    }
    guard try self.names() == names, try names.map(changed) == before else {
      throw Failure("Entries changed during the backup. Run it again.")
    }
    return entries
  }
}
