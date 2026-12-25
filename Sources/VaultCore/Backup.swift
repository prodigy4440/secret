#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
import Foundation

package struct BackupEntry: Equatable {
  package let name: String
  package let value: String
  package let description: String
  package private(set) var rule: String
  /// Whether it belongs in the isolated service.
  package var isolated = false
  /// Only for an isolated password.
  package var username: String?
  /// Only for an isolated password, and from version 4 on.
  package var sites: Sites?
  /// How the vault opens it. Nil in the login Keychain and in files before version 4.
  package var limits: Limits?
  /// The last day it works.
  package var expires: String?
  /// Whether its value is made up, to notice programs that look for credentials.
  package var isDecoy = false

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
    if let sites {
      guard isolated, EntryKind(rule: rule) == .password else {
        throw Failure("Only an isolated password can have addresses")
      }
      try sites.check()
    }
    if isDecoy {
      guard isolated, !isCode else { throw Failure("Only an isolated password or token can be a decoy") }
    }
    if limits != nil || expires != nil {
      guard isolated else {
        throw Failure("Only an isolated credential has a mode, programs or an expiry date")
      }
      try limits?.check()
      try limits?.programs?.forEach { try $0.check() }
      guard limits?.programs == nil || !isCode else { throw Service.codeHasNoPrograms(name) }
      if let expires {
        guard !expires.isEmpty else { throw Failure("Use a date such as 2027-03-01") }
        try Service.check(date: expires)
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

  /// As a restore puts it in the vault. What always asked still does, and only the rest gets the user's
  /// default.
  package func inVault(normal: Limits) -> BackupEntry {
    var entry = self
    if production(name) || isCode {
      entry.limits = isCode ? .strictest : Limits(mode: .ask, programs: limits?.programs)
    } else if limits == nil {
      entry.limits = isolated || !rule.isEmpty ? .strictest : normal
    }
    entry.isolated = true
    if rule.isEmpty { entry.rule = "touch" }
    return entry
  }

  /// `toLogin` when an isolated entry goes to the login Keychain instead.
  package func protection(toLogin: Bool = false) -> String {
    // Codes never go there.
    if isolated && (!toLogin || isCode) {
      var parts = ["isolated"] + (isDecoy ? ["decoy"] : [])
      switch EntryKind(rule: rule) {
      case .password:
        if username != nil { parts.append("with a username") }
        if sites != nil { parts.append("with addresses") }
      case .brokerOnly: parts.append("broker only")
      case .code: parts.append("code")
      }
      if let limits { parts.append(limits.fullText) }
      if let expires { parts.append("expires \(expires)") }
      return " (\(parts.joined(separator: ", ")))"
    }
    var parts: [String] = []
    if EntryKind(rule: rule) != .password {
      parts.append("broker only")
    } else if rule == "touch" || username != nil || production(name) {
      parts.append(Words.asksFirst)
    }
    if username != nil { parts.append("without its username") }
    if sites != nil { parts.append("without its addresses") }
    if let programs = limits?.programs {
      var names: [String] = []
      for name in programs.map({ programLabel($0.path) }) where !names.contains(name) { names.append(name) }
      parts.append("without its limit to \(names.joined(separator: ", "))")
    }
    return parts.isEmpty ? "" : " (\(parts.joined(separator: ", ")))"
  }
}

/// One line of JSON settings, then AES-256-GCM data. The settings line is authenticated too.
package enum Backup {
  package static let maximumSize = 64 * 1_048_576
  static let rounds = 600_000...10_000_000
  /// `place` is new in version 2, which is used only if there are isolated entries. Older versions
  /// of secret refuse it instead of putting those entries in the login Keychain. Version 3 adds
  /// codes and usernames, and is used only if there are any, for the same reason. Version 4 adds the
  /// fields from `kind` on, and is always used by the versions that write it. See docs/vault-format.md.
  private struct Row: Codable {
    enum Place: String, Codable { case login, service }
    static let fields: Set = [
      "description", "expires", "kind", "minutes", "mode", "name", "place", "programs", "rule", "sites",
      "username", "value",
    ]
    let name: String
    let value: String
    let description: String
    let rule: String
    let place: Place?
    let username: String?
    var kind: Kind?
    var mode: Mode?
    var minutes: Int?
    var programs: [Program]?
    var expires: String?
    var sites: Sites?
  }
  package static let unsupported = Failure("Not a supported secret backup")
  private static func newer(_ name: String) -> Failure {
    Failure("\(name) needs a newer version of secret")
  }

  package static func check(passphrase: String) throws {
    guard passphrase.count >= 12, normalized(passphrase).count <= 1024 else {
      throw Failure("Use a passphrase of 12 characters or more, up to 1,024 bytes")
    }
  }

  /// Keyboards can produce the same letter as different bytes, so use one standard form.
  private static func normalized(_ passphrase: String) -> [UInt8] {
    Array(passphrase.precomposedStringWithCanonicalMapping.utf8)
  }

  package static func key(_ passphrase: String, salt: Data, rounds: Int) throws -> Data {
    var password = normalized(passphrase)
    defer { Derivation.clear(&password) }
    return try Derivation.key(password, salt: salt, rounds: rounds)
  }

  static func key(_ passphrase: String, salt: Data, cost: SavedPassphrase.Cost) throws -> Data {
    var password = normalized(passphrase)
    defer { Derivation.clear(&password) }
    return try cost.key(password, salt: salt, label: "local.secret.backup.v4")
  }

  /// Version 4.
  package static func seal(_ entries: [BackupEntry], passphrase: String, cost: SavedPassphrase.Cost) throws
    -> Data
  {
    try check(entries)
    let rows = try entries.map { entry in
      guard !entry.isolated || entry.limits != nil else {
        throw Failure("It is not known how \(entry.name) is opened")
      }
      return Row(
        name: entry.name, value: entry.value, description: entry.description, rule: entry.rule,
        place: entry.isolated ? .service : .login, username: entry.username,
        kind: entry.isDecoy ? .decoy : Kind(rule: entry.rule),
        mode: entry.limits?.mode, minutes: entry.limits?.minutes, programs: entry.limits?.programs,
        expires: entry.expires, sites: entry.sites)
    }
    return try encrypt(JSONEncoder().encode(["entries": rows]), passphrase: passphrase, cost: cost)
  }

  /// Versions 1 to 3.
  package static func seal(_ entries: [BackupEntry], passphrase: String, rounds: Int = 600_000) throws
    -> Data
  {
    try check(entries)
    if let entry = entries.first(where: {
      $0.limits != nil || $0.expires != nil || $0.isDecoy || $0.sites != nil
    }) {
      throw newer(entry.name)
    }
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
    return try encrypt(content, ["version": version, "rounds": rounds]) {
      try key(passphrase, salt: $0, rounds: rounds)
    }
  }

  static func encrypt(_ content: Data, passphrase: String, cost: SavedPassphrase.Cost) throws -> Data {
    try encrypt(content, ["version": 4, "memory": cost.memory, "passes": cost.passes]) {
      try key(passphrase, salt: $0, cost: cost)
    }
  }

  private static func encrypt(_ content: Data, _ settings: [String: Any], key: (Data) throws -> Data) throws
    -> Data
  {
    // The system's secure random numbers.
    let salt = SymmetricKey(size: .bits128).withUnsafeBytes { Data($0) }
    let settings = settings.merging(["format": "secret-backup", "salt": salt.base64EncodedString()]) { $1 }
    let header =
      try JSONSerialization.data(
        withJSONObject: settings, options: [.sortedKeys, .withoutEscapingSlashes]) + Data([10])
    let key = SymmetricKey(data: try key(salt))
    guard let sealed = try AES.GCM.seal(content, using: key, authenticating: header).combined else {
      throw Failure("Cannot encrypt the backup")
    }
    guard header.count + sealed.count <= maximumSize else { throw Failure("Backup is too large") }
    return header + sealed
  }

  /// Refuses versions after `newest`.
  package static func open(_ file: Data, passphrase: String, newest: Int = 4) throws -> [BackupEntry] {
    let file = Data(file)
    guard file.count <= maximumSize, let end = file.prefix(1024).firstIndex(of: 10),
      let json = try? JSONSerialization.jsonObject(with: file[..<end]) as? [String: Any],
      json["format"] as? String == "secret-backup",
      let version = whole(json["version"]), (1...newest).contains(version),
      Set(json.keys)
        == Set(["format", "version", "salt"] + (version == 4 ? ["memory", "passes"] : ["rounds"])),
      let salt = (json["salt"] as? String).flatMap({ Data(base64Encoded: $0) }), salt.count == 16
    else { throw unsupported }
    let key: SymmetricKey
    if version == 4 {
      // Checked before any memory is used.
      guard let memory = whole(json["memory"]), let passes = whole(json["passes"]) else { throw unsupported }
      let cost = SavedPassphrase.Cost(memory: memory, passes: passes)
      guard (try? cost.check()) != nil else { throw unsupported }
      key = SymmetricKey(data: try self.key(passphrase, salt: salt, cost: cost))
    } else {
      guard let rounds = whole(json["rounds"]), Self.rounds.contains(rounds) else { throw unsupported }
      key = SymmetricKey(data: try self.key(passphrase, salt: salt, rounds: rounds))
    }
    guard let box = try? AES.GCM.SealedBox(combined: file[(end + 1)...]),
      let content = try? AES.GCM.open(box, using: key, authenticating: file[...end])
    else { throw Failure("Wrong passphrase or damaged backup") }
    let entries = try version == 4 ? decode(content) : decode(content, version: version)
    try check(entries)
    return entries
  }

  private static func decode(_ content: Data) throws -> [BackupEntry] {
    // The readers of JSON also accept UTF-16 and UTF-32, which always have zero bytes. UTF-8 never does here.
    guard !content.contains(0), let json = try? JSONSerialization.jsonObject(with: content) as? [String: Any],
      Set(json.keys) == ["entries"], let rows = json["entries"] as? [[String: Any]],
      // JSONDecoder below could choose another one of two equal fields.
      fields(in: content) == fields(of: json)
    else { throw unsupported }
    for row in rows {
      guard let name = row["name"] as? String, (try? validate(name)) != nil else { throw unsupported }
      let mode = row["mode"] as? String, kind = row["kind"] as? String
      let programs = row["programs"] as? [[String: Any]] ?? []
      let sites = row["sites"] as? [String: Any] ?? [:]
      guard Set(row.keys).isSubset(of: Row.fields), Set(sites.keys).isSubset(of: Sites.fields),
        programs.allSatisfy({ Set($0.keys).isSubset(of: ["identity", "path"]) }),
        mode.map({ Mode(rawValue: $0) != nil }) ?? true,
        kind.map({ Kind(rawValue: $0) != nil }) ?? true
      else { throw newer(name) }
      guard !row.values.contains(where: { $0 is NSNull }) else { throw unsupported }
    }
    guard let found = try? JSONDecoder().decode([String: [Row]].self, from: content)["entries"] else {
      throw unsupported
    }
    return try found.map { row in
      // `check` refuses a decoy with the wrong rule or place.
      guard let place = row.place, row.kind == Kind(rule: row.rule) || row.kind == .decoy,
        (place == .service) == (row.mode != nil),
        row.mode != nil || (row.minutes == nil && row.programs == nil)
      else { throw unsupported }
      var entry = BackupEntry(
        name: row.name, value: row.value, description: row.description, rule: row.rule,
        isolated: place == .service, username: row.username)
      entry.limits = row.mode.map { Limits(mode: $0, minutes: row.minutes, programs: row.programs) }
      entry.expires = row.expires
      entry.sites = row.sites
      entry.isDecoy = row.kind == .decoy
      return entry
    }
  }

  /// In valid JSON, every colon outside text follows the name of a field.
  private static func fields(in content: Data) -> Int {
    var count = 0
    var isText = false, isEscaped = false
    for byte in content {
      if isEscaped {
        isEscaped = false
      } else if isText, byte == UInt8(ascii: "\\") {
        isEscaped = true
      } else if byte == UInt8(ascii: "\"") {
        isText.toggle()
      } else if !isText, byte == UInt8(ascii: ":") {
        count += 1
      }
    }
    return count
  }

  /// Repeated ones count once here.
  private static func fields(of json: Any) -> Int {
    if let object = json as? [String: Any] {
      return object.values.reduce(object.count) { $0 + fields(of: $1) }
    }
    return (json as? [Any])?.reduce(0) { $0 + fields(of: $1) } ?? 0
  }

  private static func decode(_ content: Data, version: Int) throws -> [BackupEntry] {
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
    return entries
  }

  private static func check(_ entries: [BackupEntry]) throws {
    guard Set(entries.map(\.name)).count == entries.count else {
      throw Failure("Backup has a repeated name")
    }
    for entry in entries { try entry.check() }
  }

  private static func whole(_ json: Any?) -> Int? {
    guard let number = json as? NSNumber, !isBoolean(number) else { return nil }
    return Int(exactly: number)
  }
}
