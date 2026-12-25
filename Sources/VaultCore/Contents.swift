import Foundation

/// Uses without an approval that the user has not cleared yet.
package struct Uses: Codable, Equatable {
  package var count: Int
  /// Whole milliseconds since 1970.
  package let first: Int
  package var last: Int
  /// The last one. The program's name comes from the caller and can be false.
  package var use: String
  package var program: String?

  static let fields: Set = ["count", "first", "last", "program", "use"]
}

/// What belongs to a credential, but changes without opening its value.
package struct Note: Codable, Equatable {
  /// A copy, to name a credential whose record is damaged.
  package var name: String
  package var mode: Mode
  package var minutes: Int?
  package var programs: [Program]?
  /// The last day it works, such as 2027-03-01.
  package var expires: String?
  /// Whole milliseconds since 1970: when it came into the vault, and when it was last used.
  package let since: Int
  package var used: Int?
  /// The kind of the last use, such as `run`.
  package var use: String?
  package var uses: Uses?

  static let fields: Set = [
    "expires", "minutes", "mode", "name", "programs", "since", "use", "used", "uses",
  ]

  package init(name: String, limits: Limits, since: Int = StoredEntry.Details.now()) {
    self.name = name
    mode = limits.mode
    minutes = limits.minutes
    programs = limits.programs
    self.since = since
  }

  package var limits: Limits {
    get { Limits(mode: mode, minutes: minutes, programs: programs) }
    set { (mode, minutes, programs) = (newValue.mode, newValue.minutes, newValue.programs) }
  }

  static func decode(_ content: Data) throws -> Note {
    try Unknown.check(content)
    let note = try Record.decode(Note.self, from: content, fields: fields)
    guard (try? note.limits.check()) != nil else { throw Damaged() }
    return note
  }
}

/// How the user approves, and the default for new credentials.
package struct Settings: Codable, Equatable {
  /// The public half of the Touch ID key, and what the chip needs to use it.
  /// Both are nil without Touch ID.
  package var signing: Data?
  package var signingHandle: Data?
  /// If the key belongs to a security key or Windows Hello. The handle is then the credential's ID.
  package var signingKind: SecurityKey.Kind?
  /// True if a finger on this computer's reader can approve. The service asks the reader itself.
  package var finger: Bool?
  package var mode: Mode
  package var minutes: Int?
  /// Whole milliseconds since 1970 when this vault replaced the files of v0.7.0.
  package var moved: Int?
  /// Nil if there is none.
  var passphrase: SavedPassphrase?

  static let fields: Set = [
    "finger", "minutes", "mode", "moved", "passphrase", "signing", "signingHandle", "signingKind",
  ]

  package init(signing: Data?, signingHandle: Data?, limits: Limits = .strictest) {
    self.signing = signing
    self.signingHandle = signingHandle
    mode = limits.mode
    minutes = limits.minutes
  }

  package var limits: Limits { Limits(mode: mode, minutes: minutes) }

  static func decode(_ content: Data) throws -> Settings {
    try Unknown.check(content)
    let settings = try Record.decode(Settings.self, from: content, fields: fields)
    guard (settings.signing == nil) == (settings.signingHandle == nil),
      settings.signingKind == nil || settings.signing != nil, (try? settings.limits.check()) != nil,
      (try? settings.passphrase?.cost.check()) != nil || settings.passphrase == nil
    else { throw Damaged() }
    return settings
  }
}

/// Access of an agent, tied to a credential's ID, so that it ends with that credential.
struct SavedGrant: Codable {
  let credential: String
  /// As `GrantFormat` writes it.
  let grant: Data

  static let fields: Set = ["credential", "grant"]
}

/// A change that was sent, but whose result is not known.
struct SavedAttempt: Codable {
  let attempt: String
  /// Whole milliseconds since 1970.
  let created: Int

  static let fields: Set = ["attempt", "created"]
}

/// Known fields can have values that only a later version knows.
enum Unknown {
  static func check(_ content: Data) throws {
    guard let json = try? JSONSerialization.jsonObject(with: content) as? [String: Any] else {
      throw Damaged()
    }
    if let mode = json["mode"] as? String, Mode(rawValue: mode) == nil { throw NeedsNewerVersion() }
    if let kind = json["kind"] as? String, Kind(rawValue: kind) == nil { throw NeedsNewerVersion() }
    if let kind = json["signingKind"] as? String, SecurityKey.Kind(rawValue: kind) == nil {
      throw NeedsNewerVersion()
    }
    let programs = json["programs"] as? [[String: Any]] ?? []
    guard programs.allSatisfy({ Set($0.keys).isSubset(of: ["identity", "path"]) }) else {
      throw NeedsNewerVersion()
    }
    if let uses = json["uses"] as? [String: Any], !Set(uses.keys).isSubset(of: Uses.fields) {
      throw NeedsNewerVersion()
    }
    if let sites = json["sites"] as? [String: Any], !Set(sites.keys).isSubset(of: Sites.fields) {
      throw NeedsNewerVersion()
    }
  }
}

extension StoredEntry {
  static let fields: Set = ["box", "details", "lock", "version"]

  /// Reads an entry from a record. Throws `Damaged` or `NeedsNewerVersion`.
  static func decode(_ content: Data, uid: UserID) throws -> (entry: StoredEntry, details: Details) {
    let entry = try Record.decode(StoredEntry.self, from: content, fields: fields)
    guard entry.version >= 1 else { throw Damaged() }
    guard entry.version == 1 else { throw NeedsNewerVersion() }
    try Unknown.check(entry.details)
    let details = try Record.decode(Details.self, from: entry.details, fields: Details.fields)
    let kind = Kind(rule: details.rule)
    guard details.uid == uid, (try? validate(details.name)) != nil,
      details.kind == nil || details.kind == kind || (details.kind == .decoy && kind != .code),
      (try? details.limits.check()) != nil,
      details.sites == nil || (kind == .password && (try? details.sites?.check()) != nil)
    else { throw Damaged() }
    return (entry, details)
  }
}

extension StoredEntry.Details {
  static let fields: Set = [
    "created", "description", "kind", "minutes", "mode", "modified", "name", "programs", "revision",
    "rule", "sites", "uid", "username",
  ]

  /// The kind depends on the rule, which can change.
  mutating func followRule() {
    if let kind, kind != .decoy { self.kind = Kind(rule: rule) }
  }

  /// Without a mode, as in v0.7.0, an approval every time.
  package var limits: Limits {
    get { Limits(mode: mode ?? .ask, minutes: minutes, programs: programs) }
    set { (mode, minutes, programs) = (newValue.mode, newValue.minutes, newValue.programs) }
  }
}
