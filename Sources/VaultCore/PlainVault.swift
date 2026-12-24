#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
import Foundation

/// The files of v0.6.0 and v0.7.0. Names and other details in them are readable. Each user has a
/// separate folder, chosen only by verified user ID.
package struct PlainVault {
  typealias Step = SaveStep
  var reached: (Step) throws -> Void = { _ in }
  private let root: URL
  let files: any Files
  /// Two files of this size keep recent history without filling the disk.
  var historyLimit = 4_194_304

  /// An entry as it was read, with a hash of its exact file.
  struct Entry {
    /// How requests name this entry's file.
    let id: String
    let details: StoredEntry.Details
    let stored: StoredEntry
    let fingerprint: Data
    var limits = Limits.strictest
    /// False if only the value's own copy of the limits is left, so nobody knows whether they were
    /// tightened later.
    var isComplete = true

    func open(with key: Data) throws -> String {
      do { return try stored.open(with: key) } catch { throw Failure("\(details.name) is damaged") }
    }
  }
  /// Names and rules as last read, so that listing thousands of entries stays quick. Values are
  /// not kept, and releasing one always reads its file again.
  private final class Cache: @unchecked Sendable {
    let lock = NSLock()
    var users: [UserID: [String: (file: FileState, details: StoredEntry.Details)]] = [:]
    var filesRead = 0
  }
  private let cache = Cache()
  /// For tests.
  var filesRead: Int { cache.lock.withLock { cache.filesRead } }

  package init(root: URL, files: any Files, cleaning: Bool) throws {
    self.root = root
    self.files = files
    try files.makeFolder(root)
    // An interrupted write leaves only an unused temporary file.
    let users = root.appendingPathComponent("users")
    try files.makeFolder(users)
    guard cleaning else { return }
    for user in try files.list(users) {
      let folders = [users.appendingPathComponent(user)].flatMap {
        user in
        [user] + ["entries", "grants", "unresolved"].map { user.appendingPathComponent($0) }
      }
      for folder in folders {
        for file in (try? files.list(folder)) ?? [] where file.hasPrefix(".tmp-") && file != Self.canary {
          try? files.delete(folder.appendingPathComponent(file))
        }
      }
    }
  }

  // MARK: Entries

  func file(_ name: String, uid: UserID) -> URL {
    file(id: Vault.id(name), uid: uid)
  }

  func entry(_ name: String, uid: UserID) throws -> Entry {
    do { return try load(Vault.id(name), uid: uid) } catch is Damaged {
      throw Failure("\(name) is damaged")
    }
  }

  /// Identifies the exact file, readable or not, so an approval applies only to that file.
  func fingerprint(id: String, uid: UserID) throws -> (hash: Data, damaged: Bool) {
    do { return (try load(id, uid: uid).fingerprint, false) } catch is Damaged {
      guard let info = files.state(file(id: id, uid: uid)) else { throw Failure("Unknown entry") }
      let content = (try? read(file(id: id, uid: uid))) ?? Data()
      let facts = "\(info.file) \(info.mode) \(info.size) \(info.modified)"
      return (Data(SHA256.hash(data: Data(facts.utf8) + content)), true)
    }
  }

  func all(uid: UserID) throws -> (entries: [StoredEntry.Details], damaged: [DamagedEntry]) {
    var details: [StoredEntry.Details] = []
    var damaged: [DamagedEntry] = []
    let known = cache.lock.withLock { cache.users[uid] ?? [:] }
    var current: [String: (file: FileState, details: StoredEntry.Details)] = [:]
    defer { cache.lock.withLock { cache.users[uid] = current } }
    for id in try ids(uid: uid) {
      let state = files.state(file(id: id, uid: uid))
      if let state, let saved = known[id], saved.file == state {
        details.append(saved.details)
        current[id] = saved
        continue
      }
      cache.lock.withLock { cache.filesRead += 1 }
      do {
        let entry = try load(id, uid: uid).details
        details.append(entry)
        if let state { current[id] = (state, entry) }
      } catch is Damaged {
        let data = try? read(file(id: id, uid: uid))
        let stored = data.flatMap { try? JSONDecoder().decode(StoredEntry.self, from: $0) }
        let name = stored.flatMap {
          try? JSONDecoder().decode(StoredEntry.Details.self, from: $0.details).name
        }
        damaged.append(DamagedEntry(id: id, name: name.flatMap { Vault.id($0) == id ? $0 : nil }))
      }
    }
    return (details.sorted { $0.name < $1.name }, damaged.sorted { $0.id < $1.id })
  }

  func ids(uid: UserID) throws -> [String] {
    try files.list(entries(uid))
      .filter { $0.hasSuffix(".json") }.map { String($0.dropLast(5)) }
  }

  func contains(_ name: String, uid: UserID) -> Bool { files.exists(file(name, uid: uid)) }
  func contains(id: String, uid: UserID) -> Bool { files.exists(file(id: id, uid: uid)) }

  /// Without `replacing`, an existing entry is never touched.
  package func write(_ entry: StoredEntry, name: String, uid: UserID, replacing: Bool) throws {
    try write(JSONEncoder().encode(entry), to: file(name, uid: uid), replacing: replacing)
  }

  func delete(id: String, uid: UserID) throws {
    try reached(.deleting)
    do { try files.delete(file(id: id, uid: uid)) } catch { throw Failure("Cannot delete the entry") }
    try reached(.deleted)
    try files.flush(entries(uid))
  }

  // MARK: Keys and history

  /// Refuses to replace the unlocking key while entries exist, because only that key opens them.
  package func enroll(_ keys: UserKeys, uid: UserID) throws {
    try files.makeFolder(user(uid))
    try files.makeFolder(entries(uid))
    guard try ids(uid: uid).isEmpty else {
      throw Failure("Entries exist. Replace only the Touch ID key")
    }
    try save(keys, uid: uid)
  }

  /// After fingerprints change. Every entry stays readable.
  package func replaceSigning(
    _ key: Data, handle: Data, kind: SecurityKey.Kind? = nil, uid: UserID
  ) throws {
    guard !key.isEmpty else { throw Failure("This needs a Touch ID key") }
    let old = try keys(uid: uid)
    try save(
      UserKeys(
        signing: key, signingHandle: handle, signingKind: kind, unlocking: old.unlocking,
        unlockingHandle: old.unlockingHandle), uid: uid)
  }

  private func save(_ keys: UserKeys, uid: UserID) throws {
    // v0.7.0 would take any other key for one of Touch ID.
    guard keys.signingKind == nil else { throw Failure("Only an encrypted vault can use a security key") }
    try write(
      JSONEncoder().encode(keys), to: user(uid).appendingPathComponent("keys.json"), replacing: true)
  }

  /// How many key records and entries can be read.
  func readable(uid: UserID) throws -> Int {
    guard (try? keys(uid: uid)) != nil else { return 0 }
    return 1 + (try all(uid: uid).entries.count)
  }

  func users() throws -> [UserID] {
    try files.list(root.appendingPathComponent("users")).compactMap { UserID($0) }.sorted()
  }

  package func isEnrolled(uid: UserID) -> Bool {
    files.exists(user(uid).appendingPathComponent("keys.json"))
  }

  func keys(uid: UserID) throws -> UserKeys {
    let file = user(uid).appendingPathComponent("keys.json")
    guard files.exists(file) else { throw Failure("The service is not set up for this user") }
    try files.checkFolder(user(uid))
    try files.checkFolder(entries(uid))
    guard let keys = try? JSONDecoder().decode(UserKeys.self, from: read(file)) else {
      throw Failure("This user's key record is damaged")
    }
    return keys
  }

  /// Names and outcomes only.
  package func record(_ action: String, _ names: [String], _ result: String, uid: UserID) throws {
    let date = ISO8601DateFormatter().string(from: Date())
    let lines = Data(names.map { "\(date) \(action) \($0) \(result)\n" }.joined().utf8)
    let log = user(uid).appendingPathComponent("history.log")
    if let size = files.state(log)?.size, size + Int64(lines.count) > historyLimit {
      try files.rename(log, to: log.appendingPathExtension("old"))
    }
    try files.append(lines, to: log)
  }

  package func history(uid: UserID) throws -> Data {
    let log = user(uid).appendingPathComponent("history.log")
    return try [log.appendingPathExtension("old"), log].reduce(into: Data()) {
      if files.exists($1) { $0 += try files.read($1, limit: historyLimit) }
    }
  }

  // MARK: Grants

  /// Every grant that can be read, and the IDs of those that cannot. `complete` fails instead if
  /// a grant may only be unreadable for now.
  func grants(uid: UserID, complete: Bool = false) throws -> (
    rules: [AccessRule], damaged: [String]
  ) {
    var rules: [AccessRule] = []
    var damaged: [String] = []
    for id in try names(in: grantFolder(uid)) {
      do {
        let data = try read(grantFolder(uid).appendingPathComponent(id + ".json"))
        guard let rule = try? GrantFormat.decode(data), rule.id.uuidString == id,
          (try? rule.validateRule()) != nil
        else { throw Damaged() }
        rules.append(rule)
      } catch {
        guard error is Damaged || !complete else { throw error }
        damaged.append(id)
      }
    }
    return (rules, damaged)
  }

  package func save(_ rule: AccessRule, uid: UserID) throws {
    try files.makeFolder(grantFolder(uid))
    try write(
      GrantFormat.encode(rule),
      to: grantFolder(uid).appendingPathComponent(rule.id.uuidString + ".json"), replacing: false)
  }

  func deleteGrant(_ id: String, uid: UserID) throws {
    do { try files.delete(grantFolder(uid).appendingPathComponent(id + ".json")) } catch {
      throw Failure("Cannot remove a grant")
    }
    try files.flush(grantFolder(uid))
  }

  // MARK: Unresolved changes

  static let maximumUnresolved = 1000

  /// One file for each attempt, named after the change, the entry and the attempt.
  func unresolved(uid: UserID) throws -> [String] { try names(in: unresolvedFolder(uid)) }

  /// Written before a change is sent, so that a crash cannot hide it.
  /// One that only gets another name pushes out no others.
  func remember(_ attempt: String, uid: UserID, isNew: Bool = true) throws {
    let folder = unresolvedFolder(uid)
    try files.makeFolder(folder)
    let old = try unresolved(uid: uid)
    if isNew, old.count >= Self.maximumUnresolved {
      func age(_ name: String) -> Int {
        files.state(folder.appendingPathComponent(name + ".json"))?.modified[0] ?? 0
      }
      if let oldest = old.min(by: { age($0) < age($1) }) {
        try forget([oldest], uid: uid)
        try? record("forgot-old-warning", ["service"], "success", uid: uid)
      }
    }
    try write(
      Data("{}".utf8), to: folder.appendingPathComponent(attempt + ".json"), replacing: false)
  }

  func forget(_ attempts: [String], uid: UserID) throws {
    guard !attempts.isEmpty else { return }
    for attempt in attempts {
      try? files.delete(unresolvedFolder(uid).appendingPathComponent(attempt + ".json"))
    }
    try files.flush(unresolvedFolder(uid))
  }

  /// Seconds since 1970 when a warning was saved.
  func modified(_ attempt: String, uid: UserID) -> Int? {
    files.state(unresolvedFolder(uid).appendingPathComponent(attempt + ".json"))?.modified[0]
  }

  /// Deletes everything that belongs to a user here, after an encrypted vault has replaced it.
  func removeAll(uid: UserID) throws {
    // First, because without it the rest belongs to nobody.
    let record = user(uid).appendingPathComponent("keys.json")
    if files.exists(record) { try files.delete(record) }
    try files.flush(user(uid))
    for folder in [entries(uid), grantFolder(uid), unresolvedFolder(uid)] where files.exists(folder) {
      try files.removeAll(folder)
    }
    for name in ["history.log", "history.log.old"] {
      let file = user(uid).appendingPathComponent(name)
      if files.exists(file) { try files.delete(file) }
    }
    try files.flush(user(uid))
  }

  // MARK: Files

  func grantFile(_ id: String, uid: UserID) -> URL {
    grantFolder(uid).appendingPathComponent(id + ".json")
  }
  private func grantFolder(_ uid: UserID) -> URL { user(uid).appendingPathComponent("grants") }
  private func unresolvedFolder(_ uid: UserID) -> URL {
    user(uid).appendingPathComponent("unresolved")
  }

  /// Sorted, without the extension. Empty if nothing was saved there yet.
  private func names(in folder: URL) throws -> [String] {
    guard files.exists(folder) else { return [] }
    try files.checkFolder(folder)
    return try files.list(folder)
      .filter { $0.hasSuffix(".json") }.map { String($0.dropLast(5)) }.sorted()
  }

  func user(_ uid: UserID) -> URL { root.appendingPathComponent("users/\(uid)") }
  private func entries(_ uid: UserID) -> URL { user(uid).appendingPathComponent("entries") }

  func file(id: String, uid: UserID) -> URL {
    entries(uid).appendingPathComponent(id + ".json")
  }

  /// Throws `Damaged` only for content or permissions that are wrong. A temporary problem, such
  /// as too many open files, is a normal failure, because deleting would then lose a good entry.
  func load(_ id: String, uid: UserID) throws -> Entry {
    let file = file(id: id, uid: uid)
    guard files.exists(file) else { throw Failure("Unknown entry") }
    let data = try read(file)
    guard let stored = try? JSONDecoder().decode(StoredEntry.self, from: data), stored.version == 1,
      let details = try? JSONDecoder().decode(StoredEntry.Details.self, from: stored.details),
      details.uid == uid, Vault.id(details.name) == id
    else { throw Damaged() }
    return Entry(
      id: id, details: details, stored: stored, fingerprint: Data(SHA256.hash(data: data)))
  }

  private func read(_ file: URL) throws -> Data { try files.read(file, limit: Wire.limit) }

  private func write(_ data: Data, to file: URL, replacing: Bool) throws {
    try files.write(data, to: file, replacing: replacing, reached: reached)
  }
}
