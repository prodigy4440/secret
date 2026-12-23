import CryptoKit
import Foundation
import VaultCore

/// The service's own files. Each user has a separate folder, chosen only by verified user ID.
package struct Vault {
  /// Points where a crash must not lose an entry. Tests stop at each one.
  enum Step: CaseIterable { case written, placed, deleting, deleted }
  var reached: (Step) throws -> Void = { _ in }
  private let root: URL
  /// Two files of this size keep recent history without filling the disk.
  var historyLimit = 4_194_304

  /// An entry as it was read, with a hash of its exact file.
  struct Entry {
    let details: StoredEntry.Details
    let stored: StoredEntry
    let fingerprint: Data

    func open(with key: Data) throws -> String {
      do { return try stored.open(with: key) } catch { throw Failure("\(details.name) is damaged") }
    }
  }
  private struct Damaged: Error {}
  /// Names and rules as last read, so that listing thousands of entries stays quick. Values are
  /// not kept, and releasing one always reads its file again.
  private final class Cache: @unchecked Sendable {
    struct File: Equatable {
      let inode: ino_t, mode: mode_t, links: nlink_t, owner: uid_t, size: off_t
      let modified: [Int], changed: [Int]
    }
    let lock = NSLock()
    var users: [uid_t: [String: (file: File, details: StoredEntry.Details)]] = [:]
    var filesRead = 0
  }
  private let cache = Cache()
  /// For tests.
  var filesRead: Int { cache.lock.withLock { cache.filesRead } }

  package init(root: URL, cleaning: Bool = true) throws {
    self.root = root
    try Self.makeFolder(root)
    // An interrupted write leaves only an unused temporary file.
    let users = root.appendingPathComponent("users")
    try Self.makeFolder(users)
    guard cleaning else { return }
    for user in try FileManager.default.contentsOfDirectory(atPath: users.path) {
      let folders = [users.appendingPathComponent(user)].flatMap {
        user in
        [user] + ["entries", "grants", "unresolved"].map { user.appendingPathComponent($0) }
      }
      for folder in folders {
        let files = (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []
        for file in files where file.hasPrefix(".tmp-") {
          unlink(folder.appendingPathComponent(file).path)
        }
      }
    }
  }

  // MARK: Entries

  func file(_ name: String, uid: uid_t) -> URL {
    file(id: Self.id(name), uid: uid)
  }

  package static func id(_ name: String) -> String {
    SHA256.hash(data: Data(name.utf8)).map { String(format: "%02x", $0) }.joined()
  }

  func entry(_ name: String, uid: uid_t) throws -> Entry {
    do { return try load(Self.id(name), uid: uid) } catch is Damaged {
      throw Failure("\(name) is damaged")
    }
  }

  /// Identifies the exact file, readable or not, so an approval applies only to that file.
  func fingerprint(id: String, uid: uid_t) throws -> (hash: Data, damaged: Bool) {
    do { return (try load(id, uid: uid).fingerprint, false) } catch is Damaged {
      var info = stat()
      let path = file(id: id, uid: uid).path
      guard lstat(path, &info) == 0 else { throw Failure("Unknown entry") }
      let content = (try? Self.read(file(id: id, uid: uid))) ?? Data()
      let facts = "\(info.st_ino) \(info.st_mode) \(info.st_size) \(info.st_mtimespec)"
      return (Data(SHA256.hash(data: Data(facts.utf8) + content)), true)
    }
  }

  func all(uid: uid_t) throws -> (entries: [StoredEntry.Details], damaged: [DamagedEntry]) {
    var details: [StoredEntry.Details] = []
    var damaged: [DamagedEntry] = []
    let known = cache.lock.withLock { cache.users[uid] ?? [:] }
    var current: [String: (file: Cache.File, details: StoredEntry.Details)] = [:]
    defer { cache.lock.withLock { cache.users[uid] = current } }
    for id in try ids(uid: uid) {
      let state = Self.state(file(id: id, uid: uid))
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
        let data = try? Self.read(file(id: id, uid: uid))
        let stored = data.flatMap { try? JSONDecoder().decode(StoredEntry.self, from: $0) }
        let name = stored.flatMap {
          try? JSONDecoder().decode(StoredEntry.Details.self, from: $0.details).name
        }
        damaged.append(DamagedEntry(id: id, name: name.flatMap { Self.id($0) == id ? $0 : nil }))
      }
    }
    return (details.sorted { $0.name < $1.name }, damaged.sorted { $0.id < $1.id })
  }

  func ids(uid: uid_t) throws -> [String] {
    try FileManager.default.contentsOfDirectory(atPath: entries(uid).path)
      .filter { $0.hasSuffix(".json") }.map { String($0.dropLast(5)) }
  }

  func contains(_ name: String, uid: uid_t) -> Bool { Self.exists(file(name, uid: uid)) }

  /// Without `replacing`, an existing entry is never touched.
  package func write(_ entry: StoredEntry, name: String, uid: uid_t, replacing: Bool) throws {
    try write(JSONEncoder().encode(entry), to: file(name, uid: uid), replacing: replacing)
  }

  func delete(id: String, uid: uid_t) throws {
    try reached(.deleting)
    guard unlink(file(id: id, uid: uid).path) == 0 else { throw Failure("Cannot delete the entry") }
    try reached(.deleted)
    try Self.flush(entries(uid))
  }

  // MARK: Keys and history

  /// Refuses to replace the unlocking key while entries exist, because only that key opens them.
  package func enroll(_ keys: UserKeys, uid: uid_t) throws {
    try Self.makeFolder(user(uid))
    try Self.makeFolder(entries(uid))
    guard try ids(uid: uid).isEmpty else {
      throw Failure("Entries exist. Replace only the Touch ID key")
    }
    try save(keys, uid: uid)
  }

  /// After fingerprints change. Every entry stays readable.
  func replaceSigning(_ key: Data, handle: Data, uid: uid_t) throws {
    let old = try keys(uid: uid)
    try save(
      UserKeys(
        signing: key, signingHandle: handle, unlocking: old.unlocking,
        unlockingHandle: old.unlockingHandle), uid: uid)
  }

  private func save(_ keys: UserKeys, uid: uid_t) throws {
    try write(
      JSONEncoder().encode(keys), to: user(uid).appendingPathComponent("keys.json"), replacing: true)
  }

  /// How many key records and entries can be read, for all users.
  func readable() throws -> Int {
    try FileManager.default.contentsOfDirectory(atPath: root.appendingPathComponent("users").path)
      .compactMap { uid_t($0) }.reduce(0) { count, uid in
        guard (try? keys(uid: uid)) != nil else { return count }
        return count + 1 + (try all(uid: uid).entries.count)
      }
  }

  func isEnrolled(uid: uid_t) -> Bool {
    Self.exists(user(uid).appendingPathComponent("keys.json"))
  }

  func keys(uid: uid_t) throws -> UserKeys {
    let file = user(uid).appendingPathComponent("keys.json")
    guard Self.exists(file) else { throw Failure("The service is not set up for this user") }
    try Self.verifyFolder(user(uid))
    try Self.verifyFolder(entries(uid))
    guard let keys = try? JSONDecoder().decode(UserKeys.self, from: Self.read(file)) else {
      throw Failure("This user's key record is damaged")
    }
    return keys
  }

  /// Names and outcomes only.
  package func record(_ action: String, _ names: [String], _ result: String, uid: uid_t) throws {
    let date = ISO8601DateFormatter().string(from: Date())
    let lines = Data(names.map { "\(date) \(action) \($0) \(result)\n" }.joined().utf8)
    let log = user(uid).appendingPathComponent("history.log")
    var info = stat()
    if lstat(log.path, &info) == 0, info.st_size + off_t(lines.count) > historyLimit {
      guard rename(log.path, log.appendingPathExtension("old").path) == 0 else {
        throw Failure("Cannot open the service history")
      }
    }
    let flags = O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK
    let fd = open(log.path, flags, 0o600)
    guard fd >= 0 else { throw Failure("Cannot open the service history") }
    defer { close(fd) }
    try Self.verify(fd)
    let written = lines.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
    guard written == lines.count else { throw Failure("Cannot write the service history") }
  }

  package func history(uid: uid_t) throws -> Data {
    let log = user(uid).appendingPathComponent("history.log")
    return try [log.appendingPathExtension("old"), log].reduce(into: Data()) {
      if Self.exists($1) { $0 += try Self.read($1, limit: historyLimit) }
    }
  }

  // MARK: Grants

  /// Every grant that can be read, and the IDs of those that cannot. `complete` fails instead if
  /// a grant may only be unreadable for now.
  func grants(uid: uid_t, complete: Bool = false) throws -> (
    rules: [AccessRule], damaged: [String]
  ) {
    var rules: [AccessRule] = []
    var damaged: [String] = []
    for id in try names(in: grantFolder(uid)) {
      do {
        let data = try Self.read(grantFolder(uid).appendingPathComponent(id + ".json"))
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

  package func save(_ rule: AccessRule, uid: uid_t) throws {
    try Self.makeFolder(grantFolder(uid))
    try write(
      GrantFormat.encode(rule),
      to: grantFolder(uid).appendingPathComponent(rule.id.uuidString + ".json"), replacing: false)
  }

  func deleteGrant(_ id: String, uid: uid_t) throws {
    guard unlink(grantFolder(uid).appendingPathComponent(id + ".json").path) == 0 else {
      throw Failure("Cannot remove a grant")
    }
    try Self.flush(grantFolder(uid))
  }

  // MARK: Unresolved changes

  private static let maximumUnresolved = 1000

  /// One file for each attempt, named after the change, the entry and the attempt.
  func unresolved(uid: uid_t) throws -> [String] { try names(in: unresolvedFolder(uid)) }

  /// Written before a change is sent, so that a crash cannot hide it.
  func remember(_ attempt: String, uid: uid_t) throws {
    let folder = unresolvedFolder(uid)
    try Self.makeFolder(folder)
    let old = try unresolved(uid: uid)
    if old.count >= Self.maximumUnresolved {
      func age(_ name: String) -> Int {
        var info = stat()
        lstat(folder.appendingPathComponent(name + ".json").path, &info)
        return info.st_mtimespec.tv_sec
      }
      if let oldest = old.min(by: { age($0) < age($1) }) {
        try forget([oldest], uid: uid)
        try? record("forgot-old-warning", ["service"], "success", uid: uid)
      }
    }
    try write(
      Data("{}".utf8), to: folder.appendingPathComponent(attempt + ".json"), replacing: false)
  }

  /// Copies the warnings of an entry that is getting a new name. Returns the old ones.
  func carryUnresolved(from old: String, to new: String, uid: uid_t) throws -> [String] {
    let (from, to) = ("-\(Self.id(old))-", "-\(Self.id(new))-")
    let attempts = try unresolved(uid: uid).filter { $0.contains(from) }
    for attempt in attempts {
      let name = attempt.replacingOccurrences(of: from, with: to) + ".json"
      try write(
        Data("{}".utf8), to: unresolvedFolder(uid).appendingPathComponent(name), replacing: true)
    }
    return attempts
  }

  func forget(_ attempts: [String], uid: uid_t) throws {
    guard !attempts.isEmpty else { return }
    for attempt in attempts {
      unlink(unresolvedFolder(uid).appendingPathComponent(attempt + ".json").path)
    }
    try Self.flush(unresolvedFolder(uid))
  }

  // MARK: Files

  private func grantFolder(_ uid: uid_t) -> URL { user(uid).appendingPathComponent("grants") }
  private func unresolvedFolder(_ uid: uid_t) -> URL {
    user(uid).appendingPathComponent("unresolved")
  }

  /// Sorted, without the extension. Empty if nothing was saved there yet.
  private func names(in folder: URL) throws -> [String] {
    guard Self.exists(folder) else { return [] }
    try Self.verifyFolder(folder)
    return try FileManager.default.contentsOfDirectory(atPath: folder.path)
      .filter { $0.hasSuffix(".json") }.map { String($0.dropLast(5)) }.sorted()
  }

  private func user(_ uid: uid_t) -> URL { root.appendingPathComponent("users/\(uid)") }
  private func entries(_ uid: uid_t) -> URL { user(uid).appendingPathComponent("entries") }

  private func file(id: String, uid: uid_t) -> URL {
    entries(uid).appendingPathComponent(id + ".json")
  }

  /// Throws `Damaged` only for content or permissions that are wrong. A temporary problem, such
  /// as too many open files, is a normal failure, because deleting would then lose a good entry.
  private func load(_ id: String, uid: uid_t) throws -> Entry {
    let file = file(id: id, uid: uid)
    guard Self.exists(file) else { throw Failure("Unknown entry") }
    let data = try Self.read(file)
    guard let stored = try? JSONDecoder().decode(StoredEntry.self, from: data), stored.version == 1,
      let details = try? JSONDecoder().decode(StoredEntry.Details.self, from: stored.details),
      details.uid == uid, Self.id(details.name) == id
    else { throw Damaged() }
    return Entry(details: details, stored: stored, fingerprint: Data(SHA256.hash(data: data)))
  }

  private static func state(_ file: URL) -> Cache.File? {
    var info = stat()
    guard lstat(file.path, &info) == 0 else { return nil }
    return Cache.File(
      inode: info.st_ino, mode: info.st_mode, links: info.st_nlink, owner: info.st_uid,
      size: info.st_size, modified: [info.st_mtimespec.tv_sec, info.st_mtimespec.tv_nsec],
      changed: [info.st_ctimespec.tv_sec, info.st_ctimespec.tv_nsec])
  }

  private static func exists(_ file: URL) -> Bool {
    var info = stat()
    return lstat(file.path, &info) == 0
  }

  private static func makeFolder(_ folder: URL) throws {
    if mkdir(folder.path, 0o700) == 0 {
      try flush(folder.deletingLastPathComponent())
    } else if errno != EEXIST {
      throw Failure("Cannot create the service folder")
    }
    try verifyFolder(folder)
  }

  private static func verifyFolder(_ folder: URL) throws {
    var info = stat()
    guard lstat(folder.path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
      info.st_uid == geteuid(), info.st_mode & 0o077 == 0
    else { throw Failure("Unsafe service folder") }
  }

  private static func verify(_ fd: Int32) throws {
    var info = stat()
    guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_nlink == 1,
      info.st_uid == geteuid(), info.st_mode & 0o077 == 0
    else { throw Damaged() }
  }

  private static func read(_ file: URL, limit: Int = Wire.limit) throws -> Data {
    let fd = open(file.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
    if fd < 0 && errno == ELOOP { throw Damaged() }
    guard fd >= 0 else { throw Failure("Cannot read a service file") }
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    try verify(fd)
    var info = stat()
    guard fstat(fd, &info) == 0, info.st_size <= limit else { throw Damaged() }
    return try handle.readToEnd() ?? Data()
  }

  private static func flush(_ folder: URL) throws {
    let fd = open(folder.path, O_RDONLY | O_CLOEXEC)
    guard fd >= 0 else { throw Failure("Cannot save a service folder") }
    defer { close(fd) }
    guard fcntl(fd, F_FULLFSYNC) == 0 || fsync(fd) == 0 else {
      throw Failure("Cannot save a service folder")
    }
  }

  /// The new content is safely on disk before it takes the final name.
  private func write(_ data: Data, to file: URL, replacing: Bool) throws {
    let folder = file.deletingLastPathComponent()
    let temporary = folder.appendingPathComponent(".tmp-\(UUID().uuidString)").path
    let fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
    guard fd >= 0 else { throw Failure("Cannot write a service file") }
    defer { unlink(temporary) }
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    do {
      try handle.write(contentsOf: data)
      if fcntl(fd, F_FULLFSYNC) != 0 { try handle.synchronize() }
      try handle.close()
    } catch { throw Failure("Cannot write a service file") }
    try reached(.written)
    guard renamex_np(temporary, file.path, replacing ? 0 : UInt32(RENAME_EXCL)) == 0 else {
      throw Failure(errno == EEXIST ? "That name already exists" : "Cannot save a service file")
    }
    try reached(.placed)
    do { try Self.flush(folder) } catch {
      throw Failure("Saved, but it may not survive a power failure. Check it before continuing")
    }
  }
}
