#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
import Foundation

/// One user's encrypted vault. Without the index key, only the key file can be read.
package final class SealedVault {
  /// A credential as it was read.
  package struct Credential {
    package let id: String
    package let details: StoredEntry.Details
    package let stored: StoredEntry
    /// The stricter of what was saved with the value and what is in the note.
    package let limits: Limits
    /// Nil if the note is missing, damaged or too new. The credential then asks every time.
    package let note: Note?
    /// Identifies the exact file, so that an approval applies only to that file.
    package let fingerprint: Data
  }
  /// A credential that cannot be used.
  package struct Problem: Equatable {
    package enum Reason: Equatable {
      case damaged, newer, repeated
      /// Perhaps only for now, so it must not be treated as damaged.
      case unreadable
    }
    package let id: String
    /// From its note, or from the record if only the name is the problem.
    package let name: String?
    package let reason: Reason
  }
  /// A credential in a list, without its encrypted value.
  package struct Item {
    package let id: String
    package let details: StoredEntry.Details
    package let limits: Limits
    package let note: Note?
  }
  private struct Cached {
    let record: FileState, note: FileState?
    let item: Item
  }

  package let folder: URL
  private let files: any Files
  private let uid: UserID
  var reached: (SaveStep) throws -> Void = { _ in }
  private var key: SymmetricKey?
  private var cache: [String: Cached] = [:]
  /// For tests.
  private(set) var recordsRead = 0
  var historyLimit = 1_048_576
  var maximumUnresolved = 1000

  private static let settingsID = String(repeating: "0", count: 32)

  package init(folder: URL, files: any Files, uid: UserID) {
    self.folder = folder
    self.files = files
    self.uid = uid
  }

  private var records: URL { folder.appendingPathComponent("records") }
  private var notes: URL { folder.appendingPathComponent("notes") }
  private var keyFiles: [URL] { ["key", "key.copy"].map { folder.appendingPathComponent($0) } }
  private var settingsFile: URL { folder.appendingPathComponent("settings") }

  // MARK: Key

  package var exists: Bool { files.exists(folder) }
  package var isUnlocked: Bool { key != nil }

  /// Makes a new vault. Fails if anything is there, because a lost key would lose its content.
  package func create(unlocking: Data, handle: Data, settings: Settings) throws {
    try files.makeFolder(folder)
    try files.makeFolder(records)
    try files.makeFolder(notes)
    // Empty folders are what an interrupted attempt leaves. Anything else could belong to a vault.
    let content = try [folder, records, notes].flatMap { try files.list($0) }
    guard content.allSatisfy({ ["records", "notes"].contains($0) || $0.hasPrefix(".tmp-") }) else {
      throw Failure("There is a vault already")
    }
    let (file, key) = try IndexKey.create(unlocking: unlocking, handle: handle)
    for copy in keyFiles { try write(file, to: copy, replacing: false) }
    self.key = key
    try save(settings)
  }

  /// What the user's chip needs to open the vault. Each copy that can be read, the first one first.
  package func locks() throws -> [IndexKey] {
    try files.checkFolder(folder)
    var newer = false
    var problem: Error?
    var found: [IndexKey] = []
    for copy in keyFiles {
      do {
        let key = try IndexKey(file: read(copy))
        if !found.contains(key) { found.append(key) }
      } catch is NeedsNewerVersion { newer = true } catch is Damaged {} catch {
        if files.exists(copy) { problem = error }
      }
    }
    if found.isEmpty, newer { throw NeedsNewerVersion() }
    if found.isEmpty, let problem { throw problem }
    guard !found.isEmpty else {
      throw Failure("The key of the vault is damaged. Restore your credentials from a backup")
    }
    return found
  }

  /// `derived` is what the chip made from `lock`. If this fails, try the next lock. Repairs a damaged
  /// copy of the key file.
  package func unlock(_ lock: IndexKey, with derived: Data) throws {
    let key = try lock.open(with: derived)
    for folder in [records, notes] { try files.checkFolder(folder) }
    guard try opensSomething(key) else { throw Failure("This key belongs to another vault") }
    self.key = key
    // One good copy is enough. The next start tries again.
    try? repair(with: lock)
  }

  /// Whether a key fits what is in this vault. A new vault has nothing to compare it with.
  private func opensSomething(_ key: SymmetricKey) throws -> Bool {
    var found = false
    for (folder, kinds) in [(notes, [.note]), (records, [.credential, .grant, .unresolved])]
      as [(URL, [Record.Kind])]
    {
      for id in try ids(in: folder) {
        found = true
        guard let data = try? read(folder.appendingPathComponent(id)) else { continue }
        if kinds.contains(where: { (try? Record.open(data, $0, id: id, key: key)) != nil }) { return true }
      }
    }
    return !found
  }

  /// How many keys and credentials there are, judged only by what can be read without the key. An
  /// update compares this, and must not have to wait until the user opens the vault.
  package func readable() throws -> Int {
    guard (try? locks()) != nil else { return 0 }
    return 1
      + (try ids(in: records).filter { id in
        do {
          let line = try Record.split(read(records.appendingPathComponent(id))).line
          return line.kind == .credential && line.id == id
        } catch is Damaged { return false } catch is NeedsNewerVersion { return false }
      }.count)
  }

  /// Replaces a damaged copy with the one that has just opened the vault. A copy that belongs to
  /// another vault or needs a newer version stays, because it could be the only one of its kind.
  private func repair(with lock: IndexKey) throws {
    var unreadable: Set<URL> = []
    let copies = keyFiles.map { file -> Data? in
      guard files.exists(file) else { return nil }
      do { return try read(file) } catch {
        if !(error is Damaged) { unreadable.insert(file) }
        return nil
      }
    }
    guard let good = copies.first(where: { $0.flatMap { try? IndexKey(file: $0) } == lock }) ?? nil
    else { return }
    for (file, content) in zip(keyFiles, copies) where content != good && !unreadable.contains(file) {
      if let content {
        do { guard try IndexKey(file: content).id == lock.id else { continue } } catch is NeedsNewerVersion {
          continue
        } catch {}
      }
      try write(good, to: file, replacing: true)
    }
  }

  package func lock() {
    key = nil
    cache = [:]
  }

  private func opened() throws -> SymmetricKey {
    guard let key else { throw Failure("The vault is locked") }
    return key
  }

  // MARK: Settings

  package func settings() throws -> Settings {
    let key = try opened()
    do {
      guard files.exists(settingsFile) else { throw Damaged() }
      return try Settings.decode(
        Record.open(read(settingsFile), .settings, id: Self.settingsID, key: key))
    } catch is Damaged {
      throw Failure("The settings of the vault are damaged. Run secret service enroll")
    }
  }

  package func save(_ settings: Settings) throws {
    try settings.limits.check()
    try write(
      Record.seal(Record.encode(settings), .settings, id: Self.settingsID, key: opened()),
      to: settingsFile, replacing: true)
  }

  // MARK: Credentials

  /// Every credential, and those that cannot be used. A name that two records have belongs to
  /// neither.
  package func all() throws -> (items: [Item], problems: [Problem]) {
    let key = try opened()
    var items: [Item] = []
    var problems: [Problem] = []
    var current: [String: Cached] = [:]
    for id in try ids(in: records) {
      let state = files.state(records.appendingPathComponent(id))
      let noteState = files.state(notes.appendingPathComponent(id))
      if let saved = cache[id], saved.record == state, saved.note == noteState {
        items.append(saved.item)
        current[id] = saved
        continue
      }
      recordsRead += 1
      do {
        let data = try read(records.appendingPathComponent(id))
        switch try Record.split(data).line.kind {
        case .credential: break
        // `grants` and `unresolved` check these. With a note, it was a credential.
        case .grant, .unresolved:
          if noteState == nil { continue }
          throw Damaged()
        case .key, .settings, .note, .history, .last: throw Damaged()
        }
        let found = try load(id, data: data, key: key)
        let item = Item(id: id, details: found.details, limits: found.limits, note: found.note)
        items.append(item)
        if let state { current[id] = Cached(record: state, note: noteState, item: item) }
      } catch is Damaged {
        problems.append(Problem(id: id, name: (try? note(id))?.name, reason: .damaged))
      } catch is NeedsNewerVersion {
        problems.append(Problem(id: id, name: (try? note(id))?.name, reason: .newer))
      } catch {
        // Its own problem, so that a bad place on the disk does not hold up the others.
        problems.append(Problem(id: id, name: (try? note(id))?.name, reason: .unreadable))
      }
    }
    cache = current
    let count = Dictionary(grouping: items, by: \.details.name).mapValues(\.count)
    for item in items where count[item.details.name]! > 1 {
      problems.append(Problem(id: item.id, name: item.details.name, reason: .repeated))
    }
    items = items.filter { count[$0.details.name] == 1 }
    return (items.sorted { $0.details.name < $1.details.name }, problems.sorted { $0.id < $1.id })
  }

  package func credential(_ name: String) throws -> Credential {
    let all = try all()
    if let problem = all.problems.first(where: { $0.name == name }) {
      switch problem.reason {
      case .damaged: throw Failure("\(name) is damaged")
      case .newer: throw Failure("\(name) needs a newer version of secret")
      case .unreadable: throw Failure("\(name) cannot be read now. Try again")
      case .repeated: throw Failure("Two credentials have the name \(name), so neither can be used")
      }
    }
    guard let item = all.items.first(where: { $0.details.name == name }) else {
      throw Failure("Unknown entry")
    }
    return try credential(id: item.id)
  }

  package func credential(id: String) throws -> Credential {
    let key = try opened()
    let file = try file(id, in: records)
    guard files.exists(file) else { throw Failure("Unknown entry") }
    do { return try load(id, data: read(file), key: key) } catch is Damaged {
      throw Failure("This entry is damaged")
    } catch is NeedsNewerVersion {
      throw Failure("This entry needs a newer version of secret")
    }
  }

  private func load(_ id: String, data: Data, key: SymmetricKey) throws -> Credential {
    let content = try Record.open(data, .credential, id: id, key: key)
    let (stored, details) = try StoredEntry.decode(content, uid: uid)
    let note = try readableNote(id)
    var limits = note.map { details.limits.stricter($0.limits) } ?? details.limits
    if note == nil || production(details.name) || EntryKind(rule: details.rule) == .code {
      (limits.mode, limits.minutes) = (.ask, nil)
    }
    return Credential(
      id: id, details: details, stored: stored, limits: limits, note: note,
      fingerprint: Data(SHA256.hash(data: data)))
  }

  /// Saves a new credential, and its note after it. Without the note it would ask every time.
  @discardableResult
  package func add(_ value: String, details: StoredEntry.Details, for recipient: Data) throws -> String {
    try checkFree(details.name)
    let id = Record.newID()
    try write(entry(value, details: details, for: recipient), id: id, replacing: false)
    try save(Note(name: details.name, limits: details.limits), id: id)
    return id
  }

  /// Replaces the value or the details, after an approval. The limits in the note become the new ones.
  package func replace(
    _ id: String, value: String, details: StoredEntry.Details, for recipient: Data
  ) throws {
    let old = try credential(id: id)
    if old.details.name != details.name { try checkFree(details.name) }
    // An agent was allowed to use the old name.
    if old.details.name != details.name { try deleteGrants(of: id) }
    try write(entry(value, details: details, for: recipient), id: id, replacing: true)
    var note = old.note ?? Note(name: details.name, limits: details.limits)
    note.name = details.name
    note.limits = details.limits
    try save(note, id: id)
  }

  /// The kind follows the rule, which can change.
  private func entry(_ value: String, details: StoredEntry.Details, for recipient: Data) throws
    -> StoredEntry
  {
    var details = details
    if let kind = details.kind, kind != .decoy { details.kind = Kind(rule: details.rule) }
    return try StoredEntry(value, details: details, for: recipient)
  }

  private func write(_ entry: StoredEntry, id: String, replacing: Bool) throws {
    let content = try Record.encode(entry)
    let data = try Record.seal(content, .credential, id: id, key: opened())
    // What cannot be read again must never replace a good value.
    guard data.count <= Wire.limit, (try? StoredEntry.decode(content, uid: uid)) != nil else {
      throw Failure("This credential cannot be saved")
    }
    try write(
      data,
      to: records.appendingPathComponent(id), replacing: replacing)
  }

  /// A name also stays taken while its record is damaged or needs a newer version.
  package func checkFree(_ name: String) throws {
    let all = try all()
    guard !all.items.contains(where: { $0.details.name == name }),
      !all.problems.contains(where: { $0.name == name })
    else { throw Failure("\(name) already exists") }
    guard !all.problems.contains(where: { $0.name == nil && $0.reason == .unreadable }) else {
      throw Failure("A credential cannot be read now, so its name is not known. Try again")
    }
  }

  /// Removes the credential and the access that agents have to it, then its note.
  package func delete(_ id: String) throws {
    _ = try file(id, in: records)
    try deleteGrants(of: id)
    try reached(.deleting)
    try deleteRecord(id)
    try reached(.deleted)
    try? files.delete(notes.appendingPathComponent(id))
    try files.flush(notes)
  }

  private func deleteGrants(of id: String) throws {
    for grant in try grants().grants where grant.credential == id { try deleteRecord(grant.id) }
  }

  private func deleteRecord(_ id: String) throws {
    let file = try file(id, in: records)
    do { try files.delete(file) } catch {
      throw Failure("Cannot delete the entry")
    }
    try files.flush(records)
  }

  // MARK: Notes

  /// Nil if it is missing, damaged or too new. A note that cannot be read only for now is an error,
  /// because replacing it would lose what it says.
  private func readableNote(_ id: String) throws -> Note? {
    do { return try note(id) } catch is Damaged { return nil } catch is NeedsNewerVersion { return nil }
  }

  /// Throws `Damaged` if it is missing, because every credential has one.
  package func note(_ id: String) throws -> Note {
    let file = try file(id, in: notes)
    guard files.exists(file) else { throw Damaged() }
    return try Note.decode(Record.open(read(file), .note, id: id, key: opened()))
  }

  package func save(_ note: Note, id: String) throws {
    try note.limits.check()
    try write(
      Record.seal(Record.encode(note), .note, id: id, key: opened()),
      to: file(id, in: notes), replacing: true)
  }

  // MARK: Grants and changes with an unknown result

  package func grants() throws -> (
    grants: [(id: String, credential: String, rule: AccessRule)], damaged: [String]
  ) {
    var grants: [(id: String, credential: String, rule: AccessRule)] = []
    var damaged: [String] = []
    let key = try opened()
    for id in try ids(in: records) {
      do {
        let data = try read(records.appendingPathComponent(id))
        guard try Record.split(data).line.kind == .grant else { continue }
        let saved = try Record.decode(
          SavedGrant.self, from: Record.open(data, .grant, id: id, key: key), fields: SavedGrant.fields)
        guard let rule = try? GrantFormat.decode(saved.grant), (try? rule.validateRule()) != nil else {
          throw Damaged()
        }
        grants.append((id, saved.credential, rule))
      } catch is Damaged { damaged.append(id) } catch is NeedsNewerVersion { damaged.append(id) }
    }
    return (grants, damaged)
  }

  @discardableResult
  package func save(_ rule: AccessRule, credential: String) throws -> String {
    let id = Record.newID()
    let content = try Record.encode(
      SavedGrant(credential: credential, grant: GrantFormat.encode(rule)))
    try write(
      Record.seal(content, .grant, id: id, key: opened()), to: records.appendingPathComponent(id),
      replacing: false)
    return id
  }

  package func deleteGrant(_ id: String) throws { try deleteRecord(id) }

  /// The oldest first. `damaged` are warnings that cannot be read, so their credential is not known.
  package func unresolved() throws -> (attempts: [String], damaged: [String]) {
    let found = try attempts()
    return (found.saved.map(\.attempt), found.damaged)
  }

  private func attempts() throws -> (
    saved: [(id: String, attempt: String, created: Int)], damaged: [String]
  ) {
    let key = try opened()
    var found: [(id: String, attempt: String, created: Int)] = []
    var damaged: [String] = []
    for id in try ids(in: records) {
      let data: Data
      do { data = try read(records.appendingPathComponent(id)) } catch is Damaged { continue }
      guard (try? Record.split(data).line.kind) == .unresolved else { continue }
      do {
        let saved = try Record.decode(
          SavedAttempt.self, from: Record.open(data, .unresolved, id: id, key: key),
          fields: SavedAttempt.fields)
        found.append((id, saved.attempt, saved.created))
      } catch { damaged.append(id) }
    }
    return (found.sorted { ($0.created, $0.id) < ($1.created, $1.id) }, damaged)
  }

  /// Written before a change is sent, so that a crash cannot hide it. Returns warnings that had to go.
  @discardableResult
  package func remember(_ attempt: String, created: Int = StoredEntry.Details.now()) throws -> [String] {
    let old = try attempts().saved
    let id = Record.newID()
    try write(
      Record.seal(
        Record.encode(SavedAttempt(attempt: attempt, created: created)), .unresolved, id: id,
        key: opened()), to: records.appendingPathComponent(id), replacing: false)
    let removed = old.prefix(max(0, old.count - maximumUnresolved + 1))
    for one in removed { try deleteRecord(one.id) }
    return removed.map(\.attempt)
  }

  package func forget(_ attempts: [String]) throws {
    for one in try self.attempts().saved where attempts.contains(one.attempt) { try deleteRecord(one.id) }
  }

  // MARK: History

  private func sealedHistory() throws -> SealedHistory {
    SealedHistory(
      folder: folder.appendingPathComponent("history"), files: files, key: try opened(),
      partLimit: historyLimit)
  }

  package func record(_ lines: [String]) throws { try sealedHistory().add(lines) }

  /// The lines, and warnings if any are missing or damaged.
  package func history() throws -> (lines: [String], warnings: [String]) {
    let report = try sealedHistory().read()
    var warnings: [String] = []
    if report.damaged > 0 { warnings.append("\(report.damaged) damaged") }
    if report.missing > 0 { warnings.append("\(report.missing) missing") }
    if report.unknownEnd { warnings.append("the newest lines may be missing") }
    return (report.lines, warnings)
  }

  // MARK: Files

  /// Removes what an interrupted write or deletion left behind. Never a credential.
  package func clean() throws {
    for folder in [folder, records, notes, folder.appendingPathComponent("history")] {
      for file in (try? files.list(folder)) ?? [] where file.hasPrefix(".tmp-") {
        try? files.delete(folder.appendingPathComponent(file))
      }
    }
    let known = Set(try ids(in: records))
    for id in try ids(in: notes) where !known.contains(id) {
      try? files.delete(notes.appendingPathComponent(id))
    }
  }

  /// Refuses an ID that could lead out of the folder.
  private func file(_ id: String, in folder: URL) throws -> URL {
    guard Record.isID(id) else { throw Failure("Unknown entry") }
    return folder.appendingPathComponent(id)
  }

  private func ids(in folder: URL) throws -> [String] {
    try files.checkFolder(folder)
    return try files.list(folder).filter(Record.isID).sorted()
  }

  private func read(_ file: URL) throws -> Data { try files.read(file, limit: Wire.limit) }

  private func write(_ data: Data, to file: URL, replacing: Bool) throws {
    try files.write(data, to: file, replacing: replacing, reached: reached)
  }
}
