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
    /// Nil if the note is missing, damaged or too new. The credential then asks every time, and the
    /// prompt says that its limits are unknown.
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
      /// The same, but only for its note. The credential itself is good.
      case settings
    }
    package let id: String
    /// From its note, or from the record if only the name is the problem.
    package let name: String?
    package let reason: Reason
    /// It could be gone in a moment.
    var isTemporary: Bool { reason == .unreadable || reason == .settings }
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

  package private(set) var folder: URL
  private let files: any Files
  private let uid: UserID
  var reached: (SaveStep) throws -> Void = { _ in }
  private var key: SymmetricKey?
  private var cache: [String: Cached] = [:]
  /// Records that are not credentials, so that thousands of credentials are not read to find them.
  private var others: [String: (state: FileState, kind: Record.Kind)] = [:]
  /// While a vault is being made, its files are put safely on disk all at once at the end.
  var isPreparing = false
  /// Opens every value on a computer without a chip. Only while the vault is unlocked.
  private(set) var software: P256.KeyAgreement.PrivateKey?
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
  private var lockFiles: [URL] { ["lock", "lock.copy"].map { folder.appendingPathComponent($0) } }
  private var triesFile: URL { folder.appendingPathComponent("tries") }
  private var alertsFile: URL { folder.appendingPathComponent("alerts") }
  private var moreAlertsFile: URL { folder.appendingPathComponent("alerts.more") }
  private var browsersFile: URL { folder.appendingPathComponent("browsers") }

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
    guard
      content.allSatisfy({ ["records", "notes", "lock", "lock.copy"].contains($0) || $0.hasPrefix(".tmp-") })
    else {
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

  /// Whether no copy of the key can ever be opened. False if one only cannot be read now.
  func hasLostKey() -> Bool {
    keyFiles.allSatisfy { copy in
      do { _ = try IndexKey(file: read(copy)) } catch { return error is Damaged || !files.exists(copy) }
      return false
    }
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

  // MARK: Without a security chip

  /// The newest undamaged one for the key of this vault, or nil if a chip opens it. An older one counts
  /// only if the newest is damaged, because then the older passphrase is better than none.
  func passphraseLock() throws -> PassphraseLock? {
    guard lockFiles.contains(where: files.exists) else { return nil }
    let keys = try locks().map(\.unlocking)
    let found = try lockFiles.compactMap { file -> PassphraseLock? in
      do { return try PassphraseLock(file: read(file)) } catch is Damaged { return nil } catch {
        if files.exists(file) { throw error }
        return nil
      }
    }
    guard let newest = found.filter({ keys.contains($0.unlocking) }).max(by: { $0.number < $1.number }) else {
      throw Failure("The key of the vault is damaged. Restore your credentials from a backup")
    }
    return newest
  }

  /// One file after the other, so that one of them is always complete. Fails only if nothing was changed,
  /// because one new file already counts. Returns whether both are there.
  @discardableResult
  func save(_ lock: PassphraseLock) throws -> Bool {
    var saved = 0
    for file in lockFiles {
      do {
        if (try? read(file)) != lock.file { try write(lock.file, to: file, replacing: true) }
      } catch {
        guard (try? read(file)) == lock.file else {
          if saved == 0 { throw error }
          continue
        }
      }
      saved += 1
    }
    return saved == lockFiles.count
  }

  func unlock(_ lock: PassphraseLock, with private: P256.KeyAgreement.PrivateKey) throws {
    for index in try locks() where index.unlocking == lock.unlocking {
      guard let derived = try? Self.derive(index.lock, with: `private`, for: .index),
        (try? unlock(index, with: derived)) != nil
      else { continue }
      software = `private`
      // Finishes an interrupted change. The next start tries again.
      _ = try? save(lock)
      return
    }
    throw Failure("The vault could not be opened")
  }

  private static func derive(
    _ lock: Data, with key: P256.KeyAgreement.PrivateKey, for purpose: Lock.Purpose
  ) throws -> Data {
    try Lock.key(key.publicKey, lock: lock, for: purpose) { try key.sharedSecretFromKeyAgreement(with: $0) }
  }

  /// What a chip would make from an entry's lock, or nil if this vault has a chip.
  func entryKey(_ lock: Data) throws -> Data? {
    try software.map { try Self.derive(lock, with: $0, for: .entry) }
  }

  /// Whether a key fits what is in this vault. A new vault has nothing to compare it with.
  private func opensSomething(_ key: SymmetricKey) throws -> Bool {
    if let data = try? read(settingsFile),
      (try? Record.open(data, .settings, id: Self.settingsID, key: key)) != nil
    {
      return true
    }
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

  /// How many credentials there are, including damaged ones. Needs no key.
  package func count() throws -> Int {
    let found = try ids(in: records).filter { id in
      if files.exists(notes.appendingPathComponent(id)) { return true }
      let kind = try? Record.split(read(records.appendingPathComponent(id))).line.kind
      return kind == nil || kind == .credential
    }
    let aside =
      files.exists(damagedFolder) ? try files.list(damagedFolder).filter { $0.hasPrefix("entry-") } : []
    return found.count + aside.count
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
    software = nil
    forgetCache()
  }

  func forgetCache() {
    cache = [:]
    others = [:]
  }

  /// Whether everything in it can be opened, right after it was made from the files of v0.7.0.
  func isComplete() throws -> Bool {
    let all = try all()
    return try all.problems.isEmpty && all.items.allSatisfy { $0.note != nil } && grants().damaged.isEmpty
      && unresolved().damaged.isEmpty && history().warnings.isEmpty && (try? settings()) != nil
  }

  /// Takes the place of the files of v0.7.0. The name of the folder is what counts.
  func move(to new: URL) throws {
    var settings = try settings()
    settings.moved = StoredEntry.Details.now()
    try save(settings)
    try files.rename(folder, to: new)
    folder = new
    try files.flush(new.deletingLastPathComponent())
  }

  private func opened() throws -> SymmetricKey {
    guard let key else { throw Failure("The vault is locked") }
    return key
  }

  // MARK: Settings

  /// Nil if they are damaged or missing.
  func settingsOrNil() throws -> Settings? {
    let key = try opened()
    guard files.exists(settingsFile) else { return nil }
    do {
      return try Settings.decode(
        Record.open(read(settingsFile), .settings, id: Self.settingsID, key: key))
    } catch is Damaged { return nil }
  }

  package func settings() throws -> Settings {
    guard let settings = try settingsOrNil() else {
      throw Failure("The settings of the vault are damaged. Run \(Words.enroll)")
    }
    return settings
  }

  /// How often a wrong passphrase was tried since the last right one. Not encrypted, because it is also
  /// needed while the vault is locked.
  func wrongTries() throws -> Int {
    guard files.exists(triesFile) else { return 0 }
    do {
      let (line, _, rest) = try Record.split(read(triesFile))
      guard line.kind == .tries, line.id == Self.settingsID, rest.isEmpty,
        let wrong = line.values["wrong"].flatMap(Int.init), wrong >= 0
      else { throw Damaged() }
      return wrong
    } catch is Damaged {
      // Losing the count must not give more tries.
      return 1000
    }
  }

  func save(wrongTries: Int) throws {
    let line = Record.Line(kind: .tries, id: Self.settingsID, values: ["wrong": String(wrongTries)])
    try write(Record.line(line), to: triesFile, replacing: true)
  }

  package func save(_ settings: Settings) throws {
    try settings.limits.check()
    try write(
      Record.seal(Record.encode(settings), .settings, id: Self.settingsID, key: opened()),
      to: settingsFile, replacing: true)
  }

  // MARK: Browsers

  func browsers() throws -> [Browser] {
    let key = try opened()
    guard files.exists(browsersFile) else { return [] }
    return try Browsers.decode(Record.open(read(browsersFile), .browsers, id: Self.settingsID, key: key))
  }

  func save(_ browsers: [Browser]) throws {
    let content = try Record.encode(Browsers(browsers: browsers))
    try write(
      Record.seal(content, .browsers, id: Self.settingsID, key: opened()), to: browsersFile, replacing: true)
  }

  // MARK: Alerts about decoys

  /// The user has to know if they are damaged, but that must not keep new ones from being saved. `unread`
  /// has the files that cannot be read now or need a newer version.
  func alerts() throws -> (all: Alerts, unread: [URL], damaged: [URL]) {
    let key = try opened()
    var all = Alerts()
    var unread: [URL] = []
    var damaged: [URL] = []
    for file in [alertsFile, moreAlertsFile] where files.exists(file) {
      do {
        all.add(try Alerts.decode(Record.open(read(file), .alerts, id: Self.settingsID, key: key)))
      } catch is Damaged {
        all.lost = true
        damaged.append(file)
      } catch { unread.append(file) }
    }
    return (all, unread, damaged)
  }

  /// Never replaces or deletes a file that could not be read. What is new then waits in the other one.
  /// Which one is used, and its size, must not depend on what is in them.
  func save(_ alerts: Alerts, unread: [URL]) throws {
    guard let file = [alertsFile, moreAlertsFile].first(where: { !unread.contains($0) }) else {
      throw Failure("The alerts about decoys can be neither read nor saved. Run secret decoy clear")
    }
    // Without `reached`, which is for the steps of a change to a credential.
    try files.write(
      Record.seal(alerts.encoded(), .alerts, id: Self.settingsID, key: opened()), to: file, replacing: true
    ) { _ in }
    guard file == alertsFile, !unread.contains(moreAlertsFile), files.exists(moreAlertsFile) else { return }
    // A failure must be known, because these would count again each time.
    try files.delete(moreAlertsFile)
    try files.flush(folder)
  }

  /// Only after the user agreed to do without them, or they would be mentioned for ever. Damaged ones too,
  /// because nothing can replace a folder, and no credential could be used again.
  func setAlertsAside(unread: Bool, damaged: Bool) throws {
    let found = try alerts()
    let aside = (unread ? found.unread : []) + (damaged ? found.damaged : [])
    guard !aside.isEmpty else { return }
    try files.makeFolder(damagedFolder)
    for file in aside {
      try files.rename(file, to: damagedFolder.appendingPathComponent("alerts-" + Record.newID()))
    }
    try files.flush(damagedFolder)
    try files.flush(folder)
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
      if let state, noteState == nil, others[id]?.state == state { continue }
      recordsRead += 1
      do {
        let data = try read(records.appendingPathComponent(id))
        switch try Record.split(data).line.kind {
        case .credential: break
        // `grants` and `unresolved` check these. With a note, it was a credential.
        case .grant, .unresolved:
          guard noteState == nil, let state else { throw Damaged() }
          let kind = try Record.split(data).line.kind
          // Otherwise nobody would know that a warning is gone.
          if kind == .unresolved { _ = try attempt(id, data, key) }
          others[id] = (state, kind)
          continue
        case .key, .lock, .settings, .tries, .alerts, .browsers, .note, .history, .last: throw Damaged()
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
        if let details = try? details(id, key: key) {
          problems.append(Problem(id: id, name: details.name, reason: .settings))
        } else {
          problems.append(Problem(id: id, name: (try? note(id))?.name, reason: .unreadable))
        }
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

  package func credential(_ name: String) throws -> Credential { try credentials([name])[0] }

  /// Looks through the vault only once, because a backup can have thousands.
  func credentials(_ names: [String]) throws -> [Credential] {
    guard !names.isEmpty else { return [] }
    let all = try all()
    let ids = Dictionary(all.items.map { ($0.details.name, $0.id) }) { first, _ in first }
    return try names.map { name in
      if let problem = all.problems.first(where: { $0.name == name }) {
        switch problem.reason {
        case .damaged: throw Failure("\(name) is damaged")
        case .newer: throw Failure("\(name) needs a newer version of secret")
        case .unreadable: throw Failure("\(name) cannot be read now. Try again")
        case .settings: throw Failure("The settings of \(name) cannot be read now. Try again")
        case .repeated: throw Failure("Two credentials have the name \(name), so neither can be used")
        }
      }
      guard let id = ids[name] else { throw Failure("Unknown entry") }
      return try credential(id: id)
    }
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

  /// What the record says, without its note.
  private func details(_ id: String, in folder: URL? = nil, key: SymmetricKey) throws
    -> StoredEntry.Details
  {
    let file = folder?.appendingPathComponent("entry-" + id) ?? records.appendingPathComponent(id)
    return try StoredEntry.decode(Record.open(read(file), .credential, id: id, key: key), uid: uid).details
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

  /// Saves a new credential after its note, because without the note its limits would be unknown. A note
  /// alone means nothing.
  @discardableResult
  package func add(_ value: String, details: StoredEntry.Details, for recipient: Data) throws -> String {
    try add(entry(value, details: details, for: recipient))
  }

  /// `like` is the note of the credential that this one copies under another name. If that one has none,
  /// neither may this one, so that it does not allow more.
  @discardableResult
  func add(
    _ entry: StoredEntry, like old: Note? = nil, limits: Limits? = nil, expires: String? = nil,
    withNote: Bool = true
  ) throws -> String {
    let details = try decode(entry)
    // While a vault is being made, two entries cannot have one name, because their files had it.
    if !isPreparing { try checkFree(details.name) }
    let id = Record.newID()
    if withNote {
      var note = old ?? Note(name: details.name, limits: details.limits)
      note.name = details.name
      if let limits { note.limits = limits }
      if let expires { note.expires = expires }
      try save(note, id: id)
    }
    try write(entry, id: id, replacing: false)
    return id
  }

  /// Replaces the value or the details, after an approval.
  package func replace(
    _ id: String, value: String, details: StoredEntry.Details, for recipient: Data,
    limits: Limits? = nil
  ) throws {
    var details = details
    if let limits { details.limits = limits }
    try replace(id, with: entry(value, details: details, for: recipient), limits: limits)
  }

  /// Without `limits`, those in the note stay, because the approval said nothing about them. A
  /// missing note stays missing, because a new one could not say which programs were allowed.
  func replace(_ id: String, with entry: StoredEntry, limits: Limits? = nil) throws {
    let details = try decode(entry)
    let old = try credential(id: id)
    if old.details.name != details.name { try checkFree(details.name) }
    // An agent was allowed to use the old name.
    if old.details.name != details.name { try deleteGrants(of: id) }
    try write(entry, id: id, replacing: true)
    guard var note = old.note ?? limits.map({ Note(name: details.name, limits: $0) }) else { return }
    note.name = details.name
    if let limits { note.limits = limits }
    try save(note, id: id)
  }

  /// The kind follows the rule, which can change.
  private func entry(_ value: String, details: StoredEntry.Details, for recipient: Data) throws
    -> StoredEntry
  {
    var details = details
    details.followRule()
    return try StoredEntry(value, details: details, for: recipient)
  }

  /// What cannot be read again must never replace a good value.
  private func decode(_ entry: StoredEntry) throws -> StoredEntry.Details {
    guard let found = try? StoredEntry.decode(Record.encode(entry), uid: uid) else {
      throw Failure("This credential cannot be saved")
    }
    return found.details
  }

  private func write(_ entry: StoredEntry, id: String, replacing: Bool) throws {
    let data = try Record.seal(Record.encode(entry), .credential, id: id, key: opened())
    guard data.count <= Wire.limit else { throw Failure("This credential cannot be saved") }
    try write(
      data,
      to: records.appendingPathComponent(id), replacing: replacing)
  }

  /// A name also stays taken while its record is damaged or needs a newer version.
  package func checkFree(_ name: String) throws {
    let all = try all()
    guard !all.items.contains(where: { $0.details.name == name }),
      !all.problems.contains(where: { $0.name == name }), try !isOldDamaged(name)
    else { throw Failure("\(name) already exists") }
    guard !all.problems.contains(where: { $0.name == nil && $0.reason == .unreadable }) else {
      throw Failure("A credential cannot be read now, so its name is not known. Try again")
    }
  }

  /// Removes the credential and the access that agents have to it, then its note.
  func delete(_ file: Place) throws {
    switch file {
    case .record(let id): try delete(id)
    case .old(let id):
      do { try files.delete(damagedFolder.appendingPathComponent("entry-" + id)) } catch {
        throw Failure("Cannot delete the entry")
      }
      try files.flush(damagedFolder)
      if Record.isID(id) { try deleteNote(id) }
    }
  }

  /// For a file that stays unreadable, which would block backups and more. Its content does not matter
  /// here, so nobody can tell what it was. It is kept and allows nothing. If it can be read again, it
  /// comes back by itself, but without the access that agents had.
  func setAside(_ id: String) throws {
    let file = try file(id, in: records)
    for grant in try grants().grants where grant.credential == id { try deleteRecord(grant.id) }
    try files.makeFolder(damagedFolder)
    try files.rename(file, to: damagedFolder.appendingPathComponent("entry-" + id))
    try files.flush(damagedFolder)
    try files.flush(records)
  }

  /// The same for its note. The credential then asks every time, until the user chooses again.
  func setSettingsAside(_ id: String) throws {
    let file = try file(id, in: notes)
    try files.makeFolder(damagedFolder)
    try files.rename(file, to: damagedFolder.appendingPathComponent("note-" + id))
    try files.flush(damagedFolder)
    try files.flush(notes)
  }

  /// Brings back what was set aside and can be read again. A credential comes back only if its name is
  /// free, and then asks every time. An agent's access was meant to end, so it is deleted.
  func takeBack() throws {
    // A problem with one keeps no other away.
    for id in try setAsideIDs() { try? takeBack(id) }
  }

  private func takeBack(_ id: String) throws {
    let file = damagedFolder.appendingPathComponent("entry-" + id)
    switch try kindOfSetAside(id) {
    case .credential:
      try checkFree(details(id, in: damagedFolder, key: opened()).name)
      try deleteGrants(of: id)
      do {
        if var note = try readableNote(id), note.limits.mode != .ask {
          (note.limits.mode, note.limits.minutes) = (.ask, nil)
          try save(note, id: id)
        }
      } catch { try setSettingsAside(id) }
    case .grant:
      try files.delete(file)
      return try files.flush(damagedFolder)
    default: break
    }
    try files.rename(file, to: records.appendingPathComponent(id))
    try files.flush(records)
    try files.flush(damagedFolder)
  }

  /// Throws `Damaged` if it is nothing that this vault wrote.
  private func kindOfSetAside(_ id: String) throws -> Record.Kind {
    let data = try read(damagedFolder.appendingPathComponent("entry-" + id))
    let kind = try Record.split(data).line.kind
    guard [.credential, .grant, .unresolved].contains(kind) else { throw Damaged() }
    _ = try Record.open(data, kind, id: id, key: opened())
    return kind
  }

  /// Whether something in it could still be good. Needs no key.
  func hasSetAside() -> Bool { (try? setAsideIDs().isEmpty) != true }

  /// Files of this vault. Those of v0.7.0 have longer names.
  private func setAsideIDs() throws -> [String] {
    guard files.exists(damagedFolder) else { return [] }
    try files.checkFolder(damagedFolder)
    return try files.list(damagedFolder).filter { $0.hasPrefix("entry-") }
      .map { String($0.dropFirst(6)) }.filter(Record.isID).sorted()
  }

  private func deleteNote(_ id: String) throws {
    try? files.delete(notes.appendingPathComponent(id))
    let aside = damagedFolder.appendingPathComponent("note-" + id)
    if files.exists(aside) {
      try? files.delete(aside)
      try files.flush(damagedFolder)
    }
    try files.flush(notes)
  }

  package func delete(_ id: String) throws {
    _ = try file(id, in: records)
    try deleteGrants(of: id)
    try reached(.deleting)
    try deleteRecord(id)
    try reached(.deleted)
    try deleteNote(id)
  }

  private func deleteGrants(of id: String) throws {
    for grant in try grants(complete: true).grants where grant.credential == id { try deleteRecord(grant.id) }
  }

  private func deleteRecord(_ id: String) throws {
    let file = try file(id, in: records)
    do { try files.delete(file) } catch {
      throw Failure("Cannot delete the entry")
    }
    try files.flush(records)
  }

  // MARK: Finding files

  /// Where a request for one entry leads.
  enum Place: Equatable {
    case record(String)
    /// A damaged file of v0.7.0, by its old name.
    case old(String)
  }

  /// `id` is a hash of a name, or what a list of damaged entries reported.
  func resolve(_ id: String) throws -> Place {
    if Record.isID(id), files.exists(records.appendingPathComponent(id)) { return .record(id) }
    let all = try all()
    if let item = all.items.first(where: { Vault.id($0.details.name) == id }) { return .record(item.id) }
    if let problem = all.problems.first(where: { $0.name.map { Vault.id($0) == id } ?? false }) {
      if problem.reason == .repeated { throw Failure("Two credentials have this name") }
      return .record(problem.id)
    }
    guard try oldDamagedEntries().contains(where: { $0.id == id }) else { throw Failure("Unknown entry") }
    return .old(id)
  }

  func name(of place: Place) -> String? {
    guard case .record(let id) = place else { return nil }
    return (try? credential(id: id).details.name) ?? (try? note(id).name)
  }

  func contains(_ name: String) throws -> Bool {
    let all = try all()
    return try all.items.contains { $0.details.name == name } || all.problems.contains { $0.name == name }
      || isOldDamaged(name)
  }

  private func isOldDamaged(_ name: String) throws -> Bool {
    let id = Vault.id(name)
    return try oldDamagedEntries().contains { $0.id == id }
  }

  /// Identifies the exact file, so that an approval applies only to it.
  /// With `settingAside`, also one that cannot be read, because that keeps the file.
  func fingerprint(of place: Place, settingAside: Bool = false) throws -> (hash: Data, damaged: Bool) {
    let file: URL
    switch place {
    case .old(let id): file = damagedFolder.appendingPathComponent("entry-" + id)
    case .record(let id):
      let problem = try all().problems.first { $0.id == id }
      if problem == nil { return (try credential(id: id).fingerprint, false) }
      // Deleting it could lose a good credential.
      if problem?.reason == .newer { throw Failure("This entry needs a newer version of secret") }
      if problem?.reason == .unreadable, !settingAside {
        throw Failure("This entry cannot be read now. Try again")
      }
      if problem?.reason == .settings, !settingAside {
        throw Failure("The settings of this entry cannot be read now. Try again")
      }
      file = (problem?.reason == .settings ? notes : records).appendingPathComponent(id)
    }
    guard let info = files.state(file) else { throw Failure("Unknown entry") }
    let content = (try? read(file)) ?? Data()
    let facts = "\(info.file) \(info.mode) \(info.size) \(info.modified)"
    return (Data(SHA256.hash(data: Data(facts.utf8) + content)), true)
  }

  // MARK: Damaged files of v0.7.0

  private var damagedFolder: URL { folder.appendingPathComponent("damaged") }

  func keepDamaged(_ name: String, _ content: Data) throws {
    try files.makeFolder(damagedFolder)
    try write(content, to: damagedFolder.appendingPathComponent(name), replacing: false)
  }

  func keepsDamaged(_ name: String, _ content: Data) -> Bool {
    (try? read(damagedFolder.appendingPathComponent(name))) == content
  }

  func oldDamagedEntries() throws -> [DamagedEntry] {
    guard files.exists(damagedFolder) else { return [] }
    try files.checkFolder(damagedFolder)
    return try files.list(damagedFolder).filter { $0.hasPrefix("entry-") }.sorted().map { file in
      let id = String(file.dropFirst(6))
      if Record.isID(id) { return try setAsideEntry(id) }
      let data = try? read(damagedFolder.appendingPathComponent(file))
      let stored = data.flatMap { try? JSONDecoder().decode(StoredEntry.self, from: $0) }
      let name = stored.flatMap {
        try? JSONDecoder().decode(StoredEntry.Details.self, from: $0.details).name
      }
      return DamagedEntry(id: id, name: name.flatMap { Vault.id($0) == id ? $0 : nil })
    }
  }

  /// Those that are known to be decoys.
  func decoysSetAside() throws -> Set<String> {
    let key = try opened()
    return try Set(setAsideIDs().filter { (try? details($0, in: damagedFolder, key: key))?.kind == .decoy })
  }

  private func setAsideEntry(_ id: String) throws -> DamagedEntry {
    let name = (try? note(id))?.name
    do {
      let isCredential = try kindOfSetAside(id) == .credential
      let details = isCredential ? try details(id, in: damagedFolder, key: opened()) : nil
      return DamagedEntry(id: id, name: details?.name ?? name, reason: .setAside)
    } catch is Damaged {
      return DamagedEntry(id: id, name: name)
    } catch {
      return DamagedEntry(id: id, name: name, reason: .setAside)
    }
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

  /// `complete` fails instead if a grant may only be unreadable for now.
  package func grants(complete: Bool = false) throws -> (
    grants: [(id: String, credential: String, rule: AccessRule)], damaged: [String]
  ) {
    var grants: [(id: String, credential: String, rule: AccessRule)] = []
    var damaged: [String] = []
    let key = try opened()
    // What has a note is a credential, whatever is left of it.
    for id in try ids(of: .grant) where !files.exists(notes.appendingPathComponent(id)) {
      do {
        let data = try read(records.appendingPathComponent(id))
        guard try Record.split(data).line.kind == .grant else { continue }
        let saved = try Record.decode(
          SavedGrant.self, from: Record.open(data, .grant, id: id, key: key), fields: SavedGrant.fields)
        guard let rule = try? GrantFormat.decode(saved.grant), (try? rule.validateRule()) != nil else {
          throw Damaged()
        }
        grants.append((id, saved.credential, rule))
        if let state = files.state(records.appendingPathComponent(id)) { others[id] = (state, .grant) }
      } catch {
        guard error is Damaged || error is NeedsNewerVersion || !complete else { throw error }
        damaged.append(id)
      }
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

  /// Also ends one that cannot be read. If nothing shows that it was a grant, it could be a credential,
  /// so it is set aside, where it allows nothing and can still be deleted by name.
  package func deleteGrant(_ id: String) throws {
    let file = try file(id, in: records)
    guard files.exists(file) else { return }
    let kind: Record.Kind?
    do { kind = try Record.split(read(file)).line.kind } catch {
      if error is Damaged || error is NeedsNewerVersion {
        kind = nil
      } else if wasGrant(id) {
        // Access must end, even if the file cannot be read now.
        kind = .grant
      } else {
        // Perhaps something else that is good again in a moment.
        throw Failure("A file that could be an agent's access cannot be read now. Run this again")
      }
    }
    if kind == .grant { return try deleteRecord(id) }
    guard kind == nil, !files.exists(notes.appendingPathComponent(id)) else { throw Failure("Not a grant") }
    try setAside(id)
  }

  /// Whether the same content was a grant when it could be read.
  private func wasGrant(_ id: String) -> Bool {
    guard let old = others[id], let now = files.state(records.appendingPathComponent(id)) else {
      return false
    }
    return old.kind == .grant && old.state.file == now.file && old.state.size == now.size
      && old.state.modified == now.modified
  }

  /// Needs no key.
  func deleteAllGrants() throws {
    for id in try ids(in: records) where !files.exists(notes.appendingPathComponent(id)) {
      let kind: Record.Kind?
      do { kind = try Record.split(read(records.appendingPathComponent(id))).line.kind } catch is Damaged {
        continue
      } catch is NeedsNewerVersion { continue }
      if kind == .grant { try deleteRecord(id) }
    }
  }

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
    for id in try ids(of: .unresolved) {
      let data: Data
      do { data = try read(records.appendingPathComponent(id)) } catch is Damaged { continue }
      guard (try? Record.split(data).line.kind) == .unresolved else { continue }
      do {
        let saved = try attempt(id, data, key)
        found.append((id, saved.attempt, saved.created))
      } catch { damaged.append(id) }
    }
    return (found.sorted { ($0.created, $0.id) < ($1.created, $1.id) }, damaged)
  }

  private func attempt(_ id: String, _ data: Data, _ key: SymmetricKey) throws -> SavedAttempt {
    try Record.decode(
      SavedAttempt.self, from: Record.open(data, .unresolved, id: id, key: key),
      fields: SavedAttempt.fields)
  }

  /// Written before a change is sent, so that a crash cannot hide it. Returns warnings that had to go.
  /// One that only gets another name pushes out no others.
  @discardableResult
  package func remember(
    _ attempt: String, created: Int = StoredEntry.Details.now(), isNew: Bool = true
  ) throws -> [String] {
    let old = isPreparing || !isNew ? [] : try attempts().saved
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
    // What was set aside can come back, and then needs its note.
    let known = Set(try ids(in: records) + setAsideIDs())
    for id in try ids(in: notes) where !known.contains(id) {
      try? files.delete(notes.appendingPathComponent(id))
    }
  }

  /// Records that are of this kind, or whose kind is not known yet.
  private func ids(of kind: Record.Kind) throws -> [String] {
    try ids(in: records).filter { id in
      let state = files.state(records.appendingPathComponent(id))
      if let other = others[id], other.state == state { return other.kind == kind }
      return cache[id] == nil || cache[id]?.record != state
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
    if isPreparing { return try files.place(data, to: file) }
    try files.write(data, to: file, replacing: replacing, reached: reached)
  }
}
