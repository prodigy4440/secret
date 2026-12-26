#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
import Foundation

/// The vault is encrypted, and the user's chip has not opened it since the service started.
package struct Locked: Error { package init() {} }

/// Everything the service stores, for every user. Uses the files of v0.7.0, or the encrypted vault once
/// a user has one.
package struct Vault: Sendable {
  typealias Step = SaveStep
  typealias Entry = PlainVault.Entry

  /// Vaults that this service has opened or prepared.
  private final class Known: @unchecked Sendable {
    let lock = NSLock()
    var users: [UserID: SealedVault] = [:]
    var aside: [UserID: SealedVault] = [:]
    /// Who has a vault that v0.7.0 did not touch, while the update that brought this version back can still
    /// fail. Then v0.7.0 goes on, and what it changes has to be noticed.
    var unsettled: Set<UserID> = []
    /// History lines from while a vault was locked.
    var unwritten: [UserID: [String]] = [:]
  }
  var plain: PlainVault
  private let known = Known()
  /// Whether to give every user an encrypted vault. Off only in tests of the files of v0.7.0.
  let sealing: Bool
  /// Whether an update of the service can still be taken back.
  let isUpdating: @Sendable () -> Bool

  /// Makes the key of an entry from its lock, where the service itself has the key of the computer. Nil on a
  /// Mac, where only the user's chip can do that.
  package typealias EntryKey = @Sendable (_ lock: Data, _ uid: UserID) throws -> Data
  private let entryKey: EntryKey?

  package init(
    root: URL, files: any Files, cleaning: Bool, sealing: Bool = false,
    isUpdating: @escaping @Sendable () -> Bool = { false }, entryKey: EntryKey? = nil
  ) throws {
    self.entryKey = entryKey
    plain = try PlainVault(root: root, files: files, cleaning: cleaning)
    self.sealing = sealing
    self.isUpdating = isUpdating
  }

  package static func id(_ name: String) -> String {
    SHA256.hash(data: Data(name.utf8)).map { String(format: "%02x", $0) }.joined()
  }

  // For tests.
  var reached: (Step) throws -> Void {
    get { plain.reached }
    set { plain.reached = newValue }
  }
  var historyLimit: Int {
    get { plain.historyLimit }
    set { plain.historyLimit = newValue }
  }
  var filesRead: Int { plain.filesRead }
  func file(_ name: String, uid: UserID) -> URL { plain.file(name, uid: uid) }

  // MARK: Which one

  package static let sealedName = "vault"
  /// A converted vault that its user has not opened yet. The files of v0.7.0 are still the real ones.
  package static let arrivingName = "vault.new"

  private func folder(_ name: String, _ uid: UserID) -> URL {
    plain.user(uid).appendingPathComponent(name)
  }

  /// The user's encrypted vault, or nil if the files of v0.7.0 are used. Converts them first if needed.
  func sealed(_ uid: UserID) throws -> SealedVault? {
    try known.lock.withLock {
      if let vault = known.users[uid] {
        vault.reached = plain.reached
        if known.unsettled.contains(uid), !isUpdating() {
          // v0.7.0 cannot have run since, because this start of the service still goes on.
          try plain.cancelPrepared(uid: uid)
          known.unsettled.remove(uid)
          if vault.isUnlocked {
            // If this fails, access stays off until it succeeds.
            try? noticeOldVersion(vault, uid)
            try? vault.takeBack()
          }
        }
        return vault
      }
      if try !settleDowngrade(uid) { known.unsettled.insert(uid) }
      let vault: SealedVault
      if plain.files.exists(folder(Self.sealedName, uid)) {
        vault = SealedVault(folder: folder(Self.sealedName, uid), files: plain.files, uid: uid)
      } else if sealing, plain.isEnrolled(uid: uid) {
        vault = try plain.convert(uid: uid, to: folder(Self.arrivingName, uid))
      } else {
        return nil
      }
      vault.reached = plain.reached
      known.users[uid] = vault
      if plain.files.exists(folder(Self.asideName, uid)) {
        known.aside[uid] = SealedVault(
          folder: folder(Self.asideName, uid), files: plain.files, uid: uid)
      }
      return vault
    }
  }

  func aside(_ uid: UserID) -> SealedVault? { known.lock.withLock { known.aside[uid] } }

  func isArriving(_ vault: SealedVault) -> Bool {
    vault.folder.lastPathComponent == Self.arrivingName
  }

  /// Converts what every user has, so that an update notices a problem. One user's problem must not
  /// keep the service from the others.
  package func prepare() {
    for uid in (try? plain.users()) ?? [] { _ = try? sealed(uid) }
  }

  /// The user's vault, if it is encrypted and open.
  func open(_ uid: UserID) throws -> SealedVault? {
    guard let vault = try sealed(uid) else { return nil }
    // The vault checks its own folders.
    try plain.files.checkFolder(plain.user(uid))
    guard vault.isUnlocked else { throw Locked() }
    return vault
  }

  package func isSealed(uid: UserID) throws -> Bool { try sealed(uid) != nil }

  // MARK: Without a security chip

  /// What a typed passphrase is compared with. Also known while the vault is locked, if there is no chip.
  enum Checker: Equatable {
    case saved(SavedPassphrase)
    case lock(PassphraseLock)

    func accepts(_ passphrase: [UInt8]) throws -> Bool {
      switch self {
      case .saved(let saved): return try saved.accepts(passphrase)
      case .lock(let lock): return try lock.open(passphrase) != nil
      }
    }
  }

  func checker(uid: UserID) throws -> Checker? {
    if let lock = try passphraseLock(uid: uid) { return .lock(lock) }
    return try open(uid)?.settings().passphrase.map(Checker.saved)
  }

  func passphraseLock(uid: UserID) throws -> PassphraseLock? { try sealed(uid)?.passphraseLock() }
  func hasChip(uid: UserID) throws -> Bool { try passphraseLock(uid: uid) == nil }

  /// A new vault must not hide or replace anything.
  func checkCanCreate(uid: UserID) throws {
    guard !isEnrolled(uid: uid) else { throw Failure("There is a vault already") }
    guard plain.files.exists(plain.user(uid)) else { return }
    func names(_ name: String) throws -> [String] {
      let folder = folder(name, uid)
      return plain.files.exists(folder) ? try plain.files.list(folder) : []
    }
    let new = try names(Self.arrivingName)
    // An interrupted attempt wrote the lock first.
    let isOurs = !new.contains { $0.hasPrefix("key") } || new.contains { $0.hasPrefix("lock") }
    guard isOurs, try names("entries").isEmpty, try names("damaged").isEmpty,
      try plain.files.list(plain.user(uid)).allSatisfy({ !$0.hasPrefix(Self.asideName) })
    else { throw Failure("Files of an earlier vault are still there, so no new one was made") }
  }

  /// For somebody who has nothing here yet. Made completely under another name first.
  func create(_ lock: PassphraseLock, uid: UserID) throws {
    try checkCanCreate(uid: uid)
    try known.lock.withLock {
      let new = folder(Self.arrivingName, uid)
      if plain.files.exists(new) { try plain.files.removeAll(new) }
      try plain.files.makeFolder(plain.user(uid))
      try plain.files.makeFolder(new)
      let vault = SealedVault(folder: new, files: plain.files, uid: uid)
      guard try vault.save(lock) else { throw Failure("Cannot save a service file") }
      try vault.create(
        unlocking: lock.unlocking, handle: Data(), settings: Settings(signing: nil, signingHandle: nil))
      try plain.files.sync(new)
      try plain.files.rename(new, to: folder(Self.sealedName, uid))
      try plain.files.flush(plain.user(uid))
      known.users[uid] = nil
    }
  }

  /// Returns whether both copies were saved. The new passphrase counts in any case.
  func replace(_ lock: PassphraseLock, uid: UserID) throws -> Bool {
    guard let vault = try open(uid), let old = try vault.passphraseLock(), old.unlocking == lock.unlocking,
      old.number < lock.number
    else { throw Failure("The passphrase was changed. Try again") }
    return try vault.save(lock)
  }

  func unlock(_ lock: PassphraseLock, with key: P256.KeyAgreement.PrivateKey, uid: UserID) throws {
    guard let vault = try sealed(uid) else { throw Failure("There is no vault to open") }
    guard !vault.isUnlocked else { return }
    try vault.unlock(lock, with: key)
    try? vault.takeBack()
    try? vault.clean()
    let lines = known.lock.withLock { known.unwritten.removeValue(forKey: uid) } ?? []
    if !lines.isEmpty { try? vault.record(lines) }
  }

  /// For what happens while the vault may be locked. Then it is written after the next unlock, unless the
  /// service ends before.
  func recordAnyway(_ action: String, _ names: [String], _ result: String, uid: UserID) {
    do { try record(action, names, result, uid: uid) } catch is Locked {
      known.lock.withLock {
        let lines = known.unwritten[uid, default: []] + Self.lines(action, names, result)
        known.unwritten[uid] = lines.suffix(200)
      }
    } catch {}
  }

  private static func lines(_ action: String, _ names: [String], _ result: String) -> [String] {
    let date = ISO8601DateFormatter().string(from: Date())
    return names.map { "\(date) \(action) \($0) \(result)" }
  }

  /// The key that opens everything, for a new passphrase.
  func softwareKey(uid: UserID) throws -> P256.KeyAgreement.PrivateKey? { try open(uid)?.software }

  /// Without a chip, and where the service has the key of the computer, it opens entries itself. Then the
  /// client sends nothing.
  func entryKeys(_ given: [Data], for entries: [Entry], uid: UserID) throws -> [Data] {
    // An export opens its entries one by one afterwards.
    guard !given.isEmpty, let vault = try open(uid) else { return given }
    if vault.software != nil { return try entries.map { try vault.entryKey($0.stored.lock)! } }
    guard let entryKey else { return given }
    return try entries.map { try entryKey($0.stored.lock, uid) }
  }

  /// Users whose vault is open although nothing protects its key but the memory of the service.
  var openWithoutChip: Set<UserID> {
    known.lock.withLock { Set(known.users.filter { $0.value.software != nil }.keys) }
  }

  func hasOpenCredentials(uid: UserID) -> Bool {
    (try? open(uid)?.all().items.contains { $0.limits.mode == .open }) ?? false
  }

  func lock(uid: UserID) {
    known.lock.withLock { if known.users[uid]?.software != nil { known.users[uid]?.lock() } }
  }

  /// What the user's chip needs to open the vault.
  func locks(uid: UserID) throws -> [VaultLock] {
    guard let vault = try sealed(uid) else { return [] }
    let old = (try? aside(uid)?.locks()) ?? []
    return try (vault.locks() + old).map { VaultLock(lock: $0.lock, unlockingHandle: $0.handle) }
  }

  /// `keys` are what the chip made from the locks.
  func unlock(with keys: [Data], uid: UserID) throws {
    guard let vault = try sealed(uid) else { throw Failure("There is no vault to open") }
    guard !vault.isUnlocked else { return }
    for (lock, key) in try vault.locks().flatMap({ lock in keys.map { (lock, $0) } }) {
      do { try vault.unlock(lock, with: key) } catch { continue }
      // Only to tell what was left behind, so a problem with it does not matter.
      if let old = aside(uid), let locks = try? old.locks() {
        for (lock, key) in locks.flatMap({ lock in keys.map { (lock, $0) } }) where !old.isUnlocked {
          try? old.unlock(lock, with: key)
        }
      }
      if isArriving(vault) {
        // The files of v0.7.0 stay in use until the user's own chip has opened everything.
        guard (try? vault.isComplete()) == true else {
          // The next request makes it again.
          vault.lock()
          known.lock.withLock { known.users[uid] = nil }
          throw Failure(
            "The new vault could not be opened completely. Your credentials are unchanged. Try again")
        }
        try arrive(uid)
      } else {
        // If this fails, access stays off until it succeeds.
        try? noticeOldVersion(vault, uid)
        if !plain.isPrepared(uid: uid) { try? vault.takeBack() }
        try? vault.clean()
        forgetOldAfterAWhile(uid)
      }
      return
    }
    throw Failure("This \(Words.computer) could not open the vault. Run secret service status")
  }

  /// Makes a converted vault the real one, unless the update can still be taken back.
  private func arrive(_ uid: UserID) throws {
    guard let vault = try sealed(uid), isArriving(vault), vault.isUnlocked, !isUpdating() else { return }
    try plain.markStart(uid: uid)
    try vault.move(to: folder(Self.sealedName, uid))
  }

  /// Refuses a change that a failed update would lose.
  func checkReady(for request: ServiceRequest, uid: UserID) throws {
    guard let vault = try open(uid) else { return }
    if plain.isPrepared(uid: uid), request.changesVault {
      switch request {
      // Ending access must always work. v0.7.0 gets no access anyway.
      case .revoke, .cancelDowngrade: break
      default:
        throw Failure(
          "This is ready to go back to \(Words.olderVersion). To change something, run secret service downgrade --cancel"
        )
      }
    }
    guard isArriving(vault) else { return }
    try arrive(uid)
    guard !isArriving(vault) || !request.changesVault else {
      throw Failure("The update of the service is not finished. Try again in a moment")
    }
  }

  // MARK: Files of v0.7.0 that are kept for a while

  static let keptSeconds = 14 * 86_400

  private func forgetOldAfterAWhile(_ uid: UserID) {
    // An update counts these files before and after.
    guard !isUpdating(), let vault = try? open(uid), let moved = try? vault.settings().moved,
      StoredEntry.Details.now() / 1000 - moved / 1000 > Self.keptSeconds,
      (try? checkOldFiles(vault, uid)) != nil
    else { return }
    // Their names are readable. An older vault stays if it could have the only copy of a credential,
    // because only the user decides about that.
    let isKnown = areOldVaultsKnown(uid) && (try? namesLeftBehind(uid: uid)) == []
    try? forgetOld(uid: uid, withVaults: isKnown)
  }

  private func oldVaults(_ uid: UserID) throws -> [String] {
    try plain.files.list(plain.user(uid)).filter { $0.hasPrefix(Self.asideName) }
  }

  func hasOldFiles(uid: UserID) throws -> Bool {
    try plain.files.list(plain.user(uid)).contains { ![Self.sealedName, Self.arrivingName].contains($0) }
  }

  /// Whether `namesLeftBehind` can name everything that only an older vault has. Those with a number are
  /// never opened.
  func areOldVaultsKnown(_ uid: UserID) -> Bool {
    guard let names = try? oldVaults(uid) else { return false }
    if names.isEmpty { return true }
    guard names == [Self.asideName], let old = aside(uid), old.isUnlocked, !old.hasSetAside(),
      let all = try? old.all()
    else { return false }
    return all.problems.isEmpty
  }

  /// Whether the user can be told everything that would be lost.
  func areOldFilesKnown(uid: UserID) throws -> Bool {
    guard let vault = try open(uid) else { return true }
    return areOldVaultsKnown(uid) && (try? checkUnnamedOldFiles(vault, uid)) != nil
  }

  /// Deletes the files that v0.7.0 left. They must not outlive their usefulness, because the names in
  /// them are readable.
  func forgetOld(uid: UserID, withVaults: Bool = true) throws {
    guard let vault = try open(uid), !isArriving(vault), !plain.isPrepared(uid: uid) else {
      throw Failure("Nothing to delete")
    }
    // These files also show that v0.7.0 was started.
    try checkNoticed(vault, uid)
    try plain.removeAll(uid: uid)
    guard withVaults else { return }
    known.lock.withLock { known.aside[uid] = nil }
    for name in try oldVaults(uid) {
      try plain.files.removeAll(folder(name, uid))
    }
  }

  /// A changed or deleted credential must not come back with the old files.
  /// Another credential with this name, which was `created` at another time, stays, and so does every
  /// copy if the time is not known. Nobody was asked about those, and `namesLeftBehind` names them.
  private func dropOld(_ name: String, created: Int?, _ uid: UserID) throws {
    guard !plain.isPrepared(uid: uid) else { throw Failure("This is ready to go back to v0.7.0") }
    let copy = try? plain.entry(name, uid: uid)
    if let created, copy?.details.created == created { try plain.delete(id: Self.id(name), uid: uid) }
    for rule in (try? plain.grants(uid: uid).rules) ?? [] where rule.name == name {
      try plain.deleteGrant(rule.id.uuidString, uid: uid)
    }
    // A problem with the vault that v0.7.0 replaced must not keep anyone from the one in use.
    guard let created, let aside = aside(uid), aside.isUnlocked, let items = try? aside.all().items else {
      return
    }
    for item in items
    where item.details.name == name && item.details.created == created {
      try aside.delete(.record(item.id))
    }
  }

  // MARK: Entries

  func entry(_ name: String, uid: UserID) throws -> Entry { try entries([name], uid: uid)[0] }

  /// In the order of `names`.
  func entries(_ names: [String], uid: UserID) throws -> [Entry] {
    guard let vault = try open(uid) else { return try names.map { try plain.entry($0, uid: uid) } }
    return try vault.credentials(names).map { found in
      Entry(
        id: found.id, details: found.details, stored: found.stored, fingerprint: found.fingerprint,
        limits: found.limits, isComplete: found.note != nil)
    }
  }

  /// Identifies the exact file, readable or not, so an approval applies only to that file. `id` is a
  /// hash of the name, or what `all` reports for a damaged entry.
  func fingerprint(id: String, uid: UserID, settingAside: Bool = false) throws
    -> (hash: Data, damaged: Bool)
  {
    guard let vault = try open(uid) else { return try plain.fingerprint(id: id, uid: uid) }
    return try vault.fingerprint(of: vault.resolve(id), settingAside: settingAside)
  }

  func problem(id: String, uid: UserID) throws -> DamagedEntry? {
    try all(uid: uid).damaged.first { $0.id == id }
  }

  func setAside(_ entry: DamagedEntry, uid: UserID) throws {
    guard let vault = try open(uid) else { throw Failure("Unknown entry") }
    if entry.reason == .settings {
      try vault.setSettingsAside(entry.id)
    } else {
      try vault.setAside(entry.id)
    }
  }

  func all(uid: UserID) throws -> (entries: [StoredEntry.Details], damaged: [DamagedEntry]) {
    guard let vault = try open(uid) else { return try plain.all(uid: uid) }
    let all = try vault.all()
    let damaged =
      try all.problems.map { problem -> DamagedEntry in
        let reason: DamagedEntry.Reason?
        switch problem.reason {
        case .damaged: reason = nil
        case .newer: reason = .newer
        case .unreadable: reason = .unreadable
        case .settings: reason = .settings
        case .repeated: reason = .repeated
        }
        return DamagedEntry(id: problem.id, name: problem.name, reason: reason)
      } + vault.oldDamagedEntries()
    return (all.items.map(\.details), damaged)
  }

  /// What a list shows of each entry, by name.
  func listed(uid: UserID) throws -> (entries: [IsolatedEntry], damaged: [DamagedEntry]) {
    let all = try all(uid: uid)
    let items = try open(uid)?.all().items ?? []
    let found = Dictionary(items.map { ($0.details.name, $0) }) { first, _ in first }
    let entries = all.entries.map { details in
      var entry = IsolatedEntry(
        name: details.name, description: details.description, rule: details.rule,
        modified: details.modified, username: details.username)
      entry.sites = details.sites
      if let item = found[details.name] {
        (entry.mode, entry.minutes) = (item.limits.mode, item.limits.minutes)
        entry.programs = item.limits.programs
        (entry.expires, entry.since) = (item.note?.expires, item.note?.since)
        (entry.used, entry.use) = (item.note?.used, item.note?.use)
      }
      return entry
    }
    return (entries, all.damaged)
  }

  /// How many entries the user has, including damaged ones. Works while the vault is locked.
  func count(uid: UserID) throws -> Int {
    try sealed(uid)?.count() ?? plain.ids(uid: uid).count
  }

  func contains(_ name: String, uid: UserID) throws -> Bool {
    guard let vault = try open(uid) else { return plain.contains(name, uid: uid) }
    return try vault.contains(name)
  }

  /// Without `replacing`, an existing entry is never touched. `old` is the name of the entry that this
  /// one renames, or without `replacing` copies.
  package func write(
    _ entry: StoredEntry, name: String, uid: UserID, replacing: Bool, old: String? = nil,
    limits: Limits? = nil, expires: String? = nil
  ) throws {
    guard let vault = try open(uid) else {
      return try plain.write(entry, name: name, uid: uid, replacing: replacing)
    }
    let details = try JSONDecoder().decode(StoredEntry.Details.self, from: entry.details)
    guard details.name == name else { throw Failure("Unexpected name") }
    if replacing {
      let current = try vault.credential(old ?? name)
      try dropOld(old ?? name, created: current.details.created, uid)
      try vault.replace(current.id, with: entry, limits: limits)
    } else {
      let note = try old.map { try vault.credential($0).note } ?? nil
      try vault.add(
        entry, like: note, limits: limits, expires: expires,
        withNote: old == nil || note != nil || limits != nil)
    }
  }

  func delete(id: String, uid: UserID) throws {
    guard let vault = try open(uid) else { return try plain.delete(id: id, uid: uid) }
    let file = try vault.resolve(id)
    // Without a name, nobody can tell which older copy belongs to it. Those are named as left behind.
    if let name = vault.name(of: file) {
      var created: Int?
      if case .record(let id) = file { created = try? vault.credential(id: id).details.created }
      try dropOld(name, created: created, uid)
    }
    if case .old(let id) = file, plain.contains(id: id, uid: uid) { try plain.delete(id: id, uid: uid) }
    try vault.delete(file)
  }

  /// Whether an entry, named as in `delete`, has this name.
  func isEntry(_ id: String, named name: String, uid: UserID) throws -> Bool {
    if Self.id(name) == id { return true }
    guard let vault = try open(uid) else { return false }
    return try vault.name(of: vault.resolve(id)) == name
  }

  // MARK: Limits, dates and uses

  private func modern(_ uid: UserID) throws -> SealedVault {
    guard let vault = try open(uid) else {
      throw Failure("This needs the encrypted vault, which this service does not use yet")
    }
    return vault
  }

  /// Changes only the note, which needs no key of the entry. Without a note it fails, because only an
  /// approved change may decide what a new one says.
  private func changeNote(_ name: String, uid: UserID, _ change: (inout Note) -> Void) throws {
    let id = try useNote(name, uid: uid) { _ in }
    guard var note = try modern(uid).credential(name).note else { throw Failure("Unknown entry") }
    change(&note)
    try modern(uid).save(note, id: id)
  }

  /// Options of `secret edit` for damaged settings. Only passwords can be limited to programs.
  package static func repair(_ kind: EntryKind) -> String {
    kind == .password
      ? "--program PATH, or --mode ask, which drops any limit to certain programs" : "--mode ask"
  }

  @discardableResult
  private func useNote(_ name: String, uid: UserID, _ use: (Note) -> Void) throws -> String {
    let vault = try modern(uid)
    let found = try vault.credential(name)
    guard let note = found.note else {
      throw Failure(
        "The settings of \(name) are damaged. Choose again, with secret edit \(name) "
          + Self.repair(EntryKind(rule: found.details.rule)))
    }
    use(note)
    return found.id
  }

  func tighten(_ name: String, to limits: Limits, uid: UserID) throws {
    try changeNote(name, uid: uid) { $0.limits = limits }
  }

  /// Empty if there is none. Fails if the settings are damaged.
  func expiry(_ name: String, uid: UserID) throws -> String {
    var expires = ""
    try useNote(name, uid: uid) { expires = $0.expires ?? "" }
    return expires
  }

  func expire(_ name: String, date: String, uid: UserID) throws {
    try changeNote(name, uid: uid) { $0.expires = date.isEmpty ? nil : date }
  }

  /// `isNotice` is for uses that nobody approved.
  func used(_ name: String, use: String, program: String?, isNotice: Bool, uid: UserID) throws {
    // An approval told the user about damaged settings, and must not replace them.
    guard let vault = try open(uid), try vault.credential(name).note != nil else { return }
    let now = StoredEntry.Details.now()
    try changeNote(name, uid: uid) {
      ($0.used, $0.use) = (now, use)
      guard isNotice else { return }
      var uses = $0.uses ?? Uses(count: 0, first: now, last: now, use: use)
      (uses.count, uses.last, uses.use, uses.program) = (uses.count + 1, now, use, program)
      $0.uses = uses
    }
  }

  func notices(uid: UserID) throws -> [Notice] {
    try open(uid)?.all().items.compactMap { item in
      item.note?.uses.map { Notice(name: item.details.name, uses: $0) }
    } ?? []
  }

  /// Only these, because others may have come since the user saw them.
  func clear(_ notices: [Notice], uid: UserID) throws {
    let now = try self.notices(uid: uid)
    for notice in notices where now.contains(notice) {
      try changeNote(notice.name, uid: uid) { $0.uses = nil }
    }
  }

  func defaultLimits(uid: UserID) throws -> Limits {
    try open(uid)?.settings().limits ?? .strictest
  }

  func setDefault(_ limits: Limits, uid: UserID) throws {
    let vault = try modern(uid)
    var settings = try vault.settings()
    (settings.mode, settings.minutes) = (limits.mode, limits.minutes)
    try vault.save(settings)
  }

  func checkModern(uid: UserID) throws { _ = try modern(uid) }

  func browsers(uid: UserID) throws -> [Browser] {
    let vault = try modern(uid)
    do { return try vault.browsers() } catch is NeedsNewerVersion {
      throw Failure("The list of browsers was saved by a newer version of secret")
    } catch is Damaged {
      throw Failure(
        "The list of browsers is damaged. Run secret browser remove --all, then connect them again")
    }
  }

  func save(_ browsers: [Browser], uid: UserID) throws { try modern(uid).save(browsers) }

  // MARK: Keys and history

  package func enroll(_ keys: UserKeys, uid: UserID) throws {
    guard !plain.files.exists(folder(Self.sealedName, uid)) else {
      throw Failure("Entries exist. Replace only the Touch ID key")
    }
    try plain.enroll(keys, uid: uid)
    known.lock.withLock { known.users[uid] = nil }
  }

  /// After fingerprints change. Every entry stays readable.
  package func replaceSigning(
    _ key: Data, handle: Data, kind: SecurityKey.Kind? = nil, uid: UserID
  ) throws {
    guard let vault = try open(uid) else {
      return try plain.replaceSigning(key, handle: handle, kind: kind, uid: uid)
    }
    try change(vault) { ($0.signing, $0.signingHandle, $0.signingKind) = (key, handle, kind) }
  }

  /// Damaged settings lose nothing else, so they are made again.
  private func change(_ vault: SealedVault, _ change: (inout Settings) throws -> Void) throws {
    var settings = Settings(signing: nil, signingHandle: nil)
    settings.moved = StoredEntry.Details.now()
    if let old = try vault.settingsOrNil() { settings = old }
    try change(&settings)
    try vault.save(settings)
  }

  /// None if the settings are damaged, because then neither can be used.
  func ways(uid: UserID) throws -> (
    signing: Bool, kind: SecurityKey.Kind?, passphrase: Bool, finger: Bool
  ) {
    guard let vault = try open(uid) else {
      return (try !plain.keys(uid: uid).signing.isEmpty, nil, false, false)
    }
    let settings = try vault.settingsOrNil()
    return try (
      settings?.signing != nil, settings?.signingKind,
      settings?.passphrase != nil || vault.passphraseLock() != nil, settings?.finger == true
    )
  }

  func useFinger(uid: UserID) throws {
    guard let vault = try open(uid) else { throw Failure("Only an encrypted vault can use a fingerprint") }
    try change(vault) { $0.finger = true }
  }

  func replacePassphrase(_ new: SavedPassphrase, uid: UserID) throws {
    guard let vault = try open(uid) else { throw Failure("Only an encrypted vault can use a passphrase") }
    try change(vault) { $0.passphrase = new }
    // The old count belongs to the old passphrase. The new one counts already, whatever happens here.
    try? vault.save(wrongTries: 0)
  }

  /// Nothing could be approved any more without one of them.
  func checkCanRemove(_ way: Proposal, uid: UserID, on computer: any Computer) throws {
    guard try hasChip(uid: uid) else {
      // Anything but the passphrase only approves there, so it can go. A Mac without a chip has nothing else.
      if !computer.usesTouchID, way != .removePassphrase, let settings = try open(uid)?.settings(),
        way == .removeFinger ? settings.finger == true : settings.signing != nil
      {
        return
      }
      throw Failure("Without a security chip, the vault needs its passphrase")
    }
    guard let settings = try open(uid)?.settings() else { throw Failure("There is no passphrase") }
    let isThere: Bool, missing: String, only: String
    switch way {
    case .removeFinger:
      isThere = settings.finger == true
      missing = "No fingerprint reader is set up"
      only = "The fingerprint reader is the only way to approve. Set up another way first"
    case .removePassphrase:
      isThere = settings.passphrase != nil
      missing = "There is no passphrase"
      only =
        "The passphrase is the only way to approve. Set up \(computer.usesTouchID ? "Touch ID" : "another way") "
        + "first"
    default:
      isThere = settings.signing != nil
      missing = computer.usesTouchID ? "Touch ID is not set up" : "No key is set up"
      only =
        computer.usesTouchID
        ? "There is no passphrase"
        : "The key is the only way to approve. Set up a passphrase or another way first"
    }
    guard isThere else { throw Failure(missing) }
    // A way that cannot be used here can go, but does not count as one that stays.
    let staying = [
      way != .removeSigning && settings.signing != nil && computer.signs(with: settings.signingKind),
      way != .removePassphrase && settings.passphrase != nil,
      way != .removeFinger && settings.finger == true && computer.reader != nil,
    ]
    guard staying.contains(true) else { throw Failure(only) }
  }

  func remove(_ way: Proposal, uid: UserID, on computer: any Computer) throws {
    try checkCanRemove(way, uid: uid, on: computer)
    guard let vault = try open(uid) else { return }
    try change(vault) {
      switch way {
      case .removeSigning: ($0.signing, $0.signingHandle, $0.signingKind) = (nil, nil, nil)
      case .removeFinger: $0.finger = nil
      default: $0.passphrase = nil
      }
    }
  }

  func wrongTries(uid: UserID) throws -> Int { try sealed(uid)?.wrongTries() ?? 0 }
  func save(wrongTries: Int, uid: UserID) throws { try sealed(uid)?.save(wrongTries: wrongTries) }

  /// How many keys and entries can be read, for all users. An update compares it.
  func readable() throws -> Int {
    try plain.users().reduce(0) { count, uid in
      // A user whose files cannot be converted counts nothing, so that the update is refused.
      guard let vault = try? sealed(uid) else {
        return count + (sealing ? 0 : try plain.readable(uid: uid))
      }
      // v0.7.0 will find exactly this.
      if plain.isPrepared(uid: uid) { return count + (try plain.readable(uid: uid)) }
      // One user's broken folder must not hide what the others have.
      let own = (try? vault.readable()) ?? 0
      if isArriving(vault) { return count + own }
      // v0.7.0 would only find the files that are left, and its update must not accept those. So this is
      // always more than it can find, and still less if fewer credentials can be read.
      return count + own + ((try? plain.readable(uid: uid)) ?? 0) + 1
    }
  }

  package func isEnrolled(uid: UserID) -> Bool {
    plain.files.exists(folder(Self.sealedName, uid)) || plain.isEnrolled(uid: uid)
  }

  package func keys(uid: UserID) throws -> UserKeys {
    guard let vault = try open(uid) else { return try plain.keys(uid: uid) }
    let settings = try vault.settings()
    guard let lock = try vault.locks().first else { throw Damaged() }
    return UserKeys(
      signing: settings.signing ?? Data(), signingHandle: settings.signingHandle ?? Data(),
      signingKind: settings.signingKind, finger: settings.finger, unlocking: lock.unlocking,
      unlockingHandle: lock.handle)
  }

  /// Names and outcomes only.
  package func record(_ action: String, _ names: [String], _ result: String, uid: UserID) throws {
    guard let vault = try open(uid) else {
      return try plain.record(action, names, result, uid: uid)
    }
    // These files are used again if the update is taken back, or v0.7.0 returns.
    if isArriving(vault) {
      try plain.record(action, names, result, uid: uid)
    } else if plain.isPrepared(uid: uid) {
      try plain.recordPrepared(action, names, result, uid: uid)
    }
    try vault.record(Self.lines(action, names, result))
  }

  package func history(uid: UserID) throws -> Data {
    guard let vault = try open(uid) else { return try plain.history(uid: uid) }
    let history = try vault.history()
    let date = ISO8601DateFormatter().string(from: Date())
    let warnings = history.warnings.map { "\(date) WARNING: history lines: \($0)" }
    return Data((history.lines + warnings).map { $0 + "\n" }.joined().utf8)
  }

  // MARK: Grants

  /// Every grant that can be read, and the IDs of those that cannot. `complete` fails instead if
  /// a grant may only be unreadable for now.
  func grants(uid: UserID, complete: Bool = false) throws -> (rules: [AccessRule], damaged: [String]) {
    guard let vault = try open(uid) else { return try plain.grants(uid: uid, complete: complete) }
    try checkNoticed(vault, uid)
    let all = try vault.grants(complete: complete)
    let found = try vault.all()
    let names = Dictionary(uniqueKeysWithValues: found.items.map { ($0.id, $0.details.name) })
    // A credential that cannot be used now may be good again later, and its access with it.
    let problems = Set(found.problems.map(\.id))
    // One that a crash left behind after its credential was renamed or deleted allows nothing.
    let rules = all.grants.filter {
      problems.contains($0.credential) || names[$0.credential] == $0.rule.name
    }.map(\.rule)
    return (rules.sorted { $0.id.uuidString < $1.id.uuidString }, all.damaged)
  }

  package func save(_ rule: AccessRule, uid: UserID) throws {
    guard let vault = try open(uid) else { return try plain.save(rule, uid: uid) }
    try checkNoticed(vault, uid)
    try vault.save(rule, credential: vault.credential(rule.name).id)
  }

  /// `id` is the grant's own, or what `grants` reports for a damaged one.
  func deleteGrant(_ id: String, uid: UserID) throws {
    guard let vault = try open(uid) else { return try plain.deleteGrant(id, uid: uid) }
    if (try? plain.grants(uid: uid).rules.contains { $0.id.uuidString == id }) == true {
      try plain.deleteGrant(id, uid: uid)
    }
    let found = try vault.grants().grants.filter { $0.rule.id.uuidString == id }.map(\.id)
    for grant in found.isEmpty ? [id] : found { try vault.deleteGrant(grant) }
  }

  // MARK: Unresolved changes

  /// Names of attempts: the change, the entry and the attempt.
  func unresolved(uid: UserID) throws -> [String] {
    try open(uid)?.unresolved().attempts ?? plain.unresolved(uid: uid)
  }

  /// Whether something is damaged that could be a warning about any change.
  func hasDamagedWarnings(uid: UserID) throws -> Bool {
    guard let vault = try open(uid) else { return false }
    // Until then, warnings of v0.7.0 could be missing here.
    guard (try? checkNoticed(vault, uid)) != nil else { return true }
    // Revoking all access sets aside what could have been access. Entries of v0.7.0 have longer IDs.
    return try vault.all().problems.contains { $0.name == nil }
      || vault.oldDamagedEntries().contains { $0.id.count == 32 }
  }

  /// Written before a change is sent, so that a crash cannot hide it.
  package func remember(_ attempt: String, uid: UserID) throws {
    try remember(attempt, isNew: true, uid: uid)
  }

  private func remember(_ attempt: String, isNew: Bool, uid: UserID) throws {
    guard let vault = try open(uid) else { return try plain.remember(attempt, uid: uid, isNew: isNew) }
    if try !vault.remember(attempt, isNew: isNew).isEmpty {
      try? record("forgot-old-warning", ["service"], "success", uid: uid)
    }
  }

  /// Copies the warnings of an entry that is getting a new name. Returns the old ones.
  func carryUnresolved(from old: String, to new: String, uid: UserID) throws -> [String] {
    let (from, to) = ("-\(Self.id(old))-", "-\(Self.id(new))-")
    let all = try unresolved(uid: uid)
    let attempts = all.filter { $0.contains(from) }
    for attempt in attempts.map({ $0.replacingOccurrences(of: from, with: to) })
    where !all.contains(attempt) { try remember(attempt, isNew: false, uid: uid) }
    return attempts
  }

  func forget(_ attempts: [String], uid: UserID) throws {
    guard let vault = try open(uid) else { return try plain.forget(attempts, uid: uid) }
    try vault.forget(attempts)
  }
}
