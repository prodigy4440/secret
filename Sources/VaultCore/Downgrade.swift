#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
import Foundation

/// What `secret service downgrade` leaves out, and who still has to run it.
package struct DowngradePlan: Codable, Equatable {
  /// Whether this user's part is ready.
  package let isPrepared: Bool
  /// Names of credentials that v0.7.0 cannot use, or their IDs if the names are not known.
  package let left: [String]
  /// Other users whose credentials only they can prepare.
  package let others: [UserID]
}

/// Going back to v0.7.0. The encrypted vault stays where it is until v0.7.0 has really taken over.
extension PlainVault {
  /// Says that the files here were made for v0.7.0, and what they were.
  struct Prepared: Codable, Equatable {
    let digest: String
    /// Apart, because uses after the preparation are added there.
    var history: String
  }

  /// v0.7.0 removes every file that begins like this when it starts, so its absence shows that it ran.
  static let canary = ".tmp-downgrade"
  static let markerName = "downgrade.json"

  private func marker(_ uid: UserID) -> URL { user(uid).appendingPathComponent(Self.markerName) }
  private func canary(_ uid: UserID) -> URL {
    user(uid).appendingPathComponent("entries").appendingPathComponent(Self.canary)
  }

  func isPrepared(uid: UserID) -> Bool { files.exists(marker(uid)) }

  /// Replaces what v0.7.0 left with what the vault holds now. Nothing counts until the marker is there,
  /// which is written last. Grants are left out, so that revoked access cannot return.
  func prepare(
    _ entries: [StoredEntry], keys: UserKeys, unresolved: [String], history: Data, uid: UserID
  ) throws {
    try removeAll(uid: uid)
    // The key record comes after the mark, so that a crash here does not look like a start of v0.7.0.
    try files.makeFolder(canary(uid).deletingLastPathComponent())
    try markStart(uid: uid)
    try enroll(keys, uid: uid)
    for entry in entries {
      let details = try JSONDecoder().decode(StoredEntry.Details.self, from: entry.details)
      try place(JSONEncoder().encode(entry), to: file(details.name, uid: uid))
    }
    for attempt in unresolved { try remember(attempt, uid: uid) }
    try place(history, to: user(uid).appendingPathComponent("history.log"))
    try files.sync(user(uid).appendingPathComponent("entries"))
    let found = try all(uid: uid)
    guard found.damaged.isEmpty, found.entries.count == entries.count, try self.keys(uid: uid) == keys,
      try self.unresolved(uid: uid).sorted() == unresolved.sorted()
    else { throw Failure("The files for v0.7.0 are not complete. Nothing has changed") }
    try files.write(
      JSONEncoder().encode(Prepared(digest: digest(uid: uid), history: historyDigest(uid: uid))),
      to: marker(uid), replacing: true
    ) { _ in }
  }

  /// Adds to the history that v0.7.0 will find, without looking like a change that it made.
  func recordPrepared(_ action: String, _ names: [String], _ result: String, uid: UserID) throws {
    try record(action, names, result, uid: uid)
    guard var prepared = try prepared(uid: uid) else { return }
    prepared.history = try historyDigest(uid: uid)
    try files.write(JSONEncoder().encode(prepared), to: marker(uid), replacing: true) { _ in }
  }

  /// Nil if the marker is damaged.
  private func prepared(uid: UserID) throws -> Prepared? {
    let data: Data
    do { data = try files.read(marker(uid), limit: Wire.limit) } catch is Damaged { return nil }
    return try? JSONDecoder().decode(Prepared.self, from: data)
  }

  private func place(_ data: Data, to file: URL) throws { try files.place(data, to: file) }

  /// From now on, a start of v0.7.0 is noticed.
  func markStart(uid: UserID) throws {
    try files.write(Data(), to: canary(uid), replacing: true) { _ in }
  }

  func cancelPrepared(uid: UserID) throws {
    if files.exists(marker(uid)) { try files.delete(marker(uid)) }
    try files.flush(user(uid))
  }

  /// Whether v0.7.0 has used the files since they were made for it. If it only started, for example
  /// because its update failed, they are just as before.
  func hasTakenOver(uid: UserID) throws -> Bool {
    // Without a readable digest, the files could be newer than the vault.
    guard let prepared = try prepared(uid: uid) else { return true }
    return try prepared.digest != digest(uid: uid) || prepared.history != historyDigest(uid: uid)
  }

  func hasStarted(uid: UserID) -> Bool { !files.exists(canary(uid)) }

  /// Of every file that v0.7.0 can change, so that any use of it is noticed.
  private func digest(uid: UserID) throws -> String {
    var names = ["keys.json"]
    for folder in ["entries", "grants", "unresolved"] {
      let url = user(uid).appendingPathComponent(folder)
      guard files.exists(url) else { continue }
      names += try files.list(url).sorted().filter { !$0.hasPrefix(".tmp-") }.map { folder + "/" + $0 }
    }
    return try digest(of: names, uid: uid)
  }

  private func historyDigest(uid: UserID) throws -> String {
    try digest(of: ["history.log", "history.log.old"], uid: uid)
  }

  private func digest(of names: [String], uid: UserID) throws -> String {
    var hash = SHA256()
    for name in names {
      let file = user(uid).appendingPathComponent(name)
      guard files.exists(file) else { continue }
      var data: Data
      do { data = try files.read(file, limit: historyLimit + Wire.limit) } catch is Damaged {
        // One bad file must not block the return. It was not like this when it was made.
        data = Data("damaged".utf8) + files.salvage(file, limit: historyLimit + Wire.limit)
      }
      hash.update(data: Data("\(name) \(data.count)\n".utf8) + data)
    }
    return hash.finalize().map { String(format: "%02x", $0) }.joined()
  }
}

extension Vault {
  /// A vault that v0.7.0 has replaced. Kept as long as the files of v0.7.0 are after an update.
  static let asideName = "vault.old"

  /// After a return from v0.7.0. Runs before anything else looks at a user's files. False if that has to
  /// wait for the end of the update.
  func settleDowngrade(_ uid: UserID) throws -> Bool {
    guard sealing, plain.isPrepared(uid: uid), plain.hasStarted(uid: uid) else { return true }
    let folder = plain.user(uid).appendingPathComponent(Self.sealedName)
    let vault = SealedVault(folder: folder, files: plain.files, uid: uid)
    // Its files can hold newer values, or be all that is left, so they are converted again. Otherwise the
    // vault goes on, and `noticeOldVersion` ends all access.
    if try vault.exists && (plain.hasTakenOver(uid: uid) || vault.hasLostKey()) {
      try plain.files.rename(folder, to: free(Self.asideName, uid))
    } else if vault.exists, isUpdating() {
      return false
    }
    try plain.cancelPrepared(uid: uid)
    return true
  }

  /// v0.7.0 has run beside this vault, for example because this version did not start any more. What it
  /// removed cannot be told from what was never there, so access ends and the user has to know.
  func noticeOldVersion(_ vault: SealedVault, _ uid: UserID) throws {
    guard !isArriving(vault), plain.isEnrolled(uid: uid), !plain.isPrepared(uid: uid),
      plain.hasStarted(uid: uid)
    else { return }
    try vault.deleteAllGrants()
    let known = try vault.unresolved().attempts
    for attempt in try plain.unresolved(uid: uid) where !known.contains(attempt) {
      try vault.remember(attempt, isNew: false)
    }
    let date = ISO8601DateFormatter().string(from: Date())
    try vault.record([
      "\(date) WARNING: v0.7.0 was started, so all agent access ended. Changes made with it are not here"
    ])
    try plain.markStart(uid: uid)
  }

  /// Before anything about access. A problem with one file must not keep the user from the credentials,
  /// but access that ended with v0.7.0 must not go on either.
  func checkNoticed(_ vault: SealedVault, _ uid: UserID) throws {
    guard !plain.isPrepared(uid: uid) || !plain.hasStarted(uid: uid) else {
      throw Failure("Agent access is off until the update of the service is finished")
    }
    do { try noticeOldVersion(vault, uid) } catch {
      throw Failure("Agent access is off, because v0.7.0 was started and this cannot be saved. \(error)")
    }
  }

  private func free(_ name: String, _ uid: UserID) -> URL {
    let folder = plain.user(uid)
    var url = folder.appendingPathComponent(name)
    // The newest has the plain name. Older ones only wait to be deleted.
    var number = 2
    if plain.files.exists(url) {
      while plain.files.exists(folder.appendingPathComponent("\(name).\(number)")) { number += 1 }
      try? plain.files.rename(url, to: folder.appendingPathComponent("\(name).\(number)"))
      url = folder.appendingPathComponent(name)
    }
    return url
  }

  /// What going back would leave out.
  func downgradePlan(uid: UserID) throws -> DowngradePlan {
    guard let vault = try open(uid) else { throw Failure("This version uses the files of v0.7.0") }
    let others = try plain.users().filter { other in
      guard other != uid, !plain.isPrepared(uid: other) else { return false }
      return plain.files.exists(plain.user(other).appendingPathComponent(Self.sealedName))
    }
    // Preparing replaces the older files, and with them the sign that v0.7.0 was started.
    if !plain.isPrepared(uid: uid) {
      try checkNoticed(vault, uid)
      try checkOldFiles(vault, uid)
      // Before the user is asked for anything.
      try checkTouchID(uid)
    }
    return DowngradePlan(
      isPrepared: plain.isPrepared(uid: uid), left: try sorted(vault).left, others: others)
  }

  private func sorted(_ vault: SealedVault) throws -> (entries: [StoredEntry], left: [String]) {
    let all = try vault.all()
    guard !all.problems.contains(where: { $0.isTemporary }) else {
      throw Failure("Some credentials cannot be read now. Try again")
    }
    // v0.7.0 would show a decoy as a real credential. Decoys are not named here, because that needs an
    // approval.
    let useful = all.items.filter { $0.details.kind != .decoy }
    let damaged =
      all.problems.map { $0.name ?? $0.id }
      + (try vault.oldDamagedEntries().map {
        $0.reason == .setAside ? $0.name ?? $0.id : $0.id
      })
    return (try useful.map { try vault.credential(id: $0.id).stored }, damaged.sorted())
  }

  func checkTouchID(_ uid: UserID) throws {
    let keys = try keys(uid: uid)
    guard !keys.signing.isEmpty, keys.signingKind == nil else {
      throw Failure("v0.7.0 needs Touch ID. Set it up first with secret service enroll")
    }
  }

  func prepareDowngrade(uid: UserID) throws {
    guard let vault = try open(uid) else { throw Failure("This version uses the files of v0.7.0") }
    guard !isArriving(vault) else { throw Failure("The update of the service is not finished") }
    guard !plain.isPrepared(uid: uid) else { throw Failure("This is already prepared") }
    try checkNoticed(vault, uid)
    try checkOldFiles(vault, uid)
    try checkTouchID(uid)
    try plain.prepare(
      sorted(vault).entries, keys: keys(uid: uid), unresolved: vault.unresolved().attempts,
      history: history(uid: uid).suffixOfLines(plain.historyLimit), uid: uid)
  }

  func isPrepared(uid: UserID) -> Bool { plain.isPrepared(uid: uid) }

  func cancelDowngrade(uid: UserID) throws {
    guard plain.isPrepared(uid: uid) else { throw Failure("Nothing was prepared") }
    // Then v0.7.0 has run since, and may go on if the update fails.
    guard !plain.hasStarted(uid: uid) else {
      throw Failure("The update of the service is not finished. Try again in a moment")
    }
    try plain.cancelPrepared(uid: uid)
  }

  /// Credentials that only the vault from before v0.7.0 took over still has, and those that v0.7.0
  /// changed although nothing was prepared for it. Decoys are left out, because nobody approved this.
  func namesLeftBehind(uid: UserID) throws -> [String] {
    guard let vault = try open(uid) else { return [] }
    let changed = try onlyInOldFiles(vault, uid)
    guard let old = aside(uid), old.isUnlocked else { return changed }
    let now = try vault.all().items.map(\.details)
    let decoys = try old.decoysSetAside()
    let aside = try old.oldDamagedEntries().filter { $0.reason == .setAside && !decoys.contains($0.id) }
      .map { $0.name ?? $0.id }
    let items = try old.all().items.filter { $0.details.kind != .decoy }
    // A new one with the same name is not the same credential. Only a new one has another date.
    let gone = items.map(\.details).filter { old in
      !now.contains { $0.name == old.name && $0.created == old.created }
    }
    let lost = aside.filter { name in !now.contains { $0.name == name } }
    return Set(gone.map(\.name) + lost + changed).sorted()
  }

  /// Names of older copies that are not also in the vault. Every change here removes the older copy, so
  /// v0.7.0 has changed or added them, or the vault's own is damaged. What cannot be compared now is not
  /// named.
  func onlyInOldFiles(_ vault: SealedVault, _ uid: UserID) throws -> [String] {
    guard !isArriving(vault), !plain.isPrepared(uid: uid), plain.isEnrolled(uid: uid) else { return [] }
    let all = try vault.all()
    let unreadable = all.problems.filter(\.isTemporary).map(\.name)
    let known = Dictionary(uniqueKeysWithValues: all.items.map { ($0.details.name, $0.id) })
    return try plain.all(uid: uid).entries.map(\.name).filter { name in
      guard !unreadable.contains(name) else { return false }
      // One that cannot be read now, and whose name is not known, could be this one.
      guard let id = known[name] else { return !unreadable.contains(nil) }
      guard let new = try? vault.credential(id: id), let old = try? plain.entry(name, uid: uid) else {
        return false
      }
      return new.stored != old.stored
    }.sorted()
  }

  /// Fails unless the vault has everything that the older files have, so that they can be deleted.
  func checkOldFiles(_ vault: SealedVault, _ uid: UserID) throws {
    guard plain.isEnrolled(uid: uid) else { return }
    guard try !vault.all().problems.contains(where: \.isTemporary) else {
      throw Failure("Some credentials cannot be read now. Try again")
    }
    let names = try onlyInOldFiles(vault, uid)
    guard names.isEmpty else {
      throw Failure(
        "Only the older files have the current version of \(names.joined(separator: ", ")). Restore what "
          + "you need from a backup or save it again. Then run secret vault forget-old, which deletes the older "
          + "files")
    }
    try checkUnnamedOldFiles(vault, uid)
  }

  /// Fails if an older file cannot be read, unless it is damaged and the vault has it too.
  func checkUnnamedOldFiles(_ vault: SealedVault, _ uid: UserID) throws {
    guard plain.isEnrolled(uid: uid) else { return }
    guard try !vault.all().problems.contains(where: \.isTemporary) else {
      throw Failure("Some credentials cannot be read now. Try again")
    }
    for entry in try plain.all(uid: uid).entries {
      // Fails if one cannot be read now.
      _ = try plain.entry(entry.name, uid: uid)
    }
    for entry in try plain.all(uid: uid).damaged {
      let content = plain.files.salvage(plain.file(id: entry.id, uid: uid), limit: Wire.limit)
      // It is also empty if it cannot be opened now.
      guard !content.isEmpty, vault.keepsDamaged("entry-" + entry.id, content) else {
        throw Failure(
          "An older file is damaged and is not in the vault. To delete the older files, run secret vault "
            + "forget-old")
      }
    }
  }
}

extension Data {
  /// The newest whole lines that fit.
  fileprivate func suffixOfLines(_ limit: Int) -> Data {
    guard count > limit else { return self }
    let end = suffix(limit)
    guard let line = end.firstIndex(of: 10) else { return Data() }
    return Data(end[end.index(after: line)...])
  }
}
