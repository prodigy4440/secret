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
  struct Prepared: Codable, Equatable { let digest: String }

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
    try files.write(Data(), to: canary(uid), replacing: true) { _ in }
    try files.write(
      JSONEncoder().encode(Prepared(digest: digest(uid: uid))), to: marker(uid), replacing: true
    ) { _ in }
  }

  private func place(_ data: Data, to file: URL) throws { try files.place(data, to: file) }

  func cancelPrepared(uid: UserID) throws {
    for file in [marker(uid), canary(uid)] where files.exists(file) { try files.delete(file) }
    try files.flush(user(uid))
  }

  /// Whether v0.7.0 has used the files since they were made for it. If it only started, for example
  /// because its update failed, they are just as before.
  func hasTakenOver(uid: UserID) throws -> Bool {
    let prepared = try? JSONDecoder().decode(
      Prepared.self, from: files.read(marker(uid), limit: Wire.limit))
    // Without a readable digest, the files could be newer than the vault.
    return try prepared?.digest != digest(uid: uid)
  }

  func hasStarted(uid: UserID) -> Bool { !files.exists(canary(uid)) }

  /// Of every file that v0.7.0 can change, so that any use of it is noticed.
  private func digest(uid: UserID) throws -> String {
    var hash = SHA256()
    func add(_ file: URL, _ name: String) throws {
      let data = try files.read(file, limit: historyLimit + Wire.limit)
      hash.update(data: Data("\(name) \(data.count)\n".utf8) + data)
    }
    for name in ["keys.json", "history.log", "history.log.old"] {
      let file = user(uid).appendingPathComponent(name)
      if files.exists(file) { try add(file, name) }
    }
    for folder in ["entries", "grants", "unresolved"] {
      let url = user(uid).appendingPathComponent(folder)
      guard files.exists(url) else { continue }
      for name in try files.list(url).sorted() where !name.hasPrefix(".tmp-") {
        try add(url.appendingPathComponent(name), folder + "/" + name)
      }
    }
    return hash.finalize().map { String(format: "%02x", $0) }.joined()
  }
}

extension Vault {
  /// A vault that v0.7.0 has replaced. Kept as long as the files of v0.7.0 are after an update.
  static let asideName = "vault.old"

  /// After a return from v0.7.0. Runs before anything else looks at a user's files.
  func settleDowngrade(_ uid: UserID) throws {
    guard sealing, plain.isPrepared(uid: uid), plain.hasStarted(uid: uid) else { return }
    if try plain.hasTakenOver(uid: uid) {
      // Its files can hold newer values, so they are converted again.
      let vault = plain.user(uid).appendingPathComponent(Self.sealedName)
      if plain.files.exists(vault) {
        try plain.files.rename(vault, to: free(Self.asideName, uid))
      }
    }
    try plain.cancelPrepared(uid: uid)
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
    return DowngradePlan(
      isPrepared: plain.isPrepared(uid: uid), left: try sorted(vault).left, others: others)
  }

  private func sorted(_ vault: SealedVault) throws -> (entries: [StoredEntry], left: [String]) {
    let all = try vault.all()
    guard !all.problems.contains(where: { $0.reason == .unreadable }) else {
      throw Failure("Some credentials cannot be read now. Try again")
    }
    // v0.7.0 would show a decoy as a real credential.
    let useful = all.items.filter { $0.details.kind != .decoy }
    let decoys = all.items.filter { $0.details.kind == .decoy }.map(\.details.name)
    let damaged = all.problems.map { $0.name ?? $0.id } + (try vault.oldDamagedEntries().map(\.id))
    return (try useful.map { try vault.credential(id: $0.id).stored }, (decoys + damaged).sorted())
  }

  func prepareDowngrade(uid: UserID) throws {
    guard let vault = try open(uid) else { throw Failure("This version uses the files of v0.7.0") }
    guard !isArriving(vault) else { throw Failure("The update of the service is not finished") }
    guard !plain.isPrepared(uid: uid) else { throw Failure("This is already prepared") }
    try plain.prepare(
      sorted(vault).entries, keys: keys(uid: uid), unresolved: vault.unresolved().attempts,
      history: history(uid: uid).suffixOfLines(plain.historyLimit), uid: uid)
  }

  func cancelDowngrade(uid: UserID) throws {
    guard plain.isPrepared(uid: uid) else { throw Failure("Nothing was prepared") }
    try plain.cancelPrepared(uid: uid)
  }

  /// Credentials that only the vault from before v0.7.0 took over still has.
  func namesLeftBehind(uid: UserID) throws -> [String] {
    guard let vault = try open(uid), let old = aside(uid), old.isUnlocked else { return [] }
    let now = Set(try vault.all().items.map(\.details.name))
    return try old.all().items.map(\.details.name).filter { !now.contains($0) }.sorted()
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
