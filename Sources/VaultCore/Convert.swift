import Foundation

/// From the files of v0.7.0 to an encrypted vault beside them. The files are only read.
extension PlainVault {
  /// Needs nobody's approval and opens no value. The result is locked, so that only the user's own chip
  /// can prove that it opens.
  func convert(uid: UserID, to folder: URL) throws -> SealedVault {
    if files.exists(folder) { try files.removeAll(folder) }
    let keys = try keys(uid: uid)
    let vault = SealedVault(folder: folder, files: files, uid: uid)
    // Everything is put safely on disk at the end, once for all files.
    vault.isPreparing = true
    try vault.create(
      unlocking: keys.unlocking, handle: keys.unlockingHandle,
      settings: Settings(
        signing: keys.signing.isEmpty ? nil : keys.signing,
        signingHandle: keys.signing.isEmpty ? nil : keys.signingHandle))

    var entries: [String: (id: String, entry: Entry)] = [:]
    var damaged: [String] = []
    for id in try ids(uid: uid) {
      do {
        let entry = try load(id, uid: uid)
        entries[entry.details.name] = (
          // Whatever was allowed before v0.7.0 was used again needs a new approval.
          try vault.add(entry.stored, limits: .strictest), entry
        )
      } catch is Damaged {
        try vault.keepDamaged("entry-" + id, files.salvage(file(id: id, uid: uid), limit: Wire.limit))
        damaged.append(id)
      }
    }
    let grants = try grants(uid: uid, complete: true)
    // Without its credential, a grant allows nothing.
    let useful = grants.rules.filter { entries[$0.name] != nil }
    for rule in useful { try vault.save(rule, credential: entries[rule.name]!.id) }
    let attempts = try unresolved(uid: uid)
    for attempt in attempts {
      try vault.remember(attempt, created: (modified(attempt, uid: uid) ?? 0) * 1000)
    }
    for id in grants.damaged {
      try vault.keepDamaged("grant-" + id, files.salvage(grantFile(id, uid: uid), limit: Wire.limit))
    }
    var lines: [String]
    do { lines = try historyLines(uid: uid) } catch is Damaged {
      let date = ISO8601DateFormatter().string(from: Date())
      lines = ["\(date) WARNING: the older history is damaged and was kept apart"]
      for name in ["history.log", "history.log.old"] {
        let file = user(uid).appendingPathComponent(name)
        guard files.exists(file) else { continue }
        try vault.keepDamaged(name, files.salvage(file, limit: historyLimit))
      }
    }
    try vault.record(lines)
    try files.sync(folder)

    // Read again from the start, and compared with the old files.
    vault.isPreparing = false
    vault.forgetCache()
    let all = try vault.all()
    guard all.problems.isEmpty, all.items.count == entries.count,
      try vault.oldDamagedEntries().map(\.id).sorted() == damaged.sorted()
    else { throw Failure("The new vault is not complete") }
    for item in all.items {
      guard let old = entries[item.details.name], old.id == item.id, item.details == old.entry.details,
        try vault.credential(id: item.id).stored == old.entry.stored,
        // Programs that were saved with the value still count.
        item.limits == Limits(mode: .ask, programs: item.details.programs),
        item.note != nil
      else { throw Failure("The new vault is not complete") }
    }
    let access = try vault.grants()
    guard access.damaged.isEmpty,
      access.grants.map(\.rule).sorted(by: { $0.id.uuidString < $1.id.uuidString }) == useful,
      try vault.unresolved().attempts.sorted() == attempts.sorted(), try vault.unresolved().damaged.isEmpty,
      try vault.history().warnings.isEmpty,
      try lines.suffix(vault.history().lines.count) == vault.history().lines[...]
    else { throw Failure("The new vault is not complete") }
    vault.lock()
    return vault
  }

  private func historyLines(uid: UserID) throws -> [String] {
    try history(uid: uid).split(separator: 10).map {
      String(String(decoding: $0, as: UTF8.self).replacingOccurrences(of: "\0", with: "?").prefix(4096))
    }
  }
}

extension Files {
  /// Deletes a folder with everything in it, always in the same order. A vault without a chip that is only
  /// partly deleted then never has a key without its lock, which would look like somebody's vault.
  func removeAll(_ folder: URL) throws {
    for name in try list(folder).sorted() {
      let item = folder.appendingPathComponent(name)
      if (try? checkFolder(item)) != nil { try removeAll(item) } else { try delete(item) }
    }
    try removeFolder(folder)
  }
}
