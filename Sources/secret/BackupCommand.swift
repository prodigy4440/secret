import Foundation
import VaultCore

extension Places {
  /// Saves both places, or with `loginOnly` just the login Keychain. Never saves only a part
  /// without being asked, because that could be mistaken for a complete backup.
  func backup(to path: String, loginOnly: Bool) throws {
    guard !store.native else { throw Failure("Native entries cannot be backed up") }
    let target = try Backup.target(path)
    let names = try store.names()
    let isolated = try loginOnly ? [] : entriesToBackUp(besides: names)
    guard !names.isEmpty || !isolated.isEmpty else { throw Failure("No credentials to back up") }
    for name in names where (try? validate(name)) == nil {
      throw Failure("Rename or delete this entry in Keychain Access first: \(name.debugDescription)")
    }
    if loginOnly {
      do {
        let count = try entries().count + damagedEntries().count
        if count > 0 {
          note(
            "\(count) isolated credential\(count == 1 ? " is" : "s are") not included in this backup")
        }
      } catch { note("Isolated credentials are not included in this backup. \(error)") }
    }
    if Platform.sealing {
      print("The passphrases of this file and of the vault should differ.")
    }
    let passphrase = try hiddenValue("Backup passphrase: ")
    try Backup.check(passphrase: passphrase)
    guard try hiddenValue("Repeat passphrase: ") == passphrase else {
      throw Failure("The passphrases do not match")
    }
    for name in names { try store.audit.begin("backup", name, native: false) }
    let risky = names.contains(where: production)
    // With an encrypted vault, the service approves this too. The user may have only a passphrase.
    if try isolated.isEmpty && (loginOnly || !Platform.sealing || client() == nil) {
      let scope = risky ? ", including production," : ""
      try store.confirm("Export all \(names.count) credentials\(scope) to \(target.path)")
    } else {
      // The service writes this prompt. One approval covers both places.
      _ = try request(.export(login: names.count, production: risky, path: target.path))
    }
    let released = try isolated.map(release)
    let all = try (store.readAll(names) + released).sorted { $0.name < $1.name }
    forget()
    guard try loginOnly || entriesToBackUp(besides: names) == isolated else {
      throw Failure("Entries changed during the backup. Run it again.")
    }
    let data =
      try Platform.sealing
      ? Backup.seal(all, passphrase: passphrase, cost: .measured())
      : Backup.seal(all, passphrase: passphrase)
    try Backup.write(data, to: target) {
      try Backup.open($0, passphrase: passphrase, newest: Self.newestBackup) == all
    }
    for entry in isolated where entry.mode != nil && entry.since == nil {
      note(
        "The settings of \(entry.name) are damaged. After a restore it asks every time and has no expiry date, "
          + "and a limit to certain programs may be lost"
      )
    }
    let included = isolated.isEmpty ? "" : " (\(isolated.count) isolated)"
    print("Backed up \(all.count) credentials\(included) to \(target.path)")
    let codes = isolated.filter { $0.kind == .code }.count
    if codes > 0 {
      print(
        "It includes \(codes) authenticator setup key\(codes == 1 ? "" : "s"). Anyone with the file and its "
          + "passphrase can make your sign-in codes.")
    }
    let decoys = released.filter(\.isDecoy).count
    if decoys > 0 {
      print("It includes \(decoys) decoy\(decoys == 1 ? "" : "s"), which a restore keeps as decoys.")
    }
    print("Keep the passphrase safe. The backup cannot be opened without it.")
  }

  /// Only after the user has approved the export.
  func release(_ entry: IsolatedEntry) throws -> BackupEntry {
    let (value, isDecoy) = try export(entry.name)
    var saved = BackupEntry(
      name: entry.name, value: value, description: entry.description,
      rule: entry.rule, isolated: true, username: entry.username)
    saved.limits = entry.limits
    if Platform.sealing, saved.limits == nil { saved.limits = .strictest }
    saved.expires = entry.expires
    saved.sites = entry.sites
    saved.isDecoy = isDecoy
    return saved
  }

  /// v0.7.0 reads up to version 3. Tests without the encrypted vault write the same.
  private static let newestBackup = Platform.sealing ? 4 : 3

  func entriesToBackUp(besides login: [String]) throws -> [IsolatedEntry] {
    let found: [IsolatedEntry]
    do { found = try entries() } catch {
      throw Failure(
        "Nothing was backed up. \(error)"
          + (hasLoginKeychain ? ". Add --keychain to back up only the login Keychain" : ""))
    }
    let damaged = try damagedEntries()
    if let entry = damaged.first(where: { $0.reason != .setAside }) {
      throw Failure("Nothing was backed up. \(problem(entry))")
    }
    for entry in damaged { note("Not in this backup: \(problem(entry))") }
    if let limited = found.first(where: { $0.programs?.isEmpty == true }) {
      throw Failure(
        "Nothing was backed up. \(limited.name) allows no program, because its settings do not fit together. "
          + "Choose again, with secret edit \(limited.name) --program PATH")
    }
    if let both = found.first(where: { login.contains($0.name) }) {
      throw Failure(
        "Nothing was backed up. \(both.name) is in both places after an unfinished move. "
          + "Finish it with secret move \(both.name) --to service, or --to keychain")
    }
    // The last use is not saved, so it may change during the backup.
    return found.map {
      var entry = $0
      (entry.used, entry.use) = (nil, nil)
      return entry
    }
  }

  /// Only the service knows which ones are decoys, and says it after the approval.
  private func export(_ name: String) throws -> (value: String, isDecoy: Bool) {
    do {
      if case .lock(let lock, let handle) = try request(.reopen(name: name)) {
        switch try request(.exportValue(name: name, key: Platform.unlock(lock, handle: handle))) {
        case .values(let values) where values.count == 1: return (values[0], false)
        case .decoy(let value): return (value, true)
        default: break
        }
      }
      throw Failure("Unexpected answer from the secret service")
    } catch { throw Backup.stopped(at: name, error) }
  }

  /// Adds missing entries. With the encrypted vault all of them go there, otherwise where they came
  /// from. With `toLogin`, isolated ones go to the login Keychain instead, for a Mac that cannot use the
  /// service.
  func restore(from path: String, apply: Bool, toLogin: Bool) throws {
    guard !store.native else { throw Failure("Native entries cannot be restored") }
    let isolated = try namesToKeep(applying: apply)
    guard let source = Backup.fullPath(path) else { throw Failure("Cannot read the backup file") }
    guard !hasHiddenText(source) else { throw Failure("Use a plain file path") }
    let data = try Backup.read(source)
    var entries = try Backup.open(
      data, passphrase: hiddenValue("Backup passphrase: "), newest: Self.newestBackup)
    let login = Set(try store.names())
    let existing = login.union(isolated)
    let toVault = Platform.sealing && !toLogin && isInstalled
    let normal = try toVault ? defaultLimits(applying: apply) : .strictest
    let saved = entries
    if toVault { entries = entries.map { $0.inVault(normal: normal) } }
    var new: [BackupEntry] = []
    var kept: [String] = []
    var skipped: [BackupEntry] = []
    var exists = false
    var missingUsername = false
    var unfit = 0
    // The last line, because the ones above are easy to miss.
    defer {
      if unfit > 0 {
        print("\(unfit) credential\(unfit == 1 ? "" : "s") left out. See the reason after \"skipped\" above")
      }
    }
    for (entry, saved) in zip(entries, saved) {
      // The live entry's rule may differ from the one in the file, so do not show it as fact.
      if existing.contains(entry.name) {
        exists = true
        kept.append(entry.name)
        // Its settings and username are as made up as its value, and must not reach a real credential.
        guard !entry.isDecoy else {
          print("exists  \(entry.name) (a decoy in the file)")
          continue
        }
        // Usernames are not secret. This one would otherwise stay lost without a word.
        if let username = entry.username, lacksUsername(entry.name) {
          print("exists  \(entry.name) (username in the file: \"\(username)\")")
          missingUsername = true
        } else {
          print("exists  \(entry.name)")
        }
        if let text = difference(saved) { print(text) }
        if let sites = entry.sites, let login = Login(password: entry.name),
          let live = try? self.entry(entry.name), live.kind == .password, live.sites != sites
        {
          print("        In the file: filled in only at \(sites.text)")
          print("        To use that, run secret login edit \(login.name) \(sites.options)")
        }
        for path in otherVersions(saved) {
          print("        \(path) is another version here than in the file")
        }
      } else if let id = (try? damagedID(entry.name)) ?? nil {
        print(
          (try? damagedEntries().first { $0.id == id }?.reason).map { _ in
            "kept    \(entry.name). It cannot be used now, but could still be good. See secret list"
          } ?? "damaged \(entry.name). To restore it, first run secret delete damaged:\(id) --yes")
        kept.append(entry.name)
      } else if entry.isolated && (toLogin ? entry.isCode : !isInstalled) {
        print("skipped \(entry.name)\(entry.protection())")
        skipped.append(entry)
      } else if toLogin, entry.isDecoy {
        print(
          "skipped \(entry.name). It is a decoy, and would look like a real credential in the login Keychain. "
            + "Restore it without --keychain")
        unfit += 1
      } else if toVault, let reason = Self.vaultRefuses(entry) {
        print("skipped \(entry.name). \(reason)")
        unfit += 1
      } else {
        print("new     \(entry.name)\(entry.protection(toLogin: toLogin))")
        for program in entry.limits?.programs ?? [] where program.runsOthers && !toLogin {
          print("        \(program.quotedPath) can run any other program or script")
        }
        new.append(entry)
      }
    }
    if exists, Platform.sealing {
      // One of them may be a decoy, which only an approval may tell. So this is always said.
      print("Values of existing entries were not compared with the file.")
    }
    explain(skipped, toLogin: toLogin)
    if toLogin { explainLost(new) }
    if missingUsername {
      print(
        "To add a username again, run secret login edit NAME --username TEXT."
          + (hasLoginKeychain
            ? " A password in the login Keychain needs secret move NAME/password --to service first." : ""))
    }
    guard apply else { return print("Preview only. Add --apply to restore new entries.") }
    // The service keeps its own history. Names in the encrypted vault are not written outside it.
    for name in kept where !Platform.sealing || login.contains(name) {
      try store.audit.begin("restore", name, native: false)
    }
    store.audit.finish("skipped")
    guard !new.isEmpty else { return print("Nothing to restore.") }
    do {
      if toLogin, new.contains(where: { $0.limits?.programs != nil }) {
        try Self.accept("Type yes to restore them without their limits: ")
      }
      let open = toVault ? new.filter { $0.limits?.mode == .open }.map(\.name) : []
      if !open.isEmpty { try confirmOpen("get \(open.joined(separator: ", "))") }
      if store.biometrics {
        let place = toLogin && new.contains(where: \.isolated) ? " to the login Keychain" : ""
        let mode = open.isEmpty ? "" : ", \(open.count) of them open without any approval,"
        try store.confirm("Restore \(new.count) credentials\(place)\(mode) from \(source)")
      } else if !toVault || !approvesOtherwise {
        try acceptUnusable(
          new.compactMap {
            var entry = $0
            // Nothing looser than the default can be approved now.
            if toVault, let limits = entry.limits { entry.limits = limits.stricter(normal) }
            return entry.protection().isEmpty || (toVault && entry.limits?.mode == .open) ? nil : entry
          }, toLogin: toLogin)
      }
    } catch {
      for entry in new where !toVault { try store.audit.begin("restore", entry.name, native: false) }
      throw error
    }
    var restored = 0
    var stricter: [BackupEntry] = []
    defer { explainStricter(stricter, normal: normal) }
    for entry in new {
      do {
        if !toVault { try store.audit.begin("restore", entry.name, native: false) }
        if entry.isolated && !toLogin {
          try addChecked(entry)
          // After a refusal, no more questions.
          if let limits = entry.limits, !limits.tightens(normal),
            !stricter.isEmpty || !loosen(entry.name, to: limits)
          {
            stricter.append(entry)
          }
        } else {
          try freeName(entry.name)
          guard try store.create(entry) else {
            print("Skipped \(entry.name), which appeared during the restore")
            store.audit.finish("skipped")
            continue
          }
        }
        restored += 1
        store.audit.finish("success")
      } catch {
        let message =
          "Restored \(restored) of \(new.count), then stopped at \(entry.name): \(error)."
          + " Run the command again to continue."
        if error is Denied { throw Denied(message) }
        throw Failure(message)
      }
    }
    print("Restored \(restored) of \(new.count) credentials")
  }

  private func lacksUsername(_ name: String) -> Bool {
    if (try? store.names().contains(name)) == true { return true }
    guard let live = try? entry(name) else { return false }
    return live.kind == .password && live.username == nil
  }

  private func explain(_ skipped: [BackupEntry], toLogin: Bool) {
    guard !skipped.isEmpty else { return }
    let count = skipped.count
    let what =
      skipped.allSatisfy(\.isCode)
      ? "authenticator code\(count == 1 ? "" : "s")" : "isolated credential\(count == 1 ? "" : "s")"
    var text = "\(count) \(what) need\(count == 1 ? "s" : "") the service. "
    text += isInstalled ? "Restore" : "Run secret service install, then restore"
    text += toLogin ? " again without --keychain." : " again."
    if hasLoginKeychain, !toLogin, !skipped.allSatisfy(\.isCode) {
      text +=
        " On a Mac that cannot use it, add --keychain to keep them in the login Keychain, where other "
        + "programs can ask for them."
      if skipped.contains(where: { $0.isCode || $0.username != nil }) {
        text += " Codes and usernames cannot be kept there."
      }
      if skipped.contains(where: { $0.sites != nil }) { text += " Addresses are left out there." }
      if skipped.contains(where: \.isDecoy) { text += " Decoys are left out there." }
    }
    print(text)
  }

  private func addChecked(_ entry: BackupEntry) throws {
    _ = try request(
      .add(
        name: entry.name, value: entry.value, description: entry.description, rule: entry.rule,
        username: entry.username,
        // The service never makes it looser than the user's default without an approval.
        limits: entry.limits ?? .strictest, expires: entry.expires,
        isDecoy: entry.isDecoy ? true : nil, sites: entry.sites))
    try Platform.reached(.saved)
    do { try verify(entry.name, entry.value) } catch {
      throw Failure(
        "It was saved but could not be checked. \(error). "
          + "Remove it first with secret delete \(entry.name) --yes")
    }
  }

  /// The service asks, and names the old and the new mode.
  private func loosen(_ name: String, to limits: Limits) -> Bool {
    do {
      try change(.limit(name: name, to: Limits(mode: limits.mode, minutes: limits.minutes)))
    } catch {
      note("\(name) was restored, but asks more often than before. \(error)")
      return false
    }
    return true
  }

  private func explainStricter(_ entries: [BackupEntry], normal: Limits) {
    for entry in entries {
      guard let limits = entry.limits else { continue }
      print(
        "Not applied: \(entry.name) was \(limits.text). It is now \(limits.stricter(normal).text). "
          + "To change it, run secret edit \(entry.name) \(limits.options)")
    }
  }

  /// A restore may have stopped before everything was applied, or the user changed it since.
  private func difference(_ saved: BackupEntry) -> String? {
    guard saved.limits != nil, let wanted = saved.inVault(normal: .strictest).limits,
      let live = try? entry(saved.name), let now = live.limits
    else { return nil }
    let isDamaged = live.since == nil
    var commands: [String] = []
    // Nothing else has programs that can be changed.
    if live.kind == .password {
      commands = Self.programs(
        from: isDamaged && wanted.programs != nil ? [] : now.programs, to: wanted.programs)
    }
    // Changing the programs also repairs damaged settings.
    if (wanted.mode, wanted.minutes) != (now.mode, now.minutes) || (isDamaged && commands.isEmpty) {
      commands.append(wanted.options)
    }
    if saved.expires != live.expires { commands.append("--expires \(saved.expires ?? "none")") }
    guard !commands.isEmpty else { return nil }
    let text = { (limits: Limits, date: String?) in
      limits.fullText + (date.map { ", expires \($0)" } ?? ", no expiry date")
    }
    return "        In the file: \(text(wanted, saved.expires)). "
      + "Now: \(isDamaged ? "unknown, because its settings are damaged" : text(now, live.expires)). "
      + "To use the file's, run "
      + commands.map { "secret edit \(saved.name) \($0)" }.joined(separator: ", then ")
  }

  /// Options of `secret edit`, which replace the list in one step. A program that was updated since, or is
  /// another version on this Mac, has another identity, but is the same one for the user.
  private static func programs(from old: [Program]?, to new: [Program]?) -> [String] {
    guard let new else { return old == nil ? [] : ["--program any"] }
    func find(_ program: Program, in list: [Program]) -> Program? {
      list.first { $0.identity == program.identity } ?? list.first { $0.path == program.path }
    }
    let here = new.map { find($0, in: old ?? []) }
    if let old, !here.contains(nil), old.allSatisfy({ find($0, in: new) != nil }) { return [] }
    // Without `.literal`, a quotation mark with an accent would be another character and end the text early.
    let paths = zip(new, here).map {
      ($1 ?? $0).path.replacingOccurrences(of: "'", with: #"'\''"#, options: .literal)
    }
    return [paths.map { "--program '\($0)' " }.joined() + "--only"]
  }

  private func otherVersions(_ saved: BackupEntry) -> [String] {
    guard let live = try? entry(saved.name), live.since != nil, let now = live.programs else { return [] }
    return (saved.limits?.programs ?? []).filter { program in
      now.contains { $0.path == program.path } && !now.contains { $0.identity == program.identity }
    }.map(\.quotedPath)
  }

  private func defaultLimits(applying: Bool) throws -> Limits {
    do {
      guard case .limits(let limits) = try request(.defaultLimits) else {
        throw Failure("Unexpected answer from the secret service")
      }
      return limits
    } catch {
      // The preview has already said that the service does not answer.
      guard !applying else { throw error }
      return .strictest
    }
  }

  /// Without Touch ID, which the caller has already tried.
  private var approvesOtherwise: Bool {
    guard hasLoginKeychain else { return (try? waysToApprove())?.isEmpty == false }
    guard case .ways(_, let passphrase)? = try? request(.ways) else { return false }
    return passphrase
  }

  /// Why an entry of the login Keychain does not fit in the vault. Nil if it does.
  private static func vaultRefuses(_ entry: BackupEntry) -> String? {
    let elsewhere = hasLoginKeychain ? ". Add --keychain to restore it there" : ""
    guard entry.name.utf8.count <= Service.maximumName else {
      return "Its name is longer than \(Service.maximumName) characters\(elsewhere)"
    }
    guard (try? Service.check(description: entry.description)) != nil else {
      return "Its description is too long or has several lines\(elsewhere)"
    }
    return nil
  }

  private func explainLost(_ entries: [BackupEntry]) {
    let lost = entries.compactMap { entry -> String? in
      let mode = entry.limits.flatMap { $0.mode == .ask ? nil : $0.text }
      let parts = [mode, entry.expires.map { "expires \($0)" }].compactMap { $0 }
      return parts.isEmpty ? nil : "\(entry.name) (\(parts.joined(separator: ", ")))"
    }
    if !lost.isEmpty {
      print("The login Keychain has no modes or expiry dates. Left out: \(lost.joined(separator: ", "))")
    }
    let limited = entries.filter { $0.limits?.programs != nil }.map(\.name)
    guard !limited.isEmpty else { return }
    print(
      "The login Keychain cannot limit credentials to certain programs. "
        + "Every program can then ask for these there: \(limited.joined(separator: ", "))")
  }

  private static func accept(_ question: String) throws {
    print(question, terminator: "")
    fflush(stdout)
    guard readLine() == "yes" else { throw Denied("Cancelled") }
  }

  private func acceptUnusable(_ entries: [BackupEntry], toLogin: Bool) throws {
    guard !entries.isEmpty else { return }
    print(
      "\(Words.approving) is unavailable. Until it works, secret cannot use these entries on this \(Words.computer):"
    )
    for entry in entries { print("  \(entry.name)\(entry.protection(toLogin: toLogin))") }
    try Self.accept("Type yes to restore anyway: ")
  }
}

extension Backup {
  static func stopped(at name: String, _ error: Error) -> Error {
    let message = "Nothing was backed up. Problem with \(name): \(error)"
    return error is Denied ? Denied(message) : Failure(message)
  }
}

extension Store {
  /// Every login entry, for a backup that the user has just approved.
  fileprivate func readAll(_ names: [String]) throws -> [BackupEntry] {
    guard !names.isEmpty else { return [] }
    print("macOS may ask for permission once per entry.")
    // Those dialogs can take minutes, so notice a value or rule that changes meanwhile.
    let changed = { (name: String) in try self.details(name).modified }
    let before = try names.map(changed)
    let entries = try names.map { name in
      do {
        let entry = BackupEntry(
          name: name, value: try read(name),
          description: try details(name).description,
          rule: try policy(name))
        try entry.check()
        return entry
      } catch { throw Backup.stopped(at: name, error) }
    }
    guard try self.names() == names, try names.map(changed) == before else {
      throw Failure("Entries changed during the backup. Run it again.")
    }
    return entries
  }
}
