import Foundation
import VaultCore

/// What `secret review` found, worked out from lists that any program can ask for. It has nothing that
/// differs for a decoy.
struct Review {
  /// Days that count as soon, and days without a use that count as long.
  private static let soon = 30
  private static let long = 90

  enum Reason: String, Encodable {
    case expired, noEnd, noFolder, noCredential

    var text: String {
      switch self {
      case .expired: return "expired"
      case .noEnd: return "no end"
      case .noFolder: return "no folder"
      case .noCredential: return "no credential"
      }
    }
  }
  typealias Folder = Workspace.State
  enum Vault: String, Encodable {
    case ready, unreadable
    /// Without the service, or with the files of v0.7.0, there are no dates.
    case missing, older
  }

  struct Access {
    let rule: AccessRule
    let isolated: Bool
    let reasons: [Reason]
    let isReplaced: Bool
  }
  struct Expiry: Encodable {
    let name: String
    let expires: String
    let expired: Bool
    fileprivate let days: Int
    private enum CodingKeys: CodingKey { case name, expires, expired }
  }
  struct Unused {
    let name: String
    let lastUsed: Date?
    let since: Date
  }

  let now: Date
  /// Gregorian, with the time zone to use.
  let calendar: Calendar
  private(set) var access: [Access] = []
  private(set) var dates: [Expiry] = []
  private(set) var unused: [Unused] = []
  /// In words. While there are any, the review is not complete.
  var unreadable: [String] = []
  /// Nil if the login Keychain could not be read.
  var loginCredentials: Int?
  var vault = Vault.ready
  /// Only if that is too short ago to tell what is unused.
  private(set) var recordedSince: Date?
  /// When a backup was last made, read from the audit log. Advisory: the log can be edited or cleared.
  var lastBackup: Date?
  /// Vault credentials changed after `lastBackup`. Login-Keychain ones have no dates to compare.
  private(set) var changedSinceBackup = 0
  /// Whether there are vault credentials whose backups the audit log records, so the review stays quiet
  /// for a login-Keychain-only setup, where a backup is not recorded and the note could never clear.
  var hasCredentials = false

  init(now: Date, calendar: Calendar = Calendar(identifier: .gregorian)) {
    self.now = now
    self.calendar = calendar
  }

  // MARK: Days

  /// Whole days from today until this one, or nil if it is not a date.
  func days(until text: String) -> Int? {
    let bytes = Array(text.utf8)
    guard bytes.count == 10, bytes[4] == 45, bytes[7] == 45 else { return nil }
    let parts = text.split(separator: "-").compactMap { part in
      part.utf8.allSatisfy { (48...57).contains($0) } ? Int(part) : nil
    }
    guard parts.count == 3 else { return nil }
    let date = DateComponents(year: parts[0], month: parts[1], day: parts[2])
    guard let day = Self.number(of: date), let today = number(of: now) else { return nil }
    return day - today
  }

  private func number(of date: Date) -> Int? {
    Self.number(of: calendar.dateComponents([.year, .month, .day], from: date))
  }

  /// Counted where every day has 24 hours.
  private static func number(of day: DateComponents) -> Int? {
    var calendar = Calendar(identifier: .gregorian)
    calendar.timeZone = TimeZone(secondsFromGMT: 0)!
    guard day.isValidDate(in: calendar), let date = calendar.date(from: day) else { return nil }
    return Int((date.timeIntervalSince1970 / 86400).rounded(.down))
  }

  private func isLongAgo(_ date: Date) -> Bool {
    guard let day = number(of: date), let today = number(of: now) else { return false }
    return today - day > Self.long
  }

  private func text(_ date: Date) -> String { Places.day(date, in: calendar) }

  private static func date(_ milliseconds: Int) -> Date {
    Date(timeIntervalSince1970: Double(milliseconds) / 1000)
  }

  // MARK: Finding

  func isUnused(_ entry: IsolatedEntry) -> Bool {
    guard let since = entry.since else { return false }
    return [since, entry.modified, entry.used ?? since].allSatisfy { isLongAgo(Self.date($0)) }
  }

  /// Every credential in the vault.
  mutating func add(_ entries: [IsolatedEntry]) {
    if entries.contains(where: { $0.mode == nil }) { vault = .older }
    for entry in entries where entry.mode != nil {
      guard let since = entry.since else {
        let name = Completion.safe([entry.name]).first
        unreadable.append(
          "The settings of \(Self.shown(entry.name)) are damaged, so its expiry date and last use are unknown. "
            + "Choose again, with secret edit \(name ?? "NAME") \(VaultCore.Vault.repair(entry.kind))")
        continue
      }
      if let expires = entry.expires {
        if let days = days(until: expires) {
          if days <= Self.soon {
            dates.append(Expiry(name: entry.name, expires: expires, expired: days < 0, days: days))
          }
        } else {
          unreadable.append("The expiry date of \(Self.shown(entry.name)) is not a date")
        }
      }
      if isUnused(entry) {
        unused.append(
          Unused(name: entry.name, lastUsed: entry.used.map(Self.date), since: Self.date(since)))
      }
    }
    dates.sort { ($0.expires, $0.name) < ($1.expires, $1.name) }
    unused.sort { ($0.lastUsed ?? $0.since, $0.name) < ($1.lastUsed ?? $1.since, $1.name) }
    recordedSince = entries.compactMap(\.since).min().map(Self.date).flatMap { isLongAgo($0) ? nil : $0 }
  }

  /// Records the last backup and counts the vault credentials changed since then.
  mutating func noteBackup(_ date: Date?, changedAmong entries: [IsolatedEntry]) {
    lastBackup = date
    changedSinceBackup =
      date.map { since in entries.filter { $0.mode != nil && Self.date($0.modified) > since }.count } ?? 0
  }

  /// The newest `backup` that succeeded, from audit-log bytes. The log is untrusted, so this is advisory.
  static func lastBackupTime(in history: Data) -> Date? {
    let parser = ISO8601DateFormatter()
    var latest: Date?
    for line in String(decoding: history, as: UTF8.self).split(separator: "\n") {
      // Each audit line is "<time> <action> <name> <result>"; the service merges logs and appends a
      // " (your account)"/" (service)" marker, so match the result at its place, not as the last token.
      let parts = line.split(separator: " ").map(String.init)
      guard parts.count >= 4, parts[1] == "backup", parts[3] == "success",
        let when = parser.date(from: parts[0])
      else { continue }
      if latest.map({ when > $0 }) ?? true { latest = when }
    }
    return latest
  }

  /// `names` has every credential in both places. It is nil if some could not be read, because then
  /// nobody knows whether one is missing.
  mutating func add(
    _ rules: [AccessRule], isolated: Bool, names: Set<String>?, folder: (Workspace) -> Folder = Folder.init
  ) {
    for rule in rules {
      let place = folder(rule.workspace)
      var reasons: [Reason] = []
      if let expires = rule.expires {
        if expires <= now { reasons.append(.expired) }
      } else {
        reasons.append(.noEnd)
      }
      if place == .gone || place == .replaced { reasons.append(.noFolder) }
      if let names, !names.contains(rule.name) { reasons.append(.noCredential) }
      if place == .unknown {
        unreadable.append(
          "The folder of agent access \(rule.id) cannot be read: \(Self.shown(rule.workspace.path))")
      }
      guard !reasons.isEmpty else { continue }
      access.append(Access(rule: rule, isolated: isolated, reasons: reasons, isReplaced: place == .replaced))
    }
  }

  // MARK: Showing

  func lines(home: String = NSHomeDirectory()) -> [String] {
    var parts: [[String]] = []
    if !access.isEmpty {
      let rows = access.map { item -> [String] in
        var notes: [String] = []
        if item.reasons.contains(.expired), let date = item.rule.expires {
          notes.append("since " + text(date))
        }
        if item.isReplaced { notes.append("something else is there now") }
        if item.rule.repoScope != nil { notes.append("whole repository") }
        let path = item.rule.workspace.path
        let folder = path.hasPrefix(home + "/") ? "~" + path.dropFirst(home.count) : path
        return [
          Self.label(item.reasons.map(\.text).joined(separator: ", ")), item.rule.agent.rawValue,
          Self.shown(item.rule.name), Self.shown(folder), notes.joined(separator: ", "),
        ]
      }
      let indent = String(repeating: " ", count: 4 + Self.width(rows, 0))
      parts.append(
        ["Agent access"]
          + zip(Self.table(rows), access).flatMap {
            [$0, indent + "secret access revoke \($1.rule.id.uuidString)"]
          })
    }
    if !dates.isEmpty {
      parts.append(
        ["Expiry dates"]
          + Self.table(
            dates.map { item in
              let days = item.days == 0 ? "today" : "in \(item.days) day\(item.days == 1 ? "" : "s")"
              return [
                Self.label(item.expired ? "expired" : "soon"), Self.shown(item.name),
                item.expires + (item.expired ? "" : ", " + days),
              ]
            }))
    }
    if !unused.isEmpty {
      parts.append(
        ["Not used for \(Self.long) days"]
          + Self.table(
            unused.map {
              [
                Self.shown($0.name),
                $0.lastUsed.map { "last used " + text($0) } ?? "no use recorded since " + text($0.since),
              ]
            }))
    }
    if !unreadable.isEmpty {
      parts.append(["Not complete, because this cannot be read"] + unreadable.map { "  " + Self.visible($0) })
    }
    if parts.isEmpty { parts.append(["Nothing needs attention"]) }
    if let recordedSince { parts.append(["Last use is known only since " + text(recordedSince)]) }
    if hasCredentials {
      if let lastBackup {
        var line = "Last backup on " + text(lastBackup)
        if changedSinceBackup > 0 {
          line += ", \(changedSinceBackup) credential\(changedSinceBackup == 1 ? "" : "s") changed since"
        }
        parts.append([line])
      } else {
        parts.append(["No backup recorded. Run secret backup to make one."])
      }
    }
    let notes = [loginText, vaultText].compactMap { $0 }
    if !notes.isEmpty { parts.append(notes) }
    return Array(parts.joined(separator: [""]))
  }

  private var loginText: String? {
    guard let count = loginCredentials, count > 0 else { return nil }
    return "\(count) credential\(count == 1 ? " is" : "s are") in the login Keychain, "
      + "which records no dates or use."
  }

  private var vaultText: String? {
    switch vault {
    case .missing: return "Expiry dates and last use need the vault. To set it up, run secret service install"
    case .older: return "The vault records no dates or use until you run secret service update"
    case .unreadable: return nil
    case .ready:
      guard let count = loginCredentials, count > 0 else { return nil }
      return "To move \(count == 1 ? "it" : "them"), run secret vault import"
    }
  }

  private static func label(_ text: String) -> String { text.prefix(1).uppercased() + text.dropFirst() }

  /// A long name must not push the rest of every line away.
  private static func width(_ rows: [[String]], _ column: Int) -> Int {
    let longest = rows.map { $0[column].count }.max() ?? 0
    return column == 0 && rows[0].count > 2 ? max(longest, 14) : min(longest, 40)
  }

  private static func table(_ rows: [[String]]) -> [String] {
    let widths = rows.first?.indices.map { width(rows, $0) } ?? []
    return rows.map { row in
      var line = ""
      for (column, text) in row.enumerated() where !text.isEmpty {
        line += "  " + text
        guard column < row.count - 1, !row[column + 1].isEmpty else { continue }
        line += String(repeating: " ", count: max(0, widths[column] - text.count))
      }
      return line
    }
  }

  /// A grant is a file that any program can write, so its name and folder are shown as they are only if
  /// they are plain.
  fileprivate static func shown(_ text: String) -> String {
    let isPlain = text.utf8.count <= 160 && text.wholeMatch(of: #/[A-Za-z0-9_.\/~@%+=:,-]+/#) != nil
    return isPlain && text.utf8.allSatisfy { $0 < 128 }
      ? text : Program(path: text, identity: "").quotedPath
  }

  /// For messages, which can have other languages.
  private static func visible(_ text: String) -> String {
    text.unicodeScalars.map {
      hasHiddenText(String($0)) ? "\\u{" + String($0.value, radix: 16, uppercase: true) + "}" : String($0)
    }.joined()
  }
}

/// The same facts, with complete dates.
extension Review: Encodable {
  private enum CodingKeys: CodingKey {
    case access, dates, unused, unreadable, loginCredentials, vault, recordedSince
    case lastBackup, changedSinceBackup
  }

  func encode(to encoder: Encoder) throws {
    var all = encoder.container(keyedBy: CodingKeys.self)
    try all.encode(access, forKey: .access)
    try all.encode(dates, forKey: .dates)
    try all.encode(unused, forKey: .unused)
    try all.encode(unreadable, forKey: .unreadable)
    try all.encodeIfPresent(loginCredentials, forKey: .loginCredentials)
    try all.encode(vault, forKey: .vault)
    try all.encodeIfPresent(recordedSince?.formatted(.iso8601), forKey: .recordedSince)
    try all.encodeIfPresent(lastBackup?.formatted(.iso8601), forKey: .lastBackup)
    if lastBackup != nil { try all.encode(changedSinceBackup, forKey: .changedSinceBackup) }
  }
}

extension Review.Access: Encodable {
  private enum CodingKeys: CodingKey { case id, agent, name, folder, kind, expires, reasons, isolated }

  func encode(to encoder: Encoder) throws {
    var all = encoder.container(keyedBy: CodingKeys.self)
    try all.encode(rule.id, forKey: .id)
    try all.encode(rule.agent, forKey: .agent)
    try all.encode(rule.name, forKey: .name)
    try all.encode(rule.workspace.path, forKey: .folder)
    try all.encode(rule.kind, forKey: .kind)
    try all.encodeIfPresent(rule.expires?.formatted(.iso8601), forKey: .expires)
    try all.encode(reasons, forKey: .reasons)
    // As in `secret access list`.
    if isolated { try all.encode(true, forKey: .isolated) }
  }
}

extension Review.Unused: Encodable {
  private enum CodingKeys: CodingKey { case name, lastUsed, since }

  func encode(to encoder: Encoder) throws {
    var all = encoder.container(keyedBy: CodingKeys.self)
    try all.encode(name, forKey: .name)
    try all.encodeIfPresent(lastUsed?.formatted(.iso8601), forKey: .lastUsed)
    try all.encode(since.formatted(.iso8601), forKey: .since)
  }
}

extension Places {
  /// Reads each part on its own, so that one problem hides nothing else. Access comes before the names,
  /// so that a credential that is added meanwhile is not called missing.
  func review(now: Date = Platform.now) -> Review {
    var review = Review(now: now)
    var isComplete = true
    let local = localAccess(&review)

    var isolated: [AccessRule] = []
    var foundEntries: [IsolatedEntry] = []
    var names = Set<String>()
    var isReady = false
    do {
      isReady = try client() != nil
      if !isReady { review.vault = .missing }
    } catch {
      review.vault = .unreadable
      review.unreadable.append("The vault. \(error)")
      isComplete = false
    }
    if isReady {
      do {
        let (rules, damaged) = try grants()
        isolated = rules
        if !damaged.isEmpty {
          review.unreadable.append(
            "Agent access in the vault (\(damaged.count)). Try again, also after restarting this \(Words.computer). If that "
              + "does not help, remove all agent access with secret access revoke --all")
        }
      } catch { review.unreadable.append("Agent access in the vault. \(error)") }
    }
    do {
      let login = Set(try store.names())
      review.loginCredentials = login.count
      names.formUnion(login)
    } catch {
      review.unreadable.append("The login Keychain. \(error)")
      isComplete = false
    }
    if isReady {
      do {
        let found = try entries()
        foundEntries = found
        let damaged = try damagedEntries()
        review.add(found)
        names.formUnion(found.map(\.name) + damaged.compactMap(\.name))
        review.unreadable += damaged.map(problem)
        // One without a name could be any credential.
        if damaged.contains(where: { $0.name == nil }) { isComplete = false }
      } catch {
        review.vault = .unreadable
        review.unreadable.append("The credentials in the vault. \(error)")
        isComplete = false
      }
    }
    review.add(local, isolated: false, names: isComplete ? names : nil)
    review.add(isolated, isolated: true, names: isComplete ? names : nil)
    review.hasCredentials = !foundEntries.isEmpty
    review.noteBackup(Review.lastBackupTime(in: (try? history()) ?? Data()), changedAmong: foundEntries)
    return review
  }

  private func localAccess(_ review: inout Review) -> [AccessRule] {
    let access = AccessFile()
    // `readable` would take a folder that it may not look at for one that does not exist.
    if UserFiles.isMissing(access.directory.path) { return [] }
    guard UserFiles.canList(access.directory.path), let (rules, damaged) = try? access.readable()
    else {
      review.unreadable.append(
        "Agent access for the login Keychain, in \(Review.shown(access.directory.path))")
      return []
    }
    for file in damaged {
      let id = UUID(uuidString: file.deletingPathExtension().lastPathComponent)
      review.unreadable.append(
        "Agent access in \(Review.shown(file.path)). Update secret, or remove "
          + (id.map { "it with secret access revoke \($0.uuidString)" } ?? "this file"))
    }
    return rules.sorted { ($0.name, $0.id.uuidString) < ($1.name, $1.id.uuidString) }
  }
}
