import Foundation

/// Requests for decoys that the user has not cleared yet. In a file of their own, so that deleting a
/// decoy does not delete them.
struct Alerts: Codable, Equatable {
  struct Alert: Codable, Equatable {
    /// The ID of the decoy.
    var credential: String
    /// As it was at the last request.
    var name: String
    var uses: Uses

    static let fields: Set = ["credential", "name", "uses"]
  }
  /// One for each decoy.
  var alerts: [Alert] = []
  /// Backups that nobody has approved, if there were decoys. One line for all of them.
  var backup: Uses?
  /// Requests whose alert had to make room for newer ones. Left out if there are none.
  var dropped: Int?
  /// Whether earlier ones were damaged. Left out otherwise.
  var lost: Bool?

  static let fields: Set = ["alerts", "backup", "dropped", "lost"]
  /// More than one request can name.
  private static let maximum = 100
  /// Has room for that many of the longest ones.
  private static let size = 36_000

  /// Always the same size. Otherwise a program could fill the disk almost completely and see which
  /// requests make the file larger. Those for decoys would.
  func encoded() throws -> Data {
    var all = self
    all.dropOldest()
    var content = try Record.encode(all)
    while content.count > Self.size, !all.alerts.isEmpty {
      all.dropOldest(keeping: all.alerts.count - 1)
      content = try Record.encode(all)
    }
    guard content.count <= Self.size else { throw Failure("The alerts are too large") }
    // Spaces after JSON mean nothing.
    return content + Data(repeating: 32, count: Self.size - content.count)
  }

  private mutating func dropOldest(keeping count: Int = maximum) {
    while alerts.count > count,
      let oldest = alerts.indices.min(by: { alerts[$0].uses.last < alerts[$1].uses.last })
    {
      dropped = (dropped ?? 0) + alerts.remove(at: oldest).uses.count
    }
  }

  static func decode(_ content: Data) throws -> Alerts {
    let json = try? JSONSerialization.jsonObject(with: content) as? [String: Any]
    let alerts = json?["alerts"] as? [[String: Any]] ?? []
    let uses = (alerts.map { $0["uses"] } + [json?["backup"]]).compactMap { $0 as? [String: Any] }
    guard alerts.allSatisfy({ Set($0.keys).isSubset(of: Alert.fields) }),
      uses.allSatisfy({ Set($0.keys).isSubset(of: Uses.fields) })
    else { throw NeedsNewerVersion() }
    return try Record.decode(Alerts.self, from: content, fields: fields)
  }

  mutating func add(_ decoy: (id: String, name: String), use: String, program: String?) {
    add(Alert(credential: decoy.id, name: decoy.name, uses: Uses(now: use, program)))
  }
  /// What was saved apart from these.
  mutating func add(_ more: Alerts) {
    for alert in more.alerts { add(alert) }
    if let new = more.backup { backup = backup?.adding(new) ?? new }
    if let new = more.dropped { dropped = (dropped ?? 0) + new }
    if more.lost == true { lost = true }
    dropOldest()
  }
  private mutating func add(_ alert: Alert) {
    if let index = alerts.firstIndex(where: { $0.credential == alert.credential }) {
      alerts[index].name = alert.name
      alerts[index].uses = alerts[index].uses.adding(alert.uses)
    } else {
      alerts.append(alert)
    }
  }

  var notices: [Notice] {
    alerts.map { Notice(name: $0.name, uses: $0.uses) } + (backup.map { [Notice(name: "", uses: $0)] } ?? [])
  }
}

/// What the user can be told about them.
struct AlertReport {
  /// By name. The one without a name is about backups.
  var notices: [Notice] = []
  var dropped = 0
  var lost = false
  /// False if a file cannot be read now or needs a newer version.
  var isComplete = true

  var isEmpty: Bool { notices.isEmpty && dropped == 0 && !lost && isComplete }
}

extension Uses {
  fileprivate init(now use: String, _ program: String? = nil) {
    let now = StoredEntry.Details.now()
    self.init(count: 1, first: now, last: now, use: use, program: program)
  }
  /// `new` is the later one.
  fileprivate func adding(_ new: Uses) -> Uses {
    Uses(count: count + new.count, first: first, last: new.last, use: new.use, program: new.program)
  }
}

/// Makes values that look as usual for a name.
enum Decoy {
  private static let lower = "abcdefghijklmnopqrstuvwxyz", digits = "0123456789"
  private static let letters = lower + lower.uppercased() + digits

  /// Starts a prompt about several credentials. Has no names in it, because one could look like a part of
  /// this sentence. Short, because it comes on top of the limit of a prompt.
  static func opening(_ decoys: Int, of count: Int) -> String {
    guard decoys < count else { return "These are decoys. A program is looking for credentials. " }
    return "\(decoys) of these \(count) \(decoys == 1 ? "is a decoy" : "are decoys"), "
      + (count - decoys == 1 ? "the other is real. " : "the others are real. ")
  }

  /// Kinds of keys with a check sum are left out, because a wrong one would tell without any request.
  static func value(for name: String) -> String {
    let words = Set(name.lowercased().split { !$0.isLetter && !$0.isNumber }.map(String.init))
    func has(_ any: String...) -> Bool { !words.isDisjoint(with: any) }
    if has("aws") {
      return has("id") ? "AKIA" + random(16, lower.uppercased() + "234567") : random(40, letters + "+/")
    }
    if has("github", "gh") { return random(40, digits + "abcdef") }
    if has("stripe") { return (production(name) ? "sk_live_" : "sk_test_") + random(24, letters) }
    if has("slack") { return "xoxb-\(random(12, digits))-\(random(13, digits))-\(random(24, letters))" }
    if has("openai") { return "sk-\(random(20, letters))T3BlbkFJ\(random(20, letters))" }
    if has("google", "gcp", "firebase") { return "AIza" + random(35, letters + "-_") }
    if has("database", "db", "postgres", "postgresql"), has("url", "uri", "dsn") {
      return "postgres://app:\(random(24, letters))@db.internal:5432/app"
    }
    // The same as `secret generate`.
    return random(32, letters + "-_")
  }

  private static func random(_ count: Int, _ alphabet: String) -> String {
    let alphabet = Array(alphabet)
    var generator = SystemRandomNumberGenerator()
    return String((0..<count).map { _ in alphabet.randomElement(using: &generator)! })
  }
}

extension Vault {
  func decoys(uid: UserID) throws -> [(id: String, name: String)] {
    try open(uid)?.all().items.filter { $0.details.kind == .decoy }.map { ($0.id, $0.details.name) } ?? []
  }

  func alerts(uid: UserID) throws -> AlertReport {
    guard let vault = try open(uid) else { return AlertReport() }
    var (all, unread, _) = try vault.alerts()
    try rename(&all, uid)
    return AlertReport(
      notices: all.notices.sorted { $0.name < $1.name }, dropped: all.dropped ?? 0, lost: all.lost == true,
      isComplete: unread.isEmpty)
  }

  /// To the names that the decoys have now. One that is gone keeps its last name.
  private func rename(_ alerts: inout Alerts, _ uid: UserID) throws {
    guard !alerts.alerts.isEmpty else { return }
    let names = Dictionary(uniqueKeysWithValues: try decoys(uid: uid).map { ($0.id, $0.name) })
    for (index, alert) in alerts.alerts.enumerated() {
      alerts.alerts[index].name = names[alert.credential] ?? alert.name
    }
  }

  /// Safely on disk when this returns. Written even if nothing changes.
  private func changeAlerts(uid: UserID, _ change: (inout Alerts, SealedVault) throws -> Void) throws {
    guard let vault = try open(uid) else { return }
    var (all, unread, _) = try vault.alerts()
    try change(&all, vault)
    try vault.save(all, unread: unread)
  }

  func alert(about decoys: [(id: String, name: String)], use: String, program: String?, uid: UserID) throws {
    try changeAlerts(uid: uid) { all, _ in
      for decoy in decoys { all.add(decoy, use: use, program: program) }
    }
  }

  /// Returns what was there before, and what is there now.
  func alertAboutBackup(uid: UserID) throws -> (old: Uses?, new: Uses) {
    let new = Uses(now: "backup")
    var result = (old: Uses?.none, new: new)
    try changeAlerts(uid: uid) { all, _ in
      result = (all.backup, all.backup?.adding(new) ?? new)
      all.backup = result.new
    }
    return result
  }

  /// The user approved it, so it was no search. Keeps those that came before and after it.
  func forgetBackup(_ backup: (old: Uses?, new: Uses), uid: UserID) throws {
    try changeAlerts(uid: uid) { all, _ in
      guard var now = all.backup, now.first == backup.new.first else { return }
      if now == backup.new { return all.backup = backup.old }
      now.count -= 1
      all.backup = now.count > 0 ? now : nil
    }
  }

  /// Only these, because others may have come since the user was asked.
  func clearAlerts(_ report: AlertReport, uid: UserID) throws {
    let notices = report.notices
    try open(uid)?.setAlertsAside(unread: !report.isComplete, damaged: report.lost)
    try changeAlerts(uid: uid) { all, _ in
      try rename(&all, uid)
      all.alerts.removeAll { notices.contains(Notice(name: $0.name, uses: $0.uses)) }
      if let backup = all.backup, notices.contains(Notice(name: "", uses: backup)) { all.backup = nil }
      let dropped = (all.dropped ?? 0) - report.dropped
      all.dropped = dropped > 0 ? dropped : nil
      all.lost = nil
    }
  }

  /// To a copy under another name, so that one decoy keeps one line.
  func carryAlert(from id: String, to name: String, uid: UserID) throws {
    guard try open(uid)?.alerts().all.alerts.contains(where: { $0.credential == id }) == true else { return }
    try changeAlerts(uid: uid) { all, vault in
      guard let index = all.alerts.firstIndex(where: { $0.credential == id }) else { return }
      all.alerts[index].credential = try vault.credential(name).id
      all.alerts[index].name = name
    }
  }
}

extension Service {
  /// The decoys that a request asks for or would change.
  private func decoys(in request: ServiceRequest, uid: UserID) throws -> [(id: String, name: String)] {
    guard request.asksForEntries else { return [] }
    let decoys = try vault.decoys(uid: uid)
    guard !decoys.isEmpty, !request.isExport else { return decoys }
    var names = request.names(existing: true)
    if case .use(let use) = request { names = (try? grant(for: use, uid: uid)).map { [$0.name] } ?? [] }
    return decoys.filter { names.contains($0.name) }
  }

  /// Comes before any answer, so that stopping `secret` early does not hide the request. If this fails, so
  /// does the request. The same is written if no decoy is involved, because with a full disk a difference
  /// would tell which ones are decoys, and could not leave an alert.
  func saveAlert(about request: ServiceRequest, from peer: Peer) throws {
    guard request.asksForEntries, !continues(request, from: peer) else { return }
    let decoys = try decoys(in: request, uid: peer.uid)
    if request.isExport {
      // One line, because a backup always asks for all of them.
      backups[peer] = nil
      if !decoys.isEmpty { return backups[peer] = try vault.alertAboutBackup(uid: peer.uid) }
    }
    var program = request.use?.program
    // Not checked yet, and the user will see it.
    if program?.wholeMatch(of: #/[A-Za-z0-9._+-]{1,64}/#) == nil { program = nil }
    if case .use(let use) = request { program = use.agent.rawValue }
    let use = request.use?.kind ?? String(request.action().prefix { $0 != "/" })
    try vault.alert(about: decoys, use: use, program: program, uid: peer.uid)
  }

  /// After an approval.
  func forgetBackup(_ peer: Peer) {
    guard let backup = backups.removeValue(forKey: peer) else { return }
    // If this fails, the user is told about it once more.
    try? vault.forgetBackup(backup, uid: peer.uid)
  }

  /// Tells the user about decoys in this request, and about earlier requests for others.
  func mentionDecoys(_ text: String, about request: ServiceRequest, from peer: Peer) throws -> String {
    let names = try decoys(in: request, uid: peer.uid).map(\.name)
    var text = text
    if request.isExport {
      // A backup always has all of them, so this is no sign of a search.
      if !names.isEmpty {
        text += ". \(names.count) of them \(names.count == 1 ? "is a decoy" : "are decoys")"
      }
    } else if !names.isEmpty {
      let all = max(1, request.names(existing: true).count)
      // First, because a long prompt can be cut off at its end.
      if all > 1 {
        text = Decoy.opening(names.count, of: all) + text
      } else {
        let isNew = continues(request, from: peer)
        text = "This is a decoy. " + (isNew ? "" : "A program is looking for credentials. ") + text
      }
    }
    guard request != .clearAlerts else { return text }
    // At the end, so that nobody can use them to push out what the user approves.
    guard let alerts = try? vault.alerts(uid: peer.uid) else { return text + ". " + Self.unreadableAlerts }
    let others = alerts.notices.filter {
      if $0.name.isEmpty { return !request.isExport || backups[peer]?.old != nil }
      return request.isExport || !names.contains($0.name)
    }
    let count = others.filter { !$0.name.isEmpty }.count
    if alerts.dropped > 0 {
      text += ". ALERT: a program asked for \(count > 1 ? "at least \(count) " : "")decoys"
    } else if count > 0 {
      text += ". ALERT: a program asked for \(count == 1 ? "a decoy" : "\(count) decoys")"
    } else if !others.isEmpty {
      text += ". ALERT: a backup was requested"
    } else if alerts.lost {
      text += ". ALERT: earlier alerts about decoys were damaged"
    }
    if !others.isEmpty || alerts.dropped > 0 { text += ". Run secret list in a terminal" }
    return text + (alerts.isComplete ? "" : ". " + Self.unreadableAlerts)
  }

  package static let unreadableAlerts = "ALERT: the alerts about decoys cannot be read now"
}

extension ServiceRequest {
  /// Whether it asks for the entries that it names, or would change them. Lists every request, so that a
  /// new one cannot be used before someone decides whether it reports a decoy.
  var asksForEntries: Bool {
    switch self {
    case .read, .code, .delete, .rename, .describe, .rotate, .setUsername, .setSites, .renameLogin,
      .deleteLogin, .protect, .finishMove, .reopen, .verify, .compare, .export, .exportValue, .allow, .broker,
      .use,
      .limit, .allowPrograms, .expire, .moveIn:
      return true
    // A new entry under a name that is taken touches nothing. The content of a damaged one is not known.
    case .list, .add, .addDecoy, .deleteDamaged, .history, .grants, .revoke, .settle, .propose, .forgetOld,
      .downgradePlan, .cancelDowngrade, .leftBehind, .setDefault, .defaultLimits, .ways, .notices,
      .clearNotices, .decoys, .alerts, .clearAlerts, .lock, .check, .browsers, .pairBrowser, .removeBrowser,
      // Only a login with addresses, which a decoy never has, gets any further.
      .openInBrowser:
      return false
    }
  }
}
