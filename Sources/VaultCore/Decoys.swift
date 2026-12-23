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
  /// Whether earlier ones were damaged. Left out otherwise.
  var lost: Bool?

  static let fields: Set = ["alerts", "lost"]

  static func decode(_ content: Data) throws -> Alerts {
    let json = try? JSONSerialization.jsonObject(with: content) as? [String: Any]
    for alert in json?["alerts"] as? [[String: Any]] ?? [] {
      let uses = alert["uses"] as? [String: Any] ?? [:]
      guard Set(alert.keys).isSubset(of: Alert.fields), Set(uses.keys).isSubset(of: Uses.fields) else {
        throw NeedsNewerVersion()
      }
    }
    return try Record.decode(Alerts.self, from: content, fields: fields)
  }

  mutating func add(_ decoy: (id: String, name: String), use: String, program: String?) {
    let now = StoredEntry.Details.now()
    let index = alerts.firstIndex { $0.credential == decoy.id }
    var uses = index.map { alerts[$0].uses } ?? Uses(count: 0, first: now, last: now, use: use)
    (uses.count, uses.last, uses.use, uses.program) = (uses.count + 1, now, use, program)
    let alert = Alert(credential: decoy.id, name: decoy.name, uses: uses)
    if let index { alerts[index] = alert } else { alerts.append(alert) }
  }
}

/// Makes values that look as usual for a name.
enum Decoy {
  private static let lower = "abcdefghijklmnopqrstuvwxyz", digits = "0123456789"
  private static let letters = lower + lower.uppercased() + digits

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

  /// By name.
  func alerts(uid: UserID) throws -> (notices: [Notice], lost: Bool) {
    guard let alerts = try saved(uid) else { return ([], false) }
    let notices = alerts.alerts.map { Notice(name: $0.name, uses: $0.uses) }
    return (notices.sorted { $0.name < $1.name }, alerts.lost == true)
  }

  /// With the names that the decoys have now. One that is gone keeps its last name.
  private func saved(_ uid: UserID) throws -> Alerts? {
    guard var alerts = try open(uid)?.alerts() else { return nil }
    guard !alerts.alerts.isEmpty else { return alerts }
    let names = Dictionary(uniqueKeysWithValues: try decoys(uid: uid).map { ($0.id, $0.name) })
    for (index, alert) in alerts.alerts.enumerated() {
      alerts.alerts[index].name = names[alert.credential] ?? alert.name
    }
    return alerts
  }

  /// Safely on disk when this returns.
  func alert(about decoys: [(id: String, name: String)], use: String, program: String?, uid: UserID) throws {
    guard let vault = try open(uid) else { return }
    var alerts = try vault.alerts()
    for decoy in decoys { alerts.add(decoy, use: use, program: program) }
    try vault.save(alerts)
  }

  /// Only these, because others may have come since the user was asked.
  func clearAlerts(_ notices: [Notice], uid: UserID) throws {
    guard let vault = try open(uid), var alerts = try saved(uid) else { return }
    alerts.alerts.removeAll { notices.contains(Notice(name: $0.name, uses: $0.uses)) }
    alerts.lost = nil
    try vault.save(alerts)
  }

  /// To a copy under another name, so that one decoy keeps one line.
  func carryAlert(from id: String, to name: String, uid: UserID) throws {
    guard let vault = try open(uid) else { return }
    var alerts = try vault.alerts()
    guard let index = alerts.alerts.firstIndex(where: { $0.credential == id }) else { return }
    alerts.alerts[index].credential = try vault.credential(name).id
    alerts.alerts[index].name = name
    try vault.save(alerts)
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
  /// does the request, with the same words as any other problem with the files.
  func saveAlert(about request: ServiceRequest, from peer: Peer) throws {
    let decoys = try decoys(in: request, uid: peer.uid)
    guard !decoys.isEmpty, !continues(request, from: peer) else { return }
    var program = request.use?.program
    // Not checked yet, and the user will see it.
    if program?.wholeMatch(of: #/[A-Za-z0-9._+-]{1,64}/#) == nil { program = nil }
    if case .use(let use) = request { program = use.agent.rawValue }
    let use = request.use?.kind ?? String(request.action().prefix { $0 != "/" })
    try vault.alert(about: decoys, use: use, program: program, uid: peer.uid)
  }

  /// Tells the user about decoys in this request, and about earlier requests for others.
  func mentionDecoys(_ text: String, about request: ServiceRequest, from peer: Peer) throws -> String {
    let names = try decoys(in: request, uid: peer.uid).map(\.name)
    var text = text
    if request.isExport {
      // A backup always has all of them, so this is no sign of a search.
      if !names.isEmpty {
        text +=
          ". \(names.count) of them \(names.count == 1 ? "is a decoy" : "are decoys"), "
          + "which a restore makes ordinary"
      }
    } else if !names.isEmpty {
      let all = max(1, request.names(existing: true).count)
      let what: String
      switch names.count {
      case all: what = all == 1 ? "This is a decoy" : "These are decoys"
      case 1: what = "\(names[0]) is a decoy"
      default: what = "\(names.count) of these are decoys"
      }
      // First, because a long prompt can be cut off at its end.
      text =
        what + (continues(request, from: peer) ? ". " : ". A program is looking for credentials. ") + text
    }
    guard request != .clearAlerts else { return text }
    // At the end, so that nobody can use them to push out what the user approves.
    guard let alerts = try? vault.alerts(uid: peer.uid) else {
      return text + ". ALERT: the alerts about decoys cannot be read now"
    }
    let others = alerts.notices.filter { !names.contains($0.name) }.count
    if others > 0 {
      text +=
        ". ALERT: a program asked for \(others == 1 ? "a decoy" : "\(others) decoys"). "
        + "Run secret list in a terminal"
    } else if alerts.lost {
      text += ". ALERT: earlier alerts about decoys were damaged"
    }
    return text
  }
}

extension ServiceRequest {
  /// Whether it asks for the entries that it names, or would change them. Lists every request, so that a
  /// new one cannot be used before someone decides whether it reports a decoy.
  var asksForEntries: Bool {
    switch self {
    case .read, .code, .delete, .rename, .describe, .rotate, .setUsername, .renameLogin, .deleteLogin,
      .protect, .finishMove, .reopen, .verify, .compare, .export, .exportValue, .allow, .broker, .use,
      .limit, .expire:
      return true
    // A new entry under a name that is taken touches nothing. The content of a damaged one is not known.
    case .list, .add, .addDecoy, .deleteDamaged, .history, .grants, .revoke, .settle, .propose, .forgetOld,
      .downgradePlan, .cancelDowngrade, .leftBehind, .setDefault, .defaultLimits, .ways, .notices,
      .clearNotices, .decoys, .alerts, .clearAlerts, .lock, .check:
      return false
    }
  }
}
