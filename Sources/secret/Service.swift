import Foundation

/// The caller, as reported by macOS. Never taken from a message.
struct Peer: Hashable {
  let uid: uid_t
  let connection: UUID
}

/// Decides every request for isolated entries. Knows nothing about how messages arrive.
final class Service: @unchecked Sendable {
  private struct Pending {
    let request: ServiceRequest
    let challenge: Challenge
    let statement: Data
    let keys: UserKeys
    /// The entries as the user approved them, in request order. Empty for a damaged entry.
    let entries: [Vault.Entry]
    let fingerprints: [Data]
  }

  /// Every prompt about one entry fits with names up to this length, so none can get stuck.
  static let maximumName = 80
  private static let maximumWaiting = 4
  private static let pageSize = 262_144
  private static let maximumRead = 131_072
  private static let moveSeconds: TimeInterval = 120

  private let vault: Vault
  private let uptime: () -> TimeInterval
  private let maximumEntries: Int
  private let lock = NSLock()
  private var pending: [Peer: Pending] = [:]
  private var refusals = Refusals()
  /// Entries added on a connection that is still open, as they were saved.
  private var added: [Peer: [String: Data]] = [:]
  /// Entries released by an approved move, as they were then.
  private var moving: [Peer: (entries: [String: Data], deadline: TimeInterval)] = [:]
  /// Rejected requests logged in the current minute, so they cannot flood the history.
  private var rejected: [uid_t: (minute: Int, count: Int)] = [:]

  init(
    vault: Vault, uptime: @escaping () -> TimeInterval = Service.clock, maximumEntries: Int = 2000
  ) {
    self.vault = vault
    self.uptime = uptime
    self.maximumEntries = maximumEntries
  }

  /// Keeps counting during sleep, and cannot be moved by changing the date.
  static func clock() -> TimeInterval {
    TimeInterval(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) / 1e9
  }

  func handle(_ data: Data, from peer: Peer) -> Data {
    lock.lock()
    defer { lock.unlock() }
    dropExpired()
    let reply: ServiceMessage
    do { reply = try respond(to: data, from: peer) } catch let error as Denied {
      reply = .failed(error.description, denied: true)
    } catch let error as Failure {
      reply = .failed(error.description, denied: false)
    } catch {
      // Unexpected errors can carry paths or other details, so do not pass them on.
      reply = .failed("The service could not finish this request", denied: false)
    }
    let tooLarge = ServiceMessage.failed("The reply is too large", denied: false)
    return (try? Wire.encode(reply)) ?? (try? Wire.encode(tooLarge)) ?? Data()
  }

  func disconnected(_ peer: Peer) {
    lock.lock()
    defer { lock.unlock() }
    dropExpired()
    refuse(peer)
    added[peer] = nil
    moving[peer] = nil
  }

  // MARK: Requests

  private func respond(to data: Data, from peer: Peer) throws -> ServiceMessage {
    switch try Wire.decode(ClientMessage.self, from: data) {
    case .cancel:
      refuse(peer)
      return .done
    case .proof(let proof): return try finish(proof, from: peer)
    case .status:
      // Root cannot have credentials. It asks during an update, about all users.
      if peer.uid == 0 {
        return .status(version: version, enrolled: false, entries: try vault.readable())
      }
      guard vault.isEnrolled(uid: peer.uid) else {
        return .status(version: version, enrolled: false, entries: 0)
      }
      return .status(version: version, enrolled: true, entries: try vault.ids(uid: peer.uid).count)
    case .request(let request):
      _ = try vault.keys(uid: peer.uid)
      if case .list(let after) = request { return try page(after: after, uid: peer.uid) }
      try checkNames(request)
      if case .add(let name, let value, let description, let rule) = request {
        do {
          try check(name, value: value, description: description, rule: rule)
          try checkSpace(for: name, uid: peer.uid)
        } catch {
          logRejected(request, "failed", uid: peer.uid)
          throw error
        }
        return try logged(request, uid: peer.uid) {
          try add(name, value: value, description: description, rule: rule, uid: peer.uid)
          added[peer, default: [:]][name] = try vault.entry(name, uid: peer.uid).fingerprint
          return .done
        }
      }
      switch request {
      case .reopen(let name):
        let entry = try unchanged(name, in: added[peer], uid: peer.uid)
        return .lock(
          entry.stored.lock, unlockingHandle: try vault.keys(uid: peer.uid).unlockingHandle)
      case .verify(let name, let value, let key):
        guard try unchanged(name, in: added[peer], uid: peer.uid).open(with: key).hasSameBytes(as: value) else {
          throw Failure("\(name) was not saved correctly")
        }
        return .done
      case .finishMove(let name):
        let entries = moving[peer].flatMap { uptime() < $0.deadline ? $0.entries : nil }
        return try logged(request, uid: peer.uid) {
          _ = try unchanged(name, in: entries, uid: peer.uid)
          moving[peer]?.entries[name] = nil
          try vault.delete(id: Vault.id(name), uid: peer.uid)
          return .done
        }
      default: break
      }
      return .challenge(try ask(request, from: peer))
    }
  }

  /// Checked before anything is stored, shown or logged.
  private func checkNames(_ request: ServiceRequest) throws {
    if case .check = request { return }
    if case .deleteDamaged(let id) = request {
      guard id.wholeMatch(of: #/[0-9a-f]{64}/#) != nil else { throw Failure("Unknown entry") }
      return
    }
    let names = request.names
    guard (1...64).contains(names.count), Set(names).count == names.count else {
      throw Failure("Name each entry once, up to 64 entries")
    }
    for name in names {
      guard name.utf8.count <= Self.maximumName else {
        throw Failure("Isolated entry names can have up to \(Self.maximumName) characters")
      }
      try validate(name)
    }
    if case .read(_, .run(let program)) = request {
      // This text appears in the approval, so it must not be able to say anything else.
      guard program.wholeMatch(of: #/[A-Za-z0-9._+-]{1,64}/#) != nil else {
        throw Failure("Unsupported program name")
      }
    }
  }

  /// These requests need no fingerprint, so they work only on the exact entry this connection
  /// has just added or been allowed to move.
  private func unchanged(_ name: String, in known: [String: Data]?, uid: uid_t) throws
    -> Vault.Entry
  {
    guard let fingerprint = known?[name] else { throw Denied("This needs an approval first") }
    let entry = try vault.entry(name, uid: uid)
    guard entry.fingerprint == fingerprint else { throw Denied("\(name) has changed") }
    return entry
  }

  private func page(after: String, uid: uid_t) throws -> ServiceMessage {
    let all = try vault.all(uid: uid)
    var page: [IsolatedEntry] = [], size = 0
    let rest = all.entries.filter { after.isEmpty || $0.name > after }
    for details in rest {
      let entry = IsolatedEntry(
        name: details.name, description: details.description, rule: details.rule,
        modified: details.modified)
      size += try JSONEncoder().encode(entry).count
      if size > Self.pageSize && !page.isEmpty { break }
      page.append(entry)
    }
    return .entries(page, damaged: after.isEmpty ? all.damaged : [], more: page.count < rest.count)
  }

  private func checkSpace(for name: String, uid: uid_t) throws {
    guard !vault.contains(name, uid: uid) else { throw Failure("\(name) already exists") }
    let all = try vault.all(uid: uid)
    guard all.entries.count + all.damaged.count < maximumEntries else {
      throw Failure("The service is full")
    }
  }

  private func add(
    _ name: String, value: String, description: String, rule: String, uid: uid_t
  ) throws {
    let now = StoredEntry.Details.now()
    let details = StoredEntry.Details(
      uid: uid, name: name, description: description, rule: rule, created: now, modified: now,
      revision: UUID())
    try vault.write(
      StoredEntry(value, details: details, for: vault.keys(uid: uid).unlocking),
      name: name, uid: uid, replacing: false)
  }

  private func check(_ name: String, value: String, description: String, rule: String) throws {
    guard !rule.isEmpty else { throw Failure("Isolated entries always need approval") }
    guard description.utf8.count <= 1024, !hasHiddenText(description) else {
      throw Failure("Use one line of up to 1,024 bytes for the description")
    }
    try BackupEntry(name: name, value: value, description: description, rule: rule).check()
  }

  /// Checks a request and prepares its prompt. Changes no entry.
  private func ask(_ request: ServiceRequest, from peer: Peer) throws -> Challenge {
    let now = uptime()
    guard !refusals.isPaused(uid: peer.uid, now: now) else {
      throw Denied("Too many refused approvals. Try again in a minute")
    }
    guard pending[peer] == nil, pending.keys.filter({ $0.uid == peer.uid }).count < Self.maximumWaiting
    else { throw Failure("Another approval is still waiting") }
    var entries: [Vault.Entry] = [], damaged = false
    let fingerprints: [Data]
    do {
      if let id = request.deletedID {
        // A damaged entry can still be deleted. The approval applies to that exact file.
        let found = try vault.fingerprint(id: id, uid: peer.uid)
        damaged = found.damaged
        if case .deleteDamaged = request, !damaged { throw Failure("That entry is not damaged") }
        fingerprints = [found.hash]
      } else {
        entries = try request.names(existing: true).map { try vault.entry($0, uid: peer.uid) }
        fingerprints = entries.map(\.fingerprint)
      }
      try checkRules(request, entries: entries, uid: peer.uid)
    } catch {
      logRejected(request, error is Denied ? "denied" : "failed", uid: peer.uid)
      throw error
    }
    let text = request.prompt(damaged: damaged)
    guard !hasHiddenText(text), text.utf8.count <= 200 else {
      throw Failure("The approval text is too long. Use fewer entries, or a shorter address")
    }
    let keys = try vault.keys(uid: peer.uid)
    var generator = SystemRandomNumberGenerator()
    let challenge = Challenge(
      id: UUID(), text: text,
      nonce: Data((0..<32).map { _ in UInt8.random(in: 0...255, using: &generator) }),
      expires: now + Approval.seconds, signingHandle: keys.signingHandle,
      unlockingHandle: keys.unlockingHandle, locks: entries.map(\.stored.lock))
    let waiting = Pending(
      request: request, challenge: challenge,
      statement: try Approval.statement(
        challenge, request: Wire.encode(ClientMessage.request(request)), uid: peer.uid),
      keys: keys, entries: entries, fingerprints: fingerprints)
    try record(request, "attempt", uid: peer.uid)
    pending[peer] = waiting
    return challenge
  }

  private func checkRules(_ request: ServiceRequest, entries: [Vault.Entry], uid: uid_t) throws {
    let brokerOnly = entries.contains { $0.details.rule != "touch" }
    switch request {
    case .read(_, .move): break
    case .read, .protect:
      guard !brokerOnly else { throw Denied("Broker-only entry") }
    default: break
    }
    guard entries.reduce(0, { $0 + $1.stored.box.count }) <= Self.maximumRead else {
      throw Failure("These values are too large to send together. Use fewer entries")
    }
    switch request {
    case .rename(_, let to):
      guard !vault.contains(to, uid: uid) else { throw Failure("\(to) already exists") }
    case .rotate(let name, let value):
      let details = entries[0].details
      try check(name, value: value, description: details.description, rule: details.rule)
    case .describe(let name, let text):
      try check(name, value: "unchanged", description: text, rule: "touch")
    case .protect(_, let rule) where rule != "touch": _ = try endpoint(rule)
    default: break
    }
  }

  // MARK: Approvals

  private func finish(_ proof: Proof, from peer: Peer) throws -> ServiceMessage {
    // Removed first, so an approval can never be tried twice.
    guard let waiting = pending.removeValue(forKey: peer) else {
      throw Denied("No approval is waiting, or it expired")
    }
    return try logged(waiting.request, uid: peer.uid, attempt: false) {
      guard proof.id == waiting.challenge.id, proof.keys.count == waiting.challenge.locks.count,
        Approval.isSigned(proof, statement: waiting.statement, by: waiting.keys.signing)
      else {
        countRefusal(uid: peer.uid)
        throw Denied("Approval could not be verified")
      }
      // The prompt may have been open for a while.
      guard try vault.keys(uid: peer.uid) == waiting.keys,
        try fingerprints(waiting, uid: peer.uid) == waiting.fingerprints
      else { throw Denied("The entry changed while the approval was open") }
      let reply = try perform(waiting, keys: proof.keys, uid: peer.uid)
      _ = try Wire.encode(reply)
      if case .read(let names, .move) = waiting.request {
        moving[peer] = (
          Dictionary(uniqueKeysWithValues: zip(names, waiting.fingerprints)),
          uptime() + Self.moveSeconds
        )
      }
      return reply
    }
  }

  private func fingerprints(_ waiting: Pending, uid: uid_t) throws -> [Data] {
    if let id = waiting.request.deletedID {
      return [(try? vault.fingerprint(id: id, uid: uid).hash) ?? Data()]
    }
    return waiting.entries.map {
      (try? vault.entry($0.details.name, uid: uid).fingerprint) ?? Data()
    }
  }

  private func perform(_ waiting: Pending, keys: [Data], uid: uid_t) throws -> ServiceMessage {
    let values = try zip(waiting.entries, keys).map { try $0.open(with: $1) }
    func save(
      _ value: String, replacing: Bool = true,
      _ change: (inout StoredEntry.Details) -> Void = { _ in }
    ) throws {
      var details = waiting.entries[0].details
      change(&details)
      details.modified = StoredEntry.Details.now()
      details.revision = UUID()
      try check(
        details.name, value: value, description: details.description, rule: details.rule)
      try vault.write(
        StoredEntry(value, details: details, for: waiting.keys.unlocking), name: details.name,
        uid: uid, replacing: replacing)
    }
    switch waiting.request {
    case .list, .add, .finishMove, .reopen, .verify: throw Failure("Unexpected approval")
    case .compare(let name, let value):
      guard values[0].hasSameBytes(as: value) else { throw Move.differ(name) }
    case .read: return .values(values)
    case .check: break
    case .delete, .deleteDamaged: try vault.delete(id: waiting.request.deletedID!, uid: uid)
    // Opening the old value first proves that nobody changed the entry's rule on disk.
    case .rotate(_, let value): try save(value)
    case .describe(_, let text): try save(values[0]) { $0.description = text }
    case .protect(_, let rule): try save(values[0]) { $0.rule = rule }
    case .rename(let name, let to):
      // Save the new name before removing the old one. A crash can leave both, never neither.
      try save(values[0], replacing: false) { $0.name = to }
      try vault.delete(id: Vault.id(name), uid: uid)
    }
    return .done
  }

  private func refuse(_ peer: Peer) {
    guard let waiting = pending.removeValue(forKey: peer) else { return }
    try? record(waiting.request, "denied", uid: peer.uid)
    countRefusal(uid: peer.uid)
  }

  /// A pause also ends prompts that are already waiting, or a caller could queue them in advance.
  private func countRefusal(uid: uid_t) {
    guard refusals.add(uid: uid, now: uptime()) else { return }
    for (peer, waiting) in pending where peer.uid == uid {
      pending[peer] = nil
      try? record(waiting.request, "denied", uid: uid)
    }
  }

  private func dropExpired() {
    let now = uptime()
    for (peer, waiting) in pending where now >= waiting.challenge.expires { refuse(peer) }
  }

  // MARK: History

  private func logged(
    _ request: ServiceRequest, uid: uid_t, attempt: Bool = true, _ work: () throws -> ServiceMessage
  ) throws -> ServiceMessage {
    if attempt { try record(request, "attempt", uid: uid) }
    do {
      let reply = try work()
      try? record(request, "success", uid: uid)
      return reply
    } catch {
      try? record(request, error is Denied ? "denied" : "failed", uid: uid)
      throw error
    }
  }

  private func logRejected(_ request: ServiceRequest, _ result: String, uid: uid_t) {
    let minute = Int(uptime() / 60)
    let count = rejected[uid]?.minute == minute ? rejected[uid]!.count : 0
    rejected[uid] = (minute, count + 1)
    if count < 60 { try? record(request, result, uid: uid) }
  }

  private func record(_ request: ServiceRequest, _ result: String, uid: uid_t) throws {
    let names = request.names.isEmpty ? ["service"] : request.names
    try vault.record(request.action, names, result, uid: uid)
  }
}

extension ServiceRequest {
  /// Every entry this request is about. A rename also mentions its new name.
  var names: [String] { names(existing: false) }

  func names(existing: Bool) -> [String] {
    switch self {
    case .list, .check: return []
    case .read(let names, _): return names
    case .rename(let name, let to): return existing ? [name] : [name, to]
    case .deleteDamaged(let id): return ["damaged/\(id)"]
    case .add(let name, _, _, _), .delete(let name), .describe(let name, _), .rotate(let name, _),
      .protect(let name, _), .finishMove(let name), .reopen(let name), .verify(let name, _, _),
      .compare(let name, _):
      return [name]
    }
  }

  var deletedID: String? {
    switch self {
    case .delete(let name): return Vault.id(name)
    case .deleteDamaged(let id): return id
    default: return nil
    }
  }

  var action: String {
    switch self {
    case .list: return "list"
    case .check: return "check"
    case .finishMove: return "moved"
    case .reopen, .verify: return "verify"
    case .compare: return "compare"
    case .add: return "add"
    case .read(_, .show): return "show"
    case .read(_, .copy): return "copy"
    case .read(_, .move): return "move"
    case .read(_, .run(let program)): return "run/\(program)"
    case .delete, .deleteDamaged: return "delete"
    case .rename: return "rename"
    case .describe: return "describe"
    case .rotate: return "rotate"
    case .protect: return "protect"
    }
  }

  /// Completes the sentence "secret is trying to …".
  func prompt(damaged: Bool) -> String {
    let list = names(existing: true).joined(separator: ", ")
    switch self {
    case .list, .add, .finishMove, .reopen, .verify: return action
    case .read(_, .move): return "move \(list) to the login Keychain"
    case .compare: return "compare \(list) with its copy in the login Keychain"
    case .check: return "check that Touch ID works with isolated credentials"
    case .read(_, .show): return "show \(list) in the terminal"
    case .read(_, .copy): return "copy \(list) to the clipboard"
    case .read(_, .run(let program)): return "give \(list) to the program \"\(program)\""
    case .delete: return "delete \(list)" + (damaged ? ", which is damaged" : "")
    case .deleteDamaged(let id): return "delete the damaged entry \(id.prefix(12))"
    case .rename(_, let to): return "rename \(list) to \(to)"
    case .describe(_, let text): return "describe \(list) as \"\(Self.short(text))\""
    case .rotate: return "replace the value of \(list)"
    case .protect(_, "touch"): return "let \(list) be used with approval"
    case .protect(_, let rule): return "let \(list) be used only for \(rule)"
    }
  }

  /// Counts bytes, because one visible character can hide thousands of combining marks.
  private static func short(_ text: String) -> String {
    let text = text.replacingOccurrences(of: "\"", with: "'")
    var result = String.UnicodeScalarView(), size = 0
    for scalar in text.unicodeScalars {
      size += String(scalar).utf8.count
      if size > 70 { return String(result) + "…" }
      result.append(scalar)
    }
    return String(result)
  }
}
