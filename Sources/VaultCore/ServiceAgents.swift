import Foundation

/// Grants and web requests. Every function here runs while the service holds its lock, except
/// the work returned by `start`.
extension Service {
  /// A change that was sent. `finished` lists the records to remove once the agent knows the result.
  struct Change {
    var finished: [String] = []
  }
  private static let maximumGrants = 500
  private static let pageSize = 262_144
  private static let historyPart = 2_097_152

  // MARK: Grants

  func grantPage(after: String, uid: UserID) throws -> ServiceMessage {
    let all = try vault.grants(uid: uid)
    let rest = all.rules.filter { $0.id.uuidString > after }
    var page: [AccessRule] = []
    var size = 0
    for rule in rest {
      size += try JSONEncoder().encode(rule).count
      if size > Self.pageSize && !page.isEmpty { break }
      page.append(rule)
    }
    return .grants(page, damaged: after.isEmpty ? all.damaged : [], more: page.count < rest.count)
  }

  /// Everything a new grant promises must still be true for this entry.
  func checkGrant(_ rule: AccessRule, entry: StoredEntry.Details, uid: UserID) throws {
    try rule.validateRule()
    guard let created = rule.created, abs(created.timeIntervalSince(date())) < 120 else {
      throw Failure("New grants must start now and expire")
    }
    guard rule.minutes == 0 || !computer.usesTerminal else {
      throw Failure("Here, every use by an agent needs its own approval, so leave out --minutes")
    }
    guard rule.kind != .otp || EntryKind(rule: entry.rule) == .code else {
      throw Failure("\(rule.name) is not an authenticator code")
    }
    if rule.kind == .signIn {
      guard computer.usesTouchID else { throw Failure("Browsers can only be connected on a Mac for now") }
      guard entry.sites != nil else { throw Failure(Sites.missing(rule.login)) }
      guard try vault.browsers(uid: uid).contains(where: { $0.name == rule.browser }) else {
        throw Failure("There is no browser called \(rule.browser ?? "")")
      }
    } else if let action = rule.action {
      try checkHost(of: action.url, matches: entry.rule)
    } else if let url = rule.url {
      guard try endpoint(entry.rule).absoluteString == url else {
        throw Failure("Use the address registered with secret protect")
      }
    }
    let rules = try vault.grants(uid: uid, complete: true).rules
    guard !rules.contains(where: { $0.conflicts(with: rule) && $0.active(at: date()) }) else {
      throw Failure("Revoke the existing rule first")
    }
    guard rules.count < Self.maximumGrants else { throw Failure("Revoke unused grants first") }
  }

  /// Replaces an expired grant for the same thing.
  package func save(grant rule: AccessRule, uid: UserID) throws {
    let entry = try vault.entry(rule.name, uid: uid)
    try checkGrant(rule, entry: entry.details, uid: uid)
    let expired = try vault.grants(uid: uid).rules.filter { $0.conflicts(with: rule) }
    try vault.save(rule, uid: uid)
    for old in expired { try vault.deleteGrant(old.id.uuidString, uid: uid) }
  }

  /// Takes effect at once: also ends short approvals, and prompts that are still open.
  func revoke(_ filter: GrantFilter, uid: UserID) throws -> ServiceMessage {
    for (peer, waiting) in pending where peer.uid == uid {
      var rule = waiting.grant
      if case .allow(let new) = waiting.request { rule = new }
      guard let rule, filter.matches(rule) else { continue }
      pending[peer] = nil
      try? record(waiting.request, grant: waiting.grant, "denied", uid: uid)
    }
    let all = try vault.grants(uid: uid)
    var count = 0
    var kept = all.damaged.count
    var problem: Error?
    func remove(_ id: String, _ action: String, _ name: String) {
      if let id = UUID(uuidString: id) {
        leases.end(grant: id)
        endVisits(of: id)
      }
      do {
        try vault.deleteGrant(id, uid: uid)
        count += 1
        try? vault.record(action, [name], "success", uid: uid)
      } catch { problem = error }
    }
    for rule in all.rules where filter.matches(rule) {
      remove(
        rule.id.uuidString, "revoke/\(rule.agent.rawValue)/\(rule.workspace.label)", rule.name)
    }
    for id in all.damaged where filter == .all || filter == UUID(uuidString: id).map(GrantFilter.one) {
      remove(id, "revoke", "damaged-grant")
      kept -= 1
    }
    if let problem { throw problem }
    if case .one = filter { kept = 0 }
    let sent = sending.values.filter { $0.uid == uid && filter.matches($0.grant) }.count
    return .revoked(count, damaged: kept, sending: sent)
  }

  /// Removes an entry. A later entry with the same name must not inherit its grants.
  func remove(id: String, uid: UserID) throws {
    try endGrants(id: id, uid: uid)
    try vault.delete(id: id, uid: uid)
  }

  func endGrants(id: String, uid: UserID) throws {
    for rule in try vault.grants(uid: uid, complete: true).rules
    where try vault.isEntry(id, named: rule.name, uid: uid) {
      _ = try revoke(.one(rule.id), uid: uid)
    }
  }

  // MARK: Checks

  func grant(for use: GrantUse, uid: UserID) throws -> AccessRule {
    guard let rule = try vault.grants(uid: uid).rules.first(where: { $0.id == use.grant }),
      rule.agent == use.agent, rule.workspace == use.workspace, rule.active(at: date())
    else { throw Denied("No matching permission") }
    return rule
  }

  func checkUse(_ use: GrantUse, grant: AccessRule, rule: String) throws {
    switch use.how {
    case .check, .fetch:
      guard grant.url != nil, grant.action == nil, use.how == .check || grant.fields != nil else {
        throw Denied("No matching permission")
      }
      guard rule == grant.url else { throw Denied("Policy changed") }
    case .act(let choices):
      guard let action = grant.action else { throw Denied("No matching permission") }
      _ = try action.choose(choices.mapValues(\.json))
      try checkHost(of: action.url, matches: rule)
    case .code:
      guard grant.kind == .otp else { throw Denied("No matching permission") }
      guard EntryKind(rule: rule) == .code else { throw Denied("Policy changed") }
    case .signIn, .signInCode:
      guard grant.kind == .signIn else { throw Denied("No matching permission") }
      guard EntryKind(rule: rule) == (use.how == .signIn ? .password : .code) else {
        throw Denied("Policy changed")
      }
    }
  }

  /// The grant may have been revoked or expired since the user was asked.
  func isAllowed(_ waiting: Pending, uid: UserID) -> Bool {
    guard let grant = waiting.grant else { return true }
    return grant.active(at: date())
      && (try? vault.grants(uid: uid).rules.contains(grant)) == true
  }

  /// What a short approval depends on. A new Touch ID key ends it too.
  private func limits(_ grant: AccessRule, uid: UserID) throws -> Data {
    try Wire.encode(grant) + vault.keys(uid: uid).signing
  }

  /// Whether an earlier approval on this connection still covers a request.
  func covers(_ grant: AccessRule, entry: Vault.Entry, request: ServiceRequest, from peer: Peer)
    -> Bool
  {
    // Without its note, the prompt has to say each time that the limits are unknown.
    guard request.usesWeb, grant.action == nil, entry.isComplete,
      let limits = try? limits(grant, uid: peer.uid)
    else {
      return false
    }
    return leases.isActive(
      grant: grant.id, limits: limits, revision: entry.details.revision,
      connection: peer.connection, now: uptime())
  }

  // MARK: Where an agent cannot ask

  /// What the user can decide about now. It has no values, only what the user reads and signs.
  func agentRequests(uid: UserID) throws -> ServiceMessage {
    guard computer.usesTerminal else { throw Failure("Unsupported message") }
    // Without a chip, this is how the user opens the vault, so that agents can ask at all.
    _ = try vault.keys(uid: uid)
    let waiting = pending.filter {
      $0.key.uid == uid && $0.value.isUndecided && isAllowed($0.value, uid: uid)
    }
    return .agentRequests(
      waiting.values.sorted { $0.challenge.expires < $1.challenge.expires }
        .map { AgentRequest(challenge: $0.challenge, request: $0.request) })
  }

  /// What the user says on a connection of their own. The answer never has the result, only whether this
  /// worked, or the same question again after a wrong passphrase.
  func decide(_ id: UUID, _ message: ClientMessage, from peer: Peer) throws -> Reply {
    guard computer.usesTerminal else { throw Failure("Unsupported message") }
    switch message {
    case .waiting, .cancel, .proof: break
    default: throw Failure("Unsupported message")
    }
    let found = pending.first {
      $0.key.uid == peer.uid && $0.key != peer && $0.value.isUndecided && $0.value.challenge.id == id
    }
    guard let (agent, waiting) = found, isAllowed(waiting, uid: peer.uid) else {
      throw Denied("The agent does not wait for this any more")
    }
    pending[agent]?.reader = peer
    switch message {
    case .proof(let proof): return try approve(proof, from: agent)
    case .cancel: refuse(agent)
    default: break
    }
    return .now(.done)
  }

  // MARK: Web requests

  /// Prepares a request, then returns the work that sends it.
  package func start(_ waiting: Pending, key: Data, from peer: Peer) throws
    -> () async -> ServiceMessage
  {
    let entry = waiting.entries[0]
    let uid = peer.uid
    let token = try entry.open(with: key)
    try validateBearer(token)
    guard running[uid, default: 0] < web.maximum else {
      throw Failure("Too many requests are under way")
    }
    let work: () async -> ServiceMessage
    if case .use(let use) = waiting.request, let grant = waiting.grant {
      let label = "mcp/\(grant.agent.rawValue)/\(grant.workspace.label)"
      if case .act(let choices) = use.how, let action = grant.action {
        try vault.record("\(label)/approved", [grant.name], "success", uid: uid)
        work = try change(action, choices: choices, token: token, waiting, from: peer)
      } else {
        try vault.record(
          "\(label)/\(waiting.leased ? "reused" : "approved")", [grant.name], "success", uid: uid)
        if !waiting.leased, entry.isComplete, canLast(waiting, uid: uid) {
          leases.allow(
            name: grant.name, grant: grant.id, limits: try limits(grant, uid: uid),
            revision: entry.details.revision, connection: peer.connection, uid: uid,
            minutes: grant.minutes, changes: false, now: uptime())
          startWatching()
        }
        work = try read(
          grant.url ?? "", token: token, fields: use.how == .fetch ? grant.fields : nil,
          statusOnly: use.how == .check, waiting, from: peer)
      }
    } else {
      work = try read(
        entry.details.rule, token: token, fields: nil, statusOnly: false, waiting, from: peer)
    }
    running[uid, default: 0] += 1
    // It counts as used even if the answer is unclear.
    guard case .warning(let text, _) = noted(waiting, .done, uid: uid) else { return work }
    return { .warning(text, await work()) }
  }

  private func finished(_ waiting: Pending, _ audit: String, uid: UserID) {
    running[uid] = running[uid].flatMap { $0 > 1 ? $0 - 1 : nil }
    do { try record(waiting, audit, uid: uid) } catch is Locked {
      let action = waiting.request.action(waiting.grant)
      for name in waiting.entries.map(\.details.name) {
        let kind = waiting.open.contains(name) ? " open" : waiting.inSession.contains(name) ? " session" : ""
        vault.recordAnyway(action + kind, [name], audit, uid: uid)
      }
    } catch {}
  }

  private func read(
    _ url: String, token: String, fields: FieldList?, statusOnly: Bool, _ waiting: Pending,
    from peer: Peer
  ) throws -> () async -> ServiceMessage {
    let target = try endpoint(url)
    return { [self] in
      var text: String?
      if let reply = try? await web.fetch(target, token, statusOnly) {
        if statusOnly {
          text = "HTTP 2xx"
        } else if let json = reply.json {
          let selected = fields?.select(from: json)
          text = try? jsonText(
            selected.map {
              ["status": reply.status, "fields": $0.fields, "unavailable": $0.unavailable]
            } ?? json)
        }
      }
      return lock.withLock {
        guard let text else {
          leases.end(connection: peer.connection)
          finished(waiting, "failed", uid: peer.uid)
          return .failed("The request failed or its response was rejected", denied: false)
        }
        guard isAllowed(waiting, uid: peer.uid) else {
          finished(waiting, "denied", uid: peer.uid)
          return .failed("Access changed", denied: true)
        }
        finished(waiting, "success", uid: peer.uid)
        return .result(text: text, audit: "success", receipt: nil)
      }
    }
  }

  // MARK: Changes

  /// The same for every grant that would send exactly this change with this entry. The entry comes
  /// last, so its warnings can follow it to a new name.
  private func id(of action: Action, choices: [String: Action.Value], name: String) throws -> String {
    let body = try action.choose(choices.mapValues(\.json)).body ?? Data()
    let url = try endpoint(action.url)
    let path = URLComponents(url: url, resolvingAgainstBaseURL: false)?.percentEncodedPath ?? ""
    // One address can be written in several ways.
    let address = "\(url.host?.lowercased() ?? ""):\(url.port ?? 443)\(path.isEmpty ? "/" : path)"
    let change = [action.method, address, String(decoding: body, as: UTF8.self)]
    return "\(Vault.id(change.joined(separator: "\n")))-\(Vault.id(name))"
  }

  private func unresolved(_ id: String, uid: UserID) throws -> [String] {
    try vault.unresolved(uid: uid).filter { $0.hasPrefix(id) }
  }

  func isUnresolved(_ use: GrantUse, grant: AccessRule, uid: UserID) throws -> Bool {
    guard case .act(let choices) = use.how, let action = grant.action else { return false }
    if try vault.hasDamagedWarnings(uid: uid) { return true }
    return try !unresolved(id(of: action, choices: choices, name: grant.name), uid: uid).isEmpty
  }

  private func change(
    _ action: Action, choices: [String: Action.Value], token: String, _ waiting: Pending,
    from peer: Peer
  ) throws -> () async -> ServiceMessage {
    let id = try id(of: action, choices: choices, name: waiting.entries[0].details.name)
    let earlier = try unresolved(id, uid: peer.uid)
    // An identical change may have been sent while this prompt was open.
    guard waiting.warned || earlier.isEmpty else { throw Denied("The same change was just sent") }
    // One that is still under way has its own result, which may be unclear.
    let known = earlier.filter { sending[$0] == nil }
    let target = try endpoint(action.url)
    let body = try action.choose(choices.mapValues(\.json)).body
    let receipt = UUID()
    let attempt = "\(id)-\(receipt.uuidString)"
    // Until the agent learns a clear result, treat the change as possibly made.
    try vault.remember(attempt, uid: peer.uid)
    changes[peer, default: [:]][receipt] = Change()
    if let grant = waiting.grant { sending[attempt] = (peer.uid, grant) }
    return { [self] in
      let outcome = (try? await web.send(target, action.method, body, token)) ?? .unknown(status: nil)
      return lock.withLock {
        sending[attempt] = nil
        // Without a result to show, the agent must not think that nothing happened.
        let report =
          (try? outcome.report(fields: action.fields)) ?? (text: #"{"outcome":"unknown"}"#, audit: "unknown")
        switch outcome {
        case .succeeded: changes[peer]?[receipt]?.finished = known + [attempt]
        // These settle only this attempt. An earlier unclear one may still have happened.
        case .rejected, .notSent: changes[peer]?[receipt]?.finished = [attempt]
        case .unknown: changes[peer]?[receipt] = nil
        }
        finished(waiting, report.audit, uid: peer.uid)
        return .result(text: report.text, audit: report.audit, receipt: receipt)
      }
    }
  }

  func settle(_ receipt: UUID, from peer: Peer) throws {
    guard let change = changes[peer]?.removeValue(forKey: receipt) else { return }
    try vault.forget(change.finished, uid: peer.uid)
  }

  // MARK: History

  func history(skip: Int, for peer: Peer) throws -> ServiceMessage {
    guard skip >= 0 else { throw Failure("Unsupported message") }
    let rest = try shownHistory(skip: skip, for: peer).dropFirst(skip)
    let more = rest.count > Self.historyPart
    if !more { shown[peer] = nil }
    return .history(Data(rest.prefix(Self.historyPart)), more: more)
  }
}

/// Your account's log can be edited by other programs, so its text cannot be trusted to be plain.
package func plainHistory(_ log: Data) -> Data {
  Data(log.map { $0 == 10 || (32...126).contains($0) ? $0 : 63 })
}

/// Combines your account's history with the service's, each already in time order. The end of each
/// line says where it is from.
package func mergeHistory(_ one: Data, _ two: Data) -> Data {
  var left = one.split(separator: 10)[...]
  var right = two.split(separator: 10)[...]
  var merged = Data()
  func time(_ line: Data.SubSequence) -> String {
    String(decoding: line.prefix { $0 != 32 }, as: UTF8.self)
  }
  while !left.isEmpty || !right.isEmpty {
    let useLeft = right.isEmpty || (!left.isEmpty && time(left.first!) <= time(right.first!))
    merged += useLeft ? plainHistory(left.removeFirst()) : right.removeFirst()
    merged += Data((useLeft ? " (your account)\n" : " (service)\n").utf8)
  }
  return merged
}
