import Foundation

/// An answer that comes later, once, perhaps before anybody waits for it.
final class LaterAnswer<Answer>: @unchecked Sendable {
  private let lock = NSLock()
  private var answer: Answer?
  private var waiting: CheckedContinuation<Answer, Never>?

  /// Only the first one counts. Returns whether this was it.
  @discardableResult
  func give(_ new: Answer) -> Bool {
    let (isFirst, waiting) = lock.withLock { () -> (Bool, CheckedContinuation<Answer, Never>?) in
      guard answer == nil else { return (false, nil) }
      answer = new
      defer { self.waiting = nil }
      return (true, self.waiting)
    }
    waiting?.resume(returning: new)
    return isFirst
  }

  func wait(seconds: TimeInterval, otherwise: Answer) async -> Answer {
    let timeout = Task {
      try await Task.sleep(nanoseconds: UInt64(seconds * 1e9))
      give(otherwise)
    }
    defer { timeout.cancel() }
    return await withCheckedContinuation { continuation in
      let ready = lock.withLock { () -> Answer? in
        if answer == nil { waiting = continuation }
        return answer
      }
      if let ready { continuation.resume(returning: ready) }
    }
  }
}

/// One connected extension, through the helper that its browser started.
struct BrowserLink {
  let key: Data
  let nonce: Data
  var isProved = false
  /// When the user last clicked it.
  var offered: TimeInterval?
  /// The helper waits for this.
  var waiting: LaterAnswer<ServiceMessage>?
  /// Not sent yet.
  var queue: [BrowserTask] = []
  /// What the extension is working on, one at a time.
  var sent: BrowserTask?
  /// One at a time too.
  var visit: Visit?
  /// Whether something may be on its way to the site.
  var isFilling: Bool {
    guard let sent, sent.id == visit?.id, case .fill = sent.step else { return false }
    return true
  }

  /// A tab, from before it opens until it closes.
  struct Visit {
    enum Stage: Equatable {
      case opening
      /// The user is being asked about this page.
      case asking(SignInPage)
      case filling
      /// The site wants a code, and `secret` has to ask for it until then.
      case code(SignInPage, until: TimeInterval)
    }
    let id = UUID()
    let sites: Sites
    let asker: Peer
    /// Nil if it only looks at the page. Then the extension closes the tab by itself.
    let grant: UUID?
    var stage = Stage.opening
    /// What was sent to the site.
    var progress = SignInProgress()
    var answer = LaterAnswer<BrowserReport>()
  }
}

/// Browsers. Every function here runs while the service holds its lock.
extension Service {
  static let offerSeconds: TimeInterval = 120
  package static let browserWait: TimeInterval = 240
  package static let pageSeconds: TimeInterval = 60
  /// A username and a password can be on two pages, and a code can have to wait for the next one.
  package static let signInSeconds = 2 * pageSeconds + codeSeconds
  private static let codeSeconds: TimeInterval = 10

  // MARK: The helper

  func answer(_ message: BrowserMessage, from peer: Peer) throws -> Reply {
    switch message {
    case .hello(let key, let offers):
      guard links[peer] == nil else { throw Failure("Unsupported message") }
      try Browser.check(key: key)
      guard links.keys.filter({ $0.uid == peer.uid }).count < Browser.maximum else {
        throw Failure("Too many browsers are connected")
      }
      let nonce = Self.nonce()
      links[peer] = BrowserLink(key: key, nonce: nonce, offered: offers ? uptime() : nil)
      return .now(.nonce(nonce))
    case .prove(let signature):
      guard let link = links[peer], !link.isProved,
        Browser.isSigned(signature, nonce: link.nonce, by: link.key)
      else {
        drop(browser: peer)
        throw Denied("The browser could not prove its key")
      }
      // A browser that connects again does so before the service has noticed that the old one is gone.
      for (other, old) in links
      where other.uid == peer.uid && other != peer && old.key == link.key && old.isProved {
        drop(browser: other)
      }
      links[peer]?.isProved = true
      return .now(.done)
    case .wait:
      guard let link = links[peer], link.isProved else { throw Denied("The browser has not proved its key") }
      guard link.waiting == nil else { throw Failure("Unsupported message") }
      let answer = LaterAnswer<ServiceMessage>()
      links[peer]?.waiting = answer
      sendTask(to: peer)
      return .later { [self] in
        let message = await answer.wait(seconds: Self.browserWait, otherwise: .notYet)
        // After a timeout, a task must not go to somebody who has stopped waiting.
        lock.withLock { if links[peer]?.waiting === answer { links[peer]?.waiting = nil } }
        return message
      }
    case .report(let id, let report):
      guard let link = links[peer], let sent = link.sent, sent.id == id else {
        throw Failure("Nobody waits for this page any more")
      }
      links[peer]?.sent = nil
      if sent.step == .close { return .now(.done) }
      guard let visit = link.visit, visit.id == id, visit.stage == .opening || visit.stage == .filling else {
        throw Failure("Nobody waits for this page any more")
      }
      if visit.grant == nil { links[peer]?.visit = nil }
      visit.answer.give(report)
      return .now(.done)
    }
  }

  private func add(_ step: BrowserTask.Step, to peer: Peer, _ id: UUID) {
    links[peer]?.queue.append(BrowserTask(id: id, step: step))
    sendTask(to: peer)
  }

  private func sendTask(to peer: Peer) {
    guard var link = links[peer], let waiting = link.waiting, link.sent == nil, !link.queue.isEmpty else {
      return
    }
    link.waiting = nil
    // If this wait has just ended, the task stays for the next one.
    if waiting.give(.browserTask(link.queue[0])) { link.sent = link.queue.removeFirst() }
    links[peer] = link
  }

  /// A connection has ended: that of a helper, or of somebody who asked for a page.
  func drop(browser peer: Peer) {
    endVisits(askedBy: peer)
    // Without its helper, the extension closes its tabs.
    guard let link = links.removeValue(forKey: peer) else { return }
    link.waiting?.give(.notYet)
    guard let visit = link.visit else { return }
    visit.answer.give(.problem(.disconnected, submitted: link.isFilling))
    // Approving it now would do nothing.
    if visit.grant != nil { refuse(visit.asker, counting: false) }
  }

  // MARK: Tabs

  /// Where the login of this connection is being signed in to.
  private func visit(askedBy peer: Peer) -> (helper: Peer, visit: BrowserLink.Visit)? {
    for (helper, link) in links { if let visit = link.visit, visit.asker == peer { return (helper, visit) } }
    return nil
  }

  private func startVisit(_ login: Login, in name: String, from peer: Peer, grant: UUID?) throws
    -> BrowserLink.Visit
  {
    let entry = try vault.entry(login.password, uid: peer.uid)
    guard let sites = entry.details.sites else { throw Failure(Sites.missing(login.name)) }
    guard let browser = try vault.browsers(uid: peer.uid).first(where: { $0.name == name }) else {
      throw Failure("There is no browser called \(name)")
    }
    guard let helper = link(to: browser.key, uid: peer.uid) else {
      throw Failure("\(name) is not connected. Open that browser profile, or click the extension there")
    }
    guard links[helper]?.visit == nil else { throw Failure("\(name) is busy. Try again in a moment") }
    let visit = BrowserLink.Visit(sites: sites, asker: peer, grant: grant)
    links[helper]?.visit = visit
    add(.open(sites, keeps: grant != nil), to: helper, visit.id)
    return visit
  }

  /// Also closes its tab.
  private func endVisit(_ id: UUID) {
    guard let helper = links.first(where: { $0.value.visit?.id == id })?.key, var link = links[helper] else {
      return
    }
    let closes = link.visit?.grant != nil && !link.queue.contains { $0.id == id && $0.step.opens }
    link.visit = nil
    // It can hold a password.
    link.queue.removeAll { $0.id == id }
    links[helper] = link
    if closes { add(.close, to: helper, id) }
  }

  /// At once, whatever the browser is doing.
  func endVisits(of grant: UUID) {
    for link in links.values {
      guard let visit = link.visit, visit.grant == grant else { continue }
      visit.answer.give(.problem(.revoked, submitted: link.isFilling))
      endVisit(visit.id)
    }
  }

  func endVisits(askedBy peer: Peer) {
    while let found = visit(askedBy: peer) { endVisit(found.visit.id) }
  }

  /// Those that the user refused, or did not answer in time.
  func endForgottenVisits() {
    for visit in links.values.compactMap(\.visit) {
      switch visit.stage {
      case .asking where pending[visit.asker] == nil: endVisit(visit.id)
      case .code(_, let until) where uptime() >= until: endVisit(visit.id)
      default: break
      }
    }
  }

  // MARK: The user

  private func link(to key: Data, uid: UserID) -> Peer? {
    links.first { $0.key.uid == uid && $0.value.isProved && $0.value.key == key }?.key
  }

  func browsers(uid: UserID) throws -> ServiceMessage {
    let all = try vault.browsers(uid: uid)
    let known = Set(all.map(\.key))
    // Only the last one that was clicked, because that is the one the user means.
    var offer: (key: Data, time: TimeInterval)?
    for (peer, link) in links where peer.uid == uid && link.isProved && !known.contains(link.key) {
      guard let time = link.offered, uptime() - time < Self.offerSeconds, time >= offer?.time ?? 0 else {
        continue
      }
      offer = (link.key, time)
    }
    let statuses = all.map {
      BrowserStatus(name: $0.name, created: $0.created, isConnected: link(to: $0.key, uid: uid) != nil)
    }
    return .browsers(statuses, offer: offer?.key)
  }

  /// Also checked again after the approval.
  func checkPairing(_ name: String, key: Data, uid: UserID) throws {
    try vault.checkModern(uid: uid)
    try Browser.check(name: name)
    let all = try vault.browsers(uid: uid)
    guard !all.contains(where: { $0.name.lowercased() == name.lowercased() }) else {
      throw Failure("There is a browser called \(name) already. Remove it first")
    }
    guard !all.contains(where: { $0.key == key }) else { throw Failure("This browser is connected already") }
    guard all.count < Browser.maximum else { throw Failure("Remove a browser first") }
    guard link(to: key, uid: uid) != nil else { throw Failure("The browser has disconnected. Try again") }
  }

  func pair(_ name: String, key: Data, uid: UserID) throws {
    try checkPairing(name, key: key, uid: uid)
    let new = Browser(name: name, key: key, created: StoredEntry.Details.now())
    try vault.save(vault.browsers(uid: uid) + [new], uid: uid)
  }

  /// Nil removes all, also if the file cannot be read. Needs no approval, because it only removes access.
  func removeBrowser(_ name: String?, uid: UserID) throws {
    // First, or another browser with this name would get them.
    let grants = Result {
      for rule in try vault.grants(uid: uid, complete: name != nil).rules
      where rule.kind == .signIn && (name == nil || rule.browser == name) {
        _ = try revoke(.one(rule.id), uid: uid)
      }
    }
    if name != nil { try grants.get() }
    var left: [Browser] = []
    var gone: [Data]?
    if let name {
      let all = try vault.browsers(uid: uid)
      guard let old = all.first(where: { $0.name == name }) else {
        throw Failure("There is no browser called \(name)")
      }
      left = all.filter { $0 != old }
      gone = [old.key]
    }
    try vault.save(left, uid: uid)
    for (peer, link) in links where peer.uid == uid && gone?.contains(link.key) != false {
      links[peer]?.offered = nil
      guard let visit = link.visit else { continue }
      visit.answer.give(.problem(.removed, submitted: link.isFilling))
      endVisit(visit.id)
    }
    try grants.get()
  }

  /// Opens the page that a sign-in to this login starts from, and says what is there.
  func openPage(_ request: ServiceRequest, login: String, in name: String, from peer: Peer) throws -> Reply {
    let visit: BrowserLink.Visit
    do { visit = try startVisit(Login(name: login), in: name, from: peer, grant: nil) } catch {
      try? record(request, error is Denied ? "denied" : "failed", uid: peer.uid)
      throw error
    }
    return .later { [self] in
      let report = await visit.answer.wait(seconds: Self.pageSeconds, otherwise: .problem(.late))
      let message: ServiceMessage, result: String
      switch report {
      case .page(let address, let forms, let fields, _):
        result = "success"
        message = .page(
          PageFound(
            place: visit.sites.place(of: address), host: Sites.host(of: address),
            forms: min(max(forms, 0), 100), fields: [.username, .password, .code].filter(fields.contains)))
      case .problem(let problem, _):
        result = problem.isDenied ? "denied" : "failed"
        message = .failed(problem.text, denied: problem.isDenied)
      case .closed:
        (result, message) = ("failed", .failed("Unexpected answer from the browser", denied: false))
      }
      lock.withLock {
        endVisit(visit.id)
        vault.recordAnyway(request.action(), request.names, result, uid: peer.uid)
      }
      return message
    }
  }

  // MARK: Signing in for an agent

  /// Opens the page first, so that the user is only asked about one that can be used.
  func signIn(_ request: ServiceRequest, _ use: GrantUse, from peer: Peer) throws -> Reply {
    var known: AccessRule?
    do {
      guard computer.usesTouchID else { throw Failure("Browsers can only be connected on a Mac for now") }
      let grant = try grant(for: use, uid: peer.uid)
      known = grant
      guard grant.kind == .signIn, let browser = grant.browser else { throw Denied("No matching permission") }
      try checkPrompts(peer.uid)
      guard pending[peer] == nil, visit(askedBy: peer) == nil else {
        throw Failure("Another approval is still waiting")
      }
      let visit: BrowserLink.Visit
      do {
        visit = try startVisit(Login(name: grant.login), in: browser, from: peer, grant: grant.id)
      } catch let problem as Failure {
        logRejected(request, grant: grant, "failed", uid: peer.uid)
        return .now(.signIn(SignInResult(.refused, problem.description)))
      }
      return .later { [self] in
        let report = await visit.answer.wait(seconds: Self.pageSeconds, otherwise: .problem(.late))
        return lock.withLock { askToSignIn(request, grant, visit, report, from: peer) }
      }
    } catch {
      logRejected(request, grant: known, error is Denied ? "denied" : "failed", uid: peer.uid)
      throw error
    }
  }

  private func askToSignIn(
    _ request: ServiceRequest, _ grant: AccessRule, _ visit: BrowserLink.Visit, _ report: BrowserReport,
    from peer: Peer
  ) -> ServiceMessage {
    func end(_ result: SignInResult) -> ServiceMessage {
      endVisit(visit.id)
      vault.recordAnyway(request.action(grant), [grant.name], result.audit, uid: peer.uid)
      return .signIn(result)
    }
    switch SignInStep(report, sites: visit.sites, after: SignInProgress()) {
    case .end(let result): return end(result)
    case .code: return end(SignInResult(.refused, "The site asks for a code first"))
    case .fill(let page):
      guard let helper = self.visit(askedBy: peer)?.helper, links[helper]?.visit?.id == visit.id else {
        return end(SignInResult(.refused, BrowserReport.Problem.closed.text))
      }
      do {
        let username = try vault.entry(grant.name, uid: peer.uid).details.username
        guard !page.fields.contains(.username) || username != nil else {
          return end(
            SignInResult(
              .refused,
              "\(grant.login) has no username. Add it with secret login edit \(grant.login) "
                + "--username TEXT"))
        }
        links[helper]?.visit?.stage = .asking(page)
        return try ask(request, from: peer)
      } catch {
        endVisit(visit.id)
        return Self.failure(error)
      }
    }
  }

  /// The second approval. The page has waited since the password was accepted.
  func askForCode(_ request: ServiceRequest, _ use: GrantUse, from peer: Peer) throws -> ServiceMessage {
    guard let (helper, visit) = visit(askedBy: peer), visit.grant == use.grant,
      case .code(let page, let until) = visit.stage, uptime() < until
    else { throw Denied("No sign-in waits for a code") }
    links[helper]?.visit?.stage = .asking(page)
    do { return try ask(request, from: peer) } catch {
      endVisit(visit.id)
      throw error
    }
  }

  func signInPrompt(_ request: ServiceRequest, _ grant: AccessRule, _ entries: [Vault.Entry], from peer: Peer)
    throws -> String?
  {
    guard case .use(let use) = request, use.how.isSignIn else { return nil }
    guard let visit = visit(askedBy: peer)?.visit, case .asking(let page) = visit.stage else {
      throw Denied("The sign-in page is gone. Try again")
    }
    let places = visit.sites.places(for: page)
    guard use.how == .signIn else { return grant.signInCodePrompt(at: places) }
    return grant.signInPrompt(
      at: places, username: entries.first?.details.username,
      opensOthers: page.host != Sites.host(of: visit.sites.start))
  }

  /// After an approval. Returns the work that fills in the page that the user was asked about.
  func startFilling(_ waiting: Pending, key: Data, from peer: Peer) throws -> () async -> ServiceMessage {
    guard case .use(let use) = waiting.request, let grant = waiting.grant,
      let (helper, visit) = visit(askedBy: peer), visit.grant == grant.id,
      case .asking(let page) = visit.stage
    else { throw Denied("The sign-in page is gone. Try again") }
    guard try vault.entry(grant.name, uid: peer.uid).details.sites == visit.sites else {
      throw Denied("The addresses of this login changed. Try again")
    }
    let entry = waiting.entries[0]
    let value = try entry.open(with: key)
    let otp = use.how == .signInCode ? try OTP(stored: value) : nil
    try vault.record(
      "mcp/\(grant.agent.rawValue)/\(grant.workspace.label)/approved", [entry.details.name], "success",
      uid: peer.uid)
    links[helper]?.visit?.stage = .filling
    let text = { [self] (field: BrowserReport.Field) -> String in
      switch field {
      case .username: return entry.details.username ?? ""
      case .password: return otp == nil ? value : ""
      case .code: return otp?.code(at: date()).digits ?? ""
      case .newPassword: return ""
      }
    }
    let work = { [self] in
      // A code that ends in a moment would arrive too late.
      if let left = otp?.code(at: date()).seconds, left < 5 {
        try? await Task.sleep(nanoseconds: UInt64(left) * 1_000_000_000)
      }
      return await fill(page, visit, waiting, grant, in: helper, from: peer, text)
    }
    // It counts as used even if the answer is unclear.
    guard case .warning(let warning, _) = noted(waiting, .done, uid: peer.uid) else { return work }
    return { .warning(warning, await work()) }
  }

  /// One approval covers a username and a password, also if the site asks for them on two pages.
  private func fill(
    _ first: SignInPage, _ visit: BrowserLink.Visit, _ waiting: Pending, _ grant: AccessRule, in helper: Peer,
    from peer: Peer, _ text: @escaping (BrowserReport.Field) -> String
  ) async -> ServiceMessage {
    var page = first, progress = visit.progress
    let name = waiting.entries[0].details.name
    func end(_ result: SignInResult) -> ServiceMessage {
      endVisit(visit.id)
      try? record(waiting, result.audit, uid: peer.uid)
      return .signIn(result)
    }
    while true {
      progress.add(page)
      let answer = lock.withLock { () -> LaterAnswer<BrowserReport>? in
        // The user may have ended the access or changed the login meanwhile, also between two pages.
        guard isAllowed(waiting, uid: peer.uid), links[helper]?.visit?.id == visit.id,
          (try? vault.entry(name, uid: peer.uid).fingerprint) == waiting.fingerprints[0]
        else { return nil }
        let answer = LaterAnswer<BrowserReport>()
        links[helper]?.visit?.answer = answer
        links[helper]?.visit?.progress = progress
        let values = page.fields.map { BrowserFill.Value(field: $0, text: text($0)) }
        add(
          .fill(BrowserFill(address: page.address, target: page.target, values: values)), to: helper, visit.id
        )
        return answer
      }
      guard let answer else {
        return lock.withLock {
          endVisit(visit.id)
          try? record(waiting, "denied", uid: peer.uid)
          return .failed("Access changed", denied: true)
        }
      }
      let report = await answer.wait(seconds: Self.pageSeconds, otherwise: .problem(.late, submitted: true))
      switch SignInStep(report, sites: visit.sites, after: progress) {
      case .fill(let next): page = next
      case .end(let result): return lock.withLock { end(result) }
      case .code(let page):
        return lock.withLock {
          let code = Login(name: grant.login).code
          guard let entry = try? vault.entry(code, uid: peer.uid),
            EntryKind(rule: entry.details.rule) == .code
          else {
            return end(
              SignInResult(
                .refused,
                "\(page.host) accepted the password and asks for a code, but \(grant.login) has none. "
                  + "Add it with secret otp add \(code)"))
          }
          guard links[helper]?.visit?.id == visit.id else {
            return end(SignInResult(.unknown, BrowserReport.Problem.closed.text))
          }
          links[helper]?.visit?.stage = .code(page, until: uptime() + Self.codeSeconds)
          let result = SignInResult(.needsCode, "\(page.host) asks for a code")
          try? record(waiting, result.audit, uid: peer.uid)
          return .signIn(result)
        }
      }
    }
  }
}

extension BrowserTask.Step {
  fileprivate var opens: Bool {
    if case .open = self { return true }
    return false
  }
}
