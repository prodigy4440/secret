import Foundation

/// An answer that comes later, once, perhaps before anybody waits for it.
final class LaterAnswer: @unchecked Sendable {
  private let lock = NSLock()
  private var answer: ServiceMessage?
  private var waiting: CheckedContinuation<ServiceMessage, Never>?

  /// Only the first one counts.
  func give(_ new: ServiceMessage) {
    let waiting = lock.withLock { () -> CheckedContinuation<ServiceMessage, Never>? in
      guard answer == nil else { return nil }
      answer = new
      defer { self.waiting = nil }
      return self.waiting
    }
    waiting?.resume(returning: new)
  }

  func wait(seconds: TimeInterval, otherwise: ServiceMessage) async -> ServiceMessage {
    let timeout = Task {
      try await Task.sleep(nanoseconds: UInt64(seconds * 1e9))
      give(otherwise)
    }
    defer { timeout.cancel() }
    return await withCheckedContinuation { continuation in
      let ready = lock.withLock { () -> ServiceMessage? in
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
  var waiting: LaterAnswer?
  /// One at a time.
  var task: Task?
  struct Task {
    let task: BrowserTask
    let asker: Peer
    let answer: LaterAnswer
    var isSent = false
  }
}

/// Browsers. Every function here runs while the service holds its lock.
extension Service {
  static let offerSeconds: TimeInterval = 120
  package static let browserWait: TimeInterval = 240
  package static let pageSeconds: TimeInterval = 60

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
      let answer = LaterAnswer()
      links[peer]?.waiting = answer
      sendTask(to: peer)
      return .later { [self] in
        let message = await answer.wait(seconds: Self.browserWait, otherwise: .notYet)
        // After a timeout, a task must not go to somebody who has stopped waiting.
        lock.withLock { if links[peer]?.waiting === answer { links[peer]?.waiting = nil } }
        return message
      }
    case .report(let id, let report):
      guard let task = links[peer]?.task, task.isSent, task.task.id == id else {
        throw Failure("Nobody waits for this page any more")
      }
      links[peer]?.task = nil
      task.answer.give(Self.answer(to: report, for: task.task.sites))
      return .now(.done)
    }
  }

  private func sendTask(to peer: Peer) {
    guard let link = links[peer], let waiting = link.waiting, let task = link.task, !task.isSent else {
      return
    }
    links[peer]?.task?.isSent = true
    links[peer]?.waiting = nil
    waiting.give(.browserTask(task.task))
  }

  private static func answer(to report: BrowserReport, for sites: Sites) -> ServiceMessage {
    switch report {
    case .page(let address, let forms, let fields):
      return .page(
        PageFound(
          place: sites.place(of: address), host: Sites.host(of: address), forms: min(max(forms, 0), 100),
          fields: [.username, .password, .code].filter(fields.contains)))
    case .problem(.access):
      return .failed(
        "The extension may not see these sites yet. Click its icon in that browser, allow them, and try again",
        denied: true)
    case .problem(.debugger):
      return .failed(
        "Another program, such as the one an agent controls the browser with, was connected to the new tab",
        denied: true)
    case .problem(.closed): return .failed("The tab was closed", denied: false)
    case .problem(.slow): return .failed("The page did not finish loading", denied: false)
    case .problem(.failed): return .failed("The browser could not open the page", denied: false)
    }
  }

  /// A connection has ended: that of a helper, or of somebody who asked for a page.
  func drop(browser peer: Peer) {
    for (other, link) in links where link.task?.asker == peer { links[other]?.task = nil }
    guard let link = links.removeValue(forKey: peer) else { return }
    link.waiting?.give(.notYet)
    link.task?.answer.give(.failed("The browser disconnected", denied: false))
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
      guard let task = links[peer]?.task else { continue }
      links[peer]?.task = nil
      task.answer.give(.failed("The browser was removed", denied: true))
    }
  }

  /// Opens the page that a sign-in to this login starts from, and says what is there.
  func openPage(_ request: ServiceRequest, login: String, in name: String, from peer: Peer) throws -> Reply {
    let task = try { () throws -> BrowserLink.Task in
      do {
        let entry = try vault.entry(Login(name: login).password, uid: peer.uid)
        guard let sites = entry.details.sites else {
          throw Failure(
            "\(login) has no addresses. Add them with secret login edit \(login) --start HTTPS_URL")
        }
        guard let browser = try vault.browsers(uid: peer.uid).first(where: { $0.name == name }) else {
          throw Failure("There is no browser called \(name)")
        }
        guard let helper = link(to: browser.key, uid: peer.uid) else {
          throw Failure("\(name) is not connected. Open that browser profile, or click the extension there")
        }
        guard links[helper]?.task == nil else { throw Failure("\(name) is busy. Try again in a moment") }
        let task = BrowserLink.Task(
          task: BrowserTask(id: UUID(), sites: sites), asker: peer, answer: LaterAnswer())
        links[helper]?.task = task
        sendTask(to: helper)
        return task
      } catch {
        try? record(request, error is Denied ? "denied" : "failed", uid: peer.uid)
        throw error
      }
    }()
    return .later { [self] in
      let late = ServiceMessage.failed("The browser did not answer in time", denied: false)
      let message = await task.answer.wait(seconds: Self.pageSeconds, otherwise: late)
      lock.withLock {
        for (helper, link) in links where link.task?.task.id == task.task.id { links[helper]?.task = nil }
        var result = "success"
        if case .failed(_, let denied) = message { result = denied ? "denied" : "failed" }
        vault.recordAnyway(request.action(), request.names, result, uid: peer.uid)
      }
      return message
    }
  }
}
