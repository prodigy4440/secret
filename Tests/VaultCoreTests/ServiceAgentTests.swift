import XCTest

@testable import VaultCore
import VaultTesting
#if canImport(VaultMac)
  @testable import VaultMac
#endif

/// Grants, agent requests and history in the service.
final class SealedServiceAgentTests: ServiceAgentTests {
  override var sealing: Bool { true }

  func testAnEarlierApprovalEndsWhenTheSettingsAreDamaged() throws {
    let request = use(try grant(rule(minutes: 5)))
    let sealed = try XCTUnwrap(vault.sealed(alice.uid))
    let note = sealed.folder.appendingPathComponent("notes/" + entryFile("app/token").lastPathComponent)
    let id = note.lastPathComponent
    let saved = try sealed.note(id)
    guard case .result = try approve(request) else { return XCTFail("Not used") }
    guard case .unlock = try send(.request(request)) else { return XCTFail("Asked again") }
    _ = try send(.cancel)
    try Disk.remove(note)
    for _ in 0..<2 {
      now += 61
      XCTAssertTrue(try challenge(request).text.hasPrefix("LIMITS AND PROGRAMS UNKNOWN: GET "))
      _ = try send(.cancel)
      guard case .result = try approve(request) else { return XCTFail("Not used") }
    }
    // What was approved without the note never lasts. Neither if it is lost while the earlier approval is being used.
    try sealed.save(saved, id: id)
    guard case .result = try approve(request) else { return XCTFail("Not used") }
    guard case .unlock(let id, let locks, _) = try send(.request(request)) else { return XCTFail("Asked") }
    try Disk.remove(note)
    assertDenied(try send(.unlocked(id: id, keys: locks.map { try keys.open($0) })))
  }
}

class ServiceAgentTests: ServiceTestCase {
  /// A pretend website.
  final class Site: @unchecked Sendable {
    let lock = NSLock()
    var log: [String] = []
    var reply = Web.Reply(status: 200, json: ["status": "ok", "email": "private-field"])
    var outcome = Outcome.succeeded(status: 200, reply: .json(["status": "ok", "email": "private-field"]))
    var error: Error?
    /// Runs while the request is under way.
    var during: () -> Void = {}
    var requests: [String] { lock.withLock { log } }

    var web: Web {
      var web = Web()
      web.fetch = { url, token, statusOnly in
        self.lock.withLock { self.log.append("GET \(url) \(token) \(statusOnly)") }
        self.during()
        if let error = self.error { throw error }
        return self.reply
      }
      web.send = { url, method, body, token in
        self.lock.withLock {
          self.log.append("\(method) \(url) \(token) \(String(decoding: body ?? Data(), as: UTF8.self))")
        }
        self.during()
        if let error = self.error { throw error }
        return self.outcome
      }
      return web
    }
  }
  let site = Site()
  let project = Workspace(path: "/tmp/project", device: 1, inode: 2)
  let url = "https://a.example/me"
  var date = Date(timeIntervalSince1970: 1_800_000_000)

  override func setUpWithError() throws {
    try super.setUpWithError()
    restart()
    try add("app/token", "tok_1", rule: url)
  }
  func grantFile(_ rule: AccessRule) throws -> URL {
    guard let sealed = try vault.sealed(alice.uid) else {
      return root.appendingPathComponent("users/501/grants/\(rule.id.uuidString).json")
    }
    let id = try XCTUnwrap(sealed.grants().grants.first { $0.rule == rule }?.id)
    return sealed.folder.appendingPathComponent("records/" + id)
  }
  func restart() {
    service = Service(
      vault: vault, web: site.web, uptime: { self.now }, date: { self.date },
      computer: PretendComputer())
  }

  func rule(
    _ kind: AccessRule.Kind = .check, name: String = "app/token", agent: Client = .codex,
    workspace: Workspace? = nil, minutes: Int = 0, url: String?? = nil, action: Action? = nil,
    created: Date? = nil, days: Double = 1
  ) throws -> AccessRule {
    let start = created ?? date
    return AccessRule(
      id: UUID(), agent: agent, workspace: workspace ?? project, name: name,
      url: url ?? (kind == .metadata ? nil : action?.url ?? self.url), minutes: minutes, kind: kind,
      fields: kind == .fetch ? try FieldList("status,missing") : nil, action: action, created: start,
      expires: start.addingTimeInterval(days * 86400))
  }
  func restartAction() throws -> Action {
    try Action(
      file: Data(
        """
        {"name":"restart","method":"POST","url":"https://a.example/restart",\
        "body":{"service":"{{service}}"},"choices":{"service":["web","api",1]},"return":["status"]}
        """.utf8))
  }
  @discardableResult
  func grant(_ rule: AccessRule, line: UInt = #line) throws -> AccessRule {
    XCTAssertEqual(try approve(.allow(rule)), .done, line: line)
    return rule
  }
  func use(
    _ rule: AccessRule, _ how: GrantUse.How = .check, agent: Client? = nil, workspace: Workspace? = nil
  ) -> ServiceRequest {
    .use(
      GrantUse(
        grant: rule.id, agent: agent ?? rule.agent, workspace: workspace ?? rule.workspace, how: how))
  }
  /// Opens the entry without a fingerprint, as a client does during a short approval.
  func reuse(_ request: ServiceRequest, from peer: Peer? = nil) throws -> ServiceMessage {
    guard case .unlock(let id, let locks, _) = try send(.request(request), from: peer) else {
      throw Failure("Expected a short approval")
    }
    let key = try Lock.key(keys.unlocking.publicKey, lock: locks[0]) {
      try keys.unlocking.sharedSecretFromKeyAgreement(with: $0)
    }
    return try send(.unlocked(id: id, keys: [key]), from: peer)
  }
  func grants(_ peer: Peer? = nil) throws -> [AccessRule] {
    guard case .grants(let rules, _, _) = try send(.request(.grants(after: "")), from: peer) else {
      throw Failure("No grants")
    }
    return rules
  }
  func result(_ message: ServiceMessage, line: UInt = #line) -> (text: String, audit: String, receipt: UUID?)
  {
    guard case .result(let text, let audit, let receipt) = message else {
      XCTFail("Expected a result, got \(message)", line: line)
      return ("", "", nil)
    }
    return (text, audit, receipt)
  }
  func history() throws -> String {
    String(decoding: try vault.history(uid: alice.uid), as: UTF8.self)
  }

  // MARK: Grants

  /// Only a Mac can tell which agent asks, so everywhere else each prompt says that nobody checked.
  func testPromptsSayWhatIsKnownAboutTheAgent() throws {
    #if os(macOS)
      let agent = "codex (verified)"
    #else
      let agent = "codex (unverified)"
    #endif
    let read = try rule(.fetch), action = try rule(.action, action: restartAction())
    XCTAssertTrue(read.approval.hasPrefix("Allow \(agent) to read "), read.approval)
    XCTAssertTrue(try rule(.otp).approval.hasPrefix("Allow \(agent) to ask for "))
    XCTAssertTrue(read.usePrompt.contains(" for \(agent) in /"), read.usePrompt)
    XCTAssertTrue(try rule(.otp).codePrompt.hasPrefix("Give \(agent) the current code"))
    XCTAssertTrue(action.actPrompt("").contains(" for \(agent) in /"), action.actPrompt(""))
    XCTAssertTrue(action.reviewText.contains("\nAgent: \(agent)\n"), action.reviewText)
    let summary = try JSONEncoder().encode(read.summary(at: Date()))
    #if os(macOS)
      XCTAssertFalse(String(decoding: summary, as: UTF8.self).contains("erified"))
    #else
      XCTAssertTrue(String(decoding: summary, as: UTF8.self).contains("\"agentVerified\":false"))
    #endif
  }

  func testGrantNeedsApprovalAndMatchingLimits() throws {
    let good = try rule(.fetch, minutes: 5)
    let asked = try challenge(.allow(good))
    XCTAssertEqual(asked.text, good.approval)
    _ = try send(.cancel)
    XCTAssertEqual(try grants(), [])
    try grant(good)
    XCTAssertEqual(try grants(), [good])
    XCTAssertEqual(try grants(bob), [])
    assertFailed(try send(.request(.allow(try rule()))), "Revoke")
    // Another agent, project or action is a separate grant.
    try grant(rule(agent: .claude))
    try grant(rule(workspace: Workspace(path: "/tmp/other", device: 1, inode: 3)))
    try grant(rule(.action, action: restartAction()))
    try add("app/plain")
    try grant(rule(.metadata, name: "app/plain"))
    let other = Workspace(path: "/tmp/third", device: 1, inode: 4)
    for bad in [
      try rule(name: "app/plain", workspace: other),
      try rule(workspace: other, url: "https://b.example/me"),
      try rule(workspace: other, created: date.addingTimeInterval(-7200)),
      try rule(workspace: other, created: date.addingTimeInterval(7200)),
      try rule(workspace: other, days: 91), try rule(workspace: other, minutes: 16),
      try rule(name: "app/missing", workspace: other),
      try rule(workspace: Workspace(path: "/tmp/a\nb", device: 1, inode: 5)),
      try rule(
        .action, workspace: other,
        action: Action(file: Data(#"{"name":"x","method":"POST","url":"https://b.example/x"}"#.utf8))),
    ] { assertFailed(try send(.request(.allow(bad)))) }
    XCTAssertEqual(try grants().count, 5)
    // Kept after a restart, and replaced once expired.
    restart()
    XCTAssertEqual(try grants().count, 5)
    date += 86400
    let new = try rule()
    try grant(new)
    XCTAssertTrue(try grants().contains(new))
    XCTAssertFalse(try grants().contains(good))
  }

  func testLongGrantListsArriveInPages() throws {
    let values = (0..<20).map { "\"" + String(repeating: "x", count: 60) + "\($0)\"" }
    let note = String(repeating: "n", count: 12000)
    for number in 0..<30 {
      let action = try Action(
        file: Data(
          """
          {"name":"a\(number)","method":"POST","url":"https://a.example/x","body":{"note":"\(note)",\
          "v":"{{v}}"},"choices":{"v":[\(values.joined(separator: ","))]}}
          """.utf8))
      try vault.save(rule(.action, action: action), uid: alice.uid)
    }
    var found: [AccessRule] = []
    var more = true
    var pages = 0
    while more {
      guard
        case .grants(let page, _, let next) = try send(
          .request(.grants(after: found.last?.id.uuidString ?? "")))
      else { return XCTFail("No page") }
      found += page
      more = next
      pages += 1
    }
    XCTAssertGreaterThan(pages, 1)
    XCTAssertEqual(Set(found.map(\.id)).count, 30)
  }

  // MARK: Requests

  func testCheckAndFetchReturnOnlyWhatWasAllowed() throws {
    let check = try grant(rule())
    let first = result(try approve(use(check)))
    XCTAssertEqual(first.text, "HTTP 2xx")
    XCTAssertEqual(site.requests, ["GET \(url) tok_1 true"])
    assertDenied(try send(.request(use(check, .fetch))))
    let fetch = try grant(rule(.fetch, agent: .claude))
    XCTAssertEqual(try challenge(use(fetch, .fetch)).text, fetch.usePrompt)
    _ = try send(.cancel)
    let reply = try approve(use(fetch, .fetch))
    let text = result(reply).text
    XCTAssertEqual(text, #"{"fields":{"status":"ok"},"status":200,"unavailable":["missing"]}"#)
    let raw = String(decoding: try Wire.encode(reply), as: UTF8.self)
    for hidden in ["tok_1", "private-field"] { XCTAssertFalse(raw.contains(hidden)) }
    site.error = Failure("Contains tok_1")
    guard case .failed(let message, denied: false) = try approve(use(check)) else {
      return XCTFail("Expected a failure")
    }
    XCTAssertFalse(message.contains("tok_1"))
    XCTAssertFalse(try history().contains("tok_1"))
    XCTAssertFalse(try history().contains("a.example"))
    XCTAssertTrue(try history().contains("mcp/codex/1-2/check app/token success\n"))
    XCTAssertTrue(try history().contains("mcp/codex/1-2/check app/token failed\n"))
  }

  func testOnlyTheGrantedAgentAndWorkspaceMayUseIt() throws {
    let good = try grant(rule())
    let elsewhere = Workspace(path: project.path, device: 1, inode: 99)
    assertDenied(try send(.request(use(good, agent: .claude))))
    assertDenied(try send(.request(use(good, workspace: elsewhere))))
    assertDenied(try send(.request(use(try rule()))))
    assertDenied(try send(.request(use(good, .act(choices: [:])))))
    XCTAssertThrowsError(try challenge(use(good), from: bob))
    date += 86400
    assertDenied(try send(.request(use(good))))
    XCTAssertEqual(site.requests, [])
  }

  func testAccessThatEndsDuringThePromptIsDenied() throws {
    var changes: [(String, (AccessRule) throws -> Void)] = [
      ("expired", { _ in self.date += 86400 }),
      (
        "rotated",
        { _ in
          let other = Peer(uid: self.alice.uid, connection: UUID())
          let request = ServiceRequest.rotate(name: "app/token", value: "tok_2")
          guard case .challenge(let asked) = try self.send(.request(request), from: other) else { return }
          XCTAssertEqual(try self.send(.proof(self.proof(asked, request)), from: other), .done)
        }
      ),
    ]
    changes.append(
      (
        "revoked",
        { rule in
          let other = Peer(uid: self.alice.uid, connection: UUID())
          XCTAssertEqual(
            try self.send(.request(.revoke(.one(rule.id))), from: other), .revoked(1))
        }
      ))
    for (label, change) in changes {
      let good = try grant(rule())
      let request = use(good)
      let asked = try challenge(request)
      XCTAssertEqual(try send(.waiting), .done)
      try change(good)
      if label == "revoked" { assertDenied(try send(.waiting)) }
      assertDenied(try send(.proof(proof(asked, request))))
      _ = try send(.request(.revoke(.all)))
    }
    XCTAssertEqual(site.requests, [])
  }

  func testAccessThatEndsDuringTheRequestReturnsNothing() throws {
    let good = try grant(rule(.fetch))
    site.during = { _ = try? self.send(.request(.revoke(.all)), from: Peer(uid: 501, connection: UUID())) }
    assertDenied(try approve(use(good, .fetch)))
  }

  func testShortApprovalsEndWhenTheUserLeaves() throws {
    let computer = PretendComputer()
    service = Service(
      vault: vault, web: site.web, uptime: { self.now }, date: { self.date }, computer: computer)
    let request = use(try grant(rule(minutes: 5)))
    func isAsked() throws -> Bool {
      switch try send(.request(request)) {
      case .challenge:
        now += 61
        _ = try send(.cancel)
        return true
      case .unlock(let id, let locks, _):
        let reply = try send(.unlocked(id: id, keys: locks.map { try keys.open($0) }))
        XCTAssertEqual(result(reply).audit, "success")
        return false
      case let other: throw Failure("Unexpected: \(other)")
      }
    }
    XCTAssertEqual(result(try approve(request)).audit, "success")
    XCTAssertFalse(try isAsked())
    XCTAssertEqual(try send(.request(.lock), from: bob), .done)
    XCTAssertFalse(try isAsked())
    XCTAssertEqual(try send(.request(.lock)), .done)
    XCTAssertTrue(try isAsked())

    // Releases keep what v0.7.0 does, until they have an encrypted vault.
    let ways: [() -> Void] = [
      { computer.present = [] }, { computer.present = nil }, { computer.slept += 60 },
    ]
    for leave in ways {
      try approve(request)
      XCTAssertFalse(try isAsked())
      leave()
      XCTAssertEqual(service.checkPresence(), false)
      computer.present = [501, 502]
      XCTAssertEqual(try isAsked(), sealing)
      XCTAssertEqual(try send(.request(.lock)), .done)
    }
    // Also while the prompt is shown.
    let shown = try challenge(request)
    computer.slept += 60
    XCTAssertEqual(result(try send(.proof(proof(shown, request)))).audit, "success")
    XCTAssertEqual(try isAsked(), sealing)
    XCTAssertEqual(try send(.request(.lock)), .done)
    now += 61
    let again = try challenge(request)
    computer.present = []
    XCTAssertEqual(service.checkPresence(), sealing)
    computer.present = [501, 502]
    XCTAssertEqual(result(try send(.proof(proof(again, request)))).audit, "success")
    XCTAssertEqual(try isAsked(), sealing)
  }

  func testAUseByAnAgentCountsEvenIfItCannotBeNoted() throws {
    try XCTSkipUnless(sealing, "Only the encrypted vault has a last use")
    let rule = try grant(self.rule())
    let files = FailingFiles(Disk.system)
    vault = try Vault(root: root, files: files, cleaning: true, sealing: true)
    try vault.unlock(
      with: vault.locks(uid: alice.uid).map { try keys.open($0.lock, for: .index) }, uid: alice.uid)
    restart()
    let request = use(rule)
    let challenge = try challenge(request)
    files.closed = "notes"
    guard case .warning(let text, let reply) = try send(.proof(proof(challenge, request))) else {
      return XCTFail("No warning")
    }
    XCTAssertTrue(text.contains("app/token"), text)
    XCTAssertEqual(result(reply).audit, "success")
  }

  func testSlowWebsiteDoesNotBlockTheService() throws {
    let good = try grant(rule())
    let started = expectation(description: "started")
    let finished = expectation(description: "finished")
    let release = DispatchSemaphore(value: 0)
    site.during = {
      started.fulfill()
      release.wait()
    }
    let request = use(good)
    let answer = try Wire.encode(
      ClientMessage.proof(proof(challenge(request), request)))
    service.handle(answer, from: alice) { _ in finished.fulfill() }
    wait(for: [started], timeout: 5)
    XCTAssertEqual(try names(), ["app/token"])
    release.signal()
    wait(for: [finished], timeout: 5)
  }

  func testBrokerAsksEveryTimeAndNeedsAnAddress() throws {
    try add("app/plain")
    assertFailed(try send(.request(.broker(name: "app/plain"))))
    let asked = try challenge(.broker(name: "app/token"))
    XCTAssertTrue(asked.text.contains(url) && asked.text.contains("app/token"))
    let reply = result(try send(.proof(proof(asked, .broker(name: "app/token")))))
    XCTAssertEqual(reply.text, #"{"email":"private-field","status":"ok"}"#)
    XCTAssertNoThrow(try challenge(.broker(name: "app/token")))
  }

  // MARK: Short approvals

  func testShortApprovalIsReusedOnlyWhileNothingChanged() throws {
    let good = try grant(rule(.fetch, minutes: 5))
    XCTAssertNoThrow(result(try approve(use(good, .fetch))))
    XCTAssertEqual(result(try reuse(use(good, .check))).text, "HTTP 2xx")
    XCTAssertTrue(try history().contains("mcp/codex/1-2/reused app/token success\n"))
    // A signature is not needed, but the key still is.
    guard case .unlock(let id, _, _) = try send(.request(use(good))) else { return XCTFail() }
    assertFailed(try send(.unlocked(id: id, keys: [Data(count: 32)])))
    // That failure ended the approval.
    XCTAssertThrowsError(try reuse(use(good)))
    _ = try send(.cancel)

    func again(_ label: String, _ change: () throws -> Void, line: UInt = #line) throws {
      _ = try approve(use(good))
      _ = try reuse(use(good))
      try change()
      guard case .challenge = try send(.request(use(good))) else {
        return XCTFail("\(label) kept the approval", line: line)
      }
      _ = try send(.cancel)
      now += 61
    }
    try again("time") { self.now += 300 }
    try again("disconnect") { self.service.disconnected(self.alice) }
    try again("restart") { self.restart() }
    try again("rotation") {
      XCTAssertEqual(try self.approve(.rotate(name: "app/token", value: "tok_3")), .done)
    }
    // Another connection never shares it.
    _ = try approve(use(good))
    XCTAssertThrowsError(try reuse(use(good), from: Peer(uid: alice.uid, connection: UUID())))
  }

  func testShortApprovalEndsWhileTheKeyIsOnItsWay() throws {
    let good = try grant(rule(minutes: 5))
    _ = try approve(use(good))
    now += 290
    guard case .unlock(let id, let locks, _) = try send(.request(use(good))) else { return XCTFail() }
    let key = try Lock.key(keys.unlocking.publicKey, lock: locks[0]) {
      try keys.unlocking.sharedSecretFromKeyAgreement(with: $0)
    }
    // The five minutes end, but the request itself is still waiting.
    now += 20
    let sent = site.requests.count
    assertDenied(try send(.unlocked(id: id, keys: [key])), "earlier approval")
    // Nor can it stand in for a fingerprint.
    let asked = try challenge(use(good))
    assertDenied(try send(.unlocked(id: asked.id, keys: [key])))
    XCTAssertEqual(site.requests.count, sent)
  }

  func testProductionAndSingleUseGrantsAskEveryTime() throws {
    try add("app/prod/token", "tok_1", rule: url)
    assertFailed(try send(.request(.allow(try rule(name: "app/prod/token", minutes: 5)))))
    for good in [try grant(rule()), try grant(rule(name: "app/prod/token"))] {
      _ = try approve(use(good))
      XCTAssertNoThrow(try challenge(use(good)))
      _ = try send(.cancel)
    }
  }

  // MARK: Changes

  func act(_ rule: AccessRule, _ service: Action.Value = .text("web")) -> ServiceRequest {
    use(rule, .act(choices: ["service": service]))
  }

  func testChangeSendsOnlyListedChoicesOnce() throws {
    let good = try grant(rule(.action, action: restartAction()))
    for bad in [Action.Value.text("db"), .text("1"), .number(2)] {
      assertDenied(try send(.request(act(good, bad))))
    }
    assertDenied(try send(.request(use(good, .act(choices: [:])))))
    let asked = try challenge(act(good))
    XCTAssertEqual(asked.text, good.actPrompt("service=web"))
    XCTAssertEqual(asked.expires, now + 30)
    let answer = ClientMessage.proof(try proof(asked, act(good)))
    let reply = result(try send(answer))
    XCTAssertEqual(
      reply.text, #"{"fields":{"status":"ok"},"outcome":"succeeded","status":200,"unavailable":[]}"#)
    assertDenied(try send(answer))
    XCTAssertEqual(site.requests, [#"POST https://a.example/restart tok_1 {"service":"web"}"#])
    XCTAssertNoThrow(try challenge(act(good)), "never reused")
  }

  func testUnclearChangeWarnsUntilTheAgentKnowsTheResult() throws {
    let good = try grant(rule(.action, action: restartAction()))
    func warns(_ value: Action.Value = .text("web")) throws -> Bool {
      let text = try challenge(act(good, value)).text
      _ = try send(.cancel)
      now += 61
      return text.hasPrefix("REPEAT: earlier result unknown. ")
    }
    func run(settle: Bool = true) throws -> String {
      let reply = result(try approve(act(good)))
      if settle, let receipt = reply.receipt {
        XCTAssertEqual(try send(.request(.settle(receipt))), .done)
      }
      return reply.audit
    }
    // The service stops while the change is under way: the record is already on disk.
    site.during = {
      let after = try? self.openVault().unresolved(uid: 501)
      XCTAssertEqual(after?.count, 1)
    }
    XCTAssertEqual(try run(), "success")
    site.during = {}
    XCTAssertFalse(try warns())
    // The result never reached the agent.
    XCTAssertEqual(try run(settle: false), "success")
    restart()
    XCTAssertTrue(try warns())
    XCTAssertFalse(try warns(.text("api")))
    // These say nothing about the earlier attempt.
    site.outcome = .rejected(status: 409)
    XCTAssertEqual(try run(), "rejected")
    XCTAssertTrue(try warns())
    site.outcome = .notSent
    XCTAssertEqual(try run(), "failed")
    XCTAssertTrue(try warns())
    site.outcome = .succeeded(status: 204, reply: .empty)
    XCTAssertEqual(try run(), "success")
    XCTAssertFalse(try warns())
    site.outcome = .rejected(status: 409)
    XCTAssertEqual(try run(), "rejected")
    XCTAssertFalse(try warns())
    site.outcome = .unknown(status: nil)
    XCTAssertEqual(try run(), "unknown")
    XCTAssertTrue(try warns())
    // A new grant for the same change does not hide it.
    _ = try send(.request(.revoke(.all)))
    let again = try grant(rule(.action, action: restartAction()))
    XCTAssertTrue(try challenge(act(again)).text.hasPrefix("REPEAT"))
  }

  func testTwoPromptsForTheSameChangeSendItOnce() throws {
    let good = try grant(rule(.action, action: restartAction()))
    let other = Peer(uid: alice.uid, connection: UUID())
    let first = try challenge(act(good))
    let second = try challenge(act(good), from: other)
    XCTAssertFalse(second.text.hasPrefix("REPEAT"))
    _ = result(try send(.proof(proof(first, act(good)))))
    // The user approved the second one without knowing about the first.
    assertDenied(try send(.proof(proof(second, act(good))), from: other), "just sent")
    XCTAssertEqual(site.requests.count, 1)
    XCTAssertTrue(try challenge(act(good), from: other).text.hasPrefix("REPEAT"))
  }

  func testRepeatDoesNotHideAChangeThatIsStillUnderWay() throws {
    let good = try grant(rule(.action, action: restartAction()))
    let other = Peer(uid: alice.uid, connection: UUID())
    site.during = {
      self.site.during = {}
      do {
        let second = try self.challenge(self.act(good), from: other)
        XCTAssertTrue(second.text.hasPrefix("REPEAT"))
        let reply = self.result(try self.send(.proof(self.proof(second, self.act(good))), from: other))
        XCTAssertEqual(reply.audit, "success")
        _ = try self.send(.request(.settle(XCTUnwrap(reply.receipt))), from: other)
      } catch { XCTFail("\(error)") }
      self.site.outcome = .unknown(status: nil)
    }
    XCTAssertEqual(result(try approve(act(good))).audit, "unknown")
    XCTAssertTrue(try challenge(act(good)).text.hasPrefix("REPEAT"))
  }

  func testWarningFollowsARenamedEntryAndAnotherSpellingOfTheAddress() throws {
    let good = try grant(rule(.action, action: restartAction()))
    site.outcome = .unknown(status: nil)
    _ = try approve(act(good))
    XCTAssertEqual(try approve(.rename(name: "app/token", to: "app/new")), .done)
    let same = try Action(
      file: Data(
        """
        {"name":"again","method":"POST","url":"https://A.example:443/restart",\
        "body":{"service":"{{service}}"},"choices":{"service":["web"]}}
        """.utf8))
    let renamed = try grant(rule(.action, name: "app/new", action: same))
    let asked = try challenge(act(renamed))
    XCTAssertTrue(asked.text.hasPrefix("REPEAT"), asked.text)
    site.outcome = .succeeded(status: 204, reply: .empty)
    let reply = result(try send(.proof(proof(asked, act(renamed)))))
    _ = try send(.request(.settle(XCTUnwrap(reply.receipt))))
    XCTAssertFalse(try challenge(act(renamed)).text.hasPrefix("REPEAT"))
    XCTAssertEqual(try vault.unresolved(uid: alice.uid), [])
  }

  func testRevocationReportsChangesAlreadySent() throws {
    let good = try grant(rule(.action, action: restartAction()))
    let other = Peer(uid: alice.uid, connection: UUID())
    site.during = {
      let (service, encode) = (self.service!, Wire.encode as (ClientMessage) throws -> Data)
      func revoke(_ filter: GrantFilter) -> ServiceMessage? {
        (try? encode(.request(.revoke(filter)))).flatMap {
          try? Wire.decode(ServiceMessage.self, from: service.handle($0, from: other))
        }
      }
      XCTAssertEqual(revoke(.agent(.claude)), .revoked(0))
      XCTAssertEqual(revoke(.all), .revoked(1, sending: 1))
    }
    _ = try approve(act(good))
    XCTAssertEqual(try send(.request(.revoke(.all))), .revoked(0))
  }

  func testClosedConnectionLeavesNothingBehind() throws {
    let good = try grant(rule(.action, action: restartAction()))
    _ = try approve(act(good))
    XCTAssertFalse(service.changes.isEmpty)
    service.disconnected(alice)
    XCTAssertTrue(service.changes.isEmpty)
  }

  func testRequestsUnderWayAreLimited() throws { try requestsAreLimited(to: 16) }

  /// Linux allows fewer, because all users share the helpers that send them.
  func testAnotherLimitForRequestsUnderWay() throws {
    var web = site.web
    web.maximum = 4
    service = Service(
      vault: vault, web: web, uptime: { self.now }, date: { self.date }, computer: PretendComputer())
    try requestsAreLimited(to: 4)
  }

  private func requestsAreLimited(to maximum: Int) throws {
    let good = try grant(rule())
    let gate = DispatchSemaphore(value: 0)
    let done = DispatchGroup()
    site.during = { gate.wait() }
    func ask(_ peer: Peer) throws -> Data {
      try Wire.encode(ClientMessage.proof(proof(challenge(use(good), from: peer), use(good))))
    }
    for _ in 0..<maximum {
      let peer = Peer(uid: alice.uid, connection: UUID())
      done.enter()
      service.handle(try ask(peer), from: peer) { _ in done.leave() }
    }
    // Not `send`, which would wait forever if this request were let through.
    let refused = expectation(description: "refused")
    service.handle(try ask(alice), from: alice) {
      if case .failed(let text, _)? = try? Wire.decode(ServiceMessage.self, from: $0),
        text.contains("Too many")
      {
        refused.fulfill()
      }
    }
    wait(for: [refused], timeout: 2)
    for _ in 0...maximum { gate.signal() }
    XCTAssertEqual(done.wait(timeout: .now() + 10), .success)
    site.during = {}
    XCTAssertEqual(result(try approve(use(good))).audit, "success")
  }

  func testGrantsAreLimited() throws {
    let folder = root.appendingPathComponent("users/501/grants")
    try grant(rule())
    for number in 0..<499 {
      let extra = try rule(workspace: Workspace(path: "/tmp/\(number)", device: 1, inode: 100))
      if sealing {
        try vault.save(extra, uid: alice.uid)
        continue
      }
      let file = folder.appendingPathComponent(extra.id.uuidString + ".json")
      try GrantFormat.encode(extra).save(to: file)
      Disk.setMode(file, 0o600)
    }
    assertFailed(try send(.request(.allow(rule(agent: .claude)))), "Revoke unused")
    XCTAssertEqual(try send(.request(.revoke(.agent(.codex)))), .revoked(500))
  }

  func testShortApprovalEndsAfterAFailureARefusalOrANewKey() throws {
    let good = try grant(rule(minutes: 5))
    let other = try grant(rule(agent: .claude))
    func isOver(line: UInt = #line) throws {
      guard case .challenge = try send(.request(use(good))) else {
        return XCTFail("Still approved", line: line)
      }
      _ = try send(.cancel)
      now += 61
      _ = try approve(use(good))
    }
    _ = try approve(use(good))
    site.error = Failure("down")
    assertFailed(try reuse(use(good)))
    site.error = nil
    try isOver()
    _ = try challenge(use(other))
    _ = try send(.cancel)
    try isOver()
    let new = SoftwareKeys().record
    try vault.replaceSigning(new.signing, handle: new.signingHandle, uid: alice.uid)
    guard case .challenge = try send(.request(use(good))) else { return XCTFail("Still approved") }
  }

  func testSettlingIsLimitedToTheSameConnection() throws {
    let good = try grant(rule(.action, action: restartAction()))
    let receipt = try XCTUnwrap(result(try approve(act(good))).receipt)
    _ = try send(.request(.settle(receipt)), from: Peer(uid: alice.uid, connection: UUID()))
    _ = try send(.request(.settle(UUID())))
    XCTAssertEqual(try vault.unresolved(uid: alice.uid).count, 1)
    _ = try send(.request(.settle(receipt)))
    XCTAssertEqual(try vault.unresolved(uid: alice.uid).count, 0)
  }

  func testChangeIsNotSentIfItCannotBeRecorded() throws {
    let good = try grant(rule(.action, action: restartAction()))
    if sealing {
      var isFull = false
      vault.reached = { _ in if isFull { throw Failure("Disk full") } }
      restart()
      let asked = try challenge(act(good))
      isFull = true
      assertFailed(try send(.proof(proof(asked, act(good)))))
      return XCTAssertEqual(site.requests, [])
    }
    let asked = try challenge(act(good))
    let folder = root.appendingPathComponent("users/501/unresolved")
    try? Disk.remove(folder)
    try Data().save(to: folder)
    assertFailed(try send(.proof(proof(asked, act(good)))))
    XCTAssertEqual(site.requests, [])
  }

  // MARK: Removing access

  func testEmergencyRevocationEndsOnlyMatchingAccess() throws {
    let elsewhere = Workspace(path: "/tmp/other", device: 1, inode: 3)
    let mine = try grant(rule(minutes: 5))
    let claude = try grant(rule(agent: .claude, minutes: 5))
    let other = try grant(rule(workspace: elsewhere, minutes: 5))
    for rule in [mine, claude, other] { _ = try approve(use(rule)) }
    let second = Peer(uid: alice.uid, connection: UUID())
    let waiting = try challenge(use(mine), from: second)
    // A half-finished new grant must not appear afterwards.
    let third = Peer(uid: alice.uid, connection: UUID())
    let late = try rule(.fetch, workspace: Workspace(path: "/tmp/late", device: 1, inode: 9))
    let creating = try challenge(.allow(late), from: third)
    XCTAssertEqual(try send(.request(.revoke(.agent(.codex))), from: bob), .revoked(0))
    XCTAssertEqual(try send(.request(.revoke(.workspace(project)))), .revoked(2))
    assertDenied(try send(.waiting, from: second))
    assertDenied(try send(.proof(proof(waiting, use(mine))), from: second))
    for rule in [mine, claude] { assertDenied(try send(.request(use(rule)))) }
    _ = try reuse(use(other))
    XCTAssertEqual(try send(.waiting, from: third), .done)
    XCTAssertEqual(try send(.request(.revoke(.agent(.codex)))), .revoked(1))
    assertDenied(try send(.proof(proof(creating, .allow(late))), from: third))
    XCTAssertEqual(try grants(), [])
    // Losing access is not the user refusing, so later prompts are not paused.
    XCTAssertNoThrow(try challenge(.broker(name: "app/token")))
  }

  func testDamagedGrantStopsNothingElseAndCanBeCleared() throws {
    let good = try grant(rule())
    let bad = try grant(rule(agent: .claude))
    let file = try grantFile(bad)
    try Data("{".utf8).save(to: file)
    guard case .grants(let rules, let damaged, _) = try send(.request(.grants(after: ""))) else {
      return XCTFail()
    }
    XCTAssertEqual(rules, [good])
    XCTAssertEqual(damaged, [file.deletingPathExtension().lastPathComponent])
    assertDenied(try send(.request(use(bad))))
    _ = try approve(use(good))
    XCTAssertEqual(try send(.request(.revoke(.agent(.codex)))), .revoked(1, damaged: 1))
    XCTAssertEqual(try send(.request(.revoke(.all))), .revoked(1))
    XCTAssertFalse(Disk.exists(file))
    XCTAssertEqual(try grants(), [])
  }

  func testUnreadableGrantCannotBlockRevocation() throws {
    let good = try grant(rule())
    let bad = try grant(rule(agent: .claude))
    let file = try grantFile(bad)
    Disk.setMode(file, 0)
    // A later entry with this name could inherit it, so the entry has to stay for now.
    assertFailed(try approve(.delete(name: "app/token")))
    XCTAssertEqual(result(try approve(use(good))).audit, "success")
    XCTAssertEqual(try send(.request(.revoke(.agent(.codex)))), .revoked(1, damaged: 1))
    XCTAssertEqual(try send(.request(.revoke(.all))), .revoked(1))
    XCTAssertFalse(Disk.exists(file))
  }

  func testGrantsEndWithTheirEntry() throws {
    for request in [ServiceRequest.delete(name: "app/token"), .rename(name: "app/token", to: "b")] {
      let good = try grant(rule())
      XCTAssertEqual(try approve(request), .done)
      XCTAssertEqual(try grants(), [])
      XCTAssertEqual(
        try send(
          .request(
            .add(
              name: "app/token", value: "tok_9", description: "", rule: url))), .done)
      assertDenied(try send(.request(use(good))))
    }
    try grant(rule())
    guard case .values = try approve(.read(names: ["app/token"], purpose: .move)) else { return XCTFail() }
    XCTAssertEqual(try send(.request(.finishMove(name: "app/token"))), .done)
    XCTAssertEqual(try grants(), [])
  }

  // MARK: History

  // MARK: Codes

  private static let stored =
    "otpauth://totp/secret?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=30"

  private func codeUse(_ rule: AccessRule, agent: Client = .codex, workspace: Workspace? = nil)
    -> ServiceRequest
  { .use(GrantUse(grant: rule.id, agent: agent, workspace: workspace ?? project, how: .code)) }

  private func addCode() throws -> AccessRule {
    try add("site/otp", Self.stored, rule: "otp")
    return try grant(rule(.otp, name: "site/otp", url: .some(nil), days: 7))
  }
  /// What the service must give at `date`.
  private func current() throws -> ServiceMessage {
    let code = try OTP(stored: Self.stored).code(at: date)
    return .code(digits: code.digits, seconds: code.seconds)
  }

  func testAgentGetsOneCodeForEachApproval() throws {
    let rule = try addCode()
    let use = codeUse(rule)
    let asked = try challenge(use)
    XCTAssertEqual(
      asked.text,
      "Give \(Words.agent(.codex)) the current code for site/otp, which it will see, in /tmp/project")
    date += 45
    let proof = try proof(asked, use)
    XCTAssertEqual(try send(.proof(proof)), try current())
    assertDenied(try send(.proof(proof)))
    // It asks again every time.
    XCTAssertNoThrow(try challenge(use))
    XCTAssertEqual(try send(.cancel), .done)
    XCTAssertEqual(site.requests, [])
    let text = try history()
    let label = "mcp/codex/\(project.label)/otp site/otp"
    for result in ["attempt", "success", "denied"] {
      XCTAssertTrue(text.contains(" \(label) \(result)"), "\(result): \(text)")
    }
    guard case .code(let digits, _) = try current() else { return XCTFail("No code") }
    XCTAssertFalse(text.contains(digits))
  }

  func testOnlyTheRightGrantGivesACode() throws {
    let code = try addCode()
    let password = try grant(rule())
    try add("name/otp", Self.stored, rule: "otp")
    let named = try grant(rule(.metadata, name: "name/otp"))
    for request in [
      codeUse(password), codeUse(named), codeUse(code, agent: .claude),
      codeUse(code, workspace: Workspace(path: "/tmp/other", device: 1, inode: 3)),
      use(code, .check), use(code, .fetch), use(code, .act(choices: [:])),
    ] { assertDenied(try send(.request(request))) }
    XCTAssertEqual(try approve(codeUse(code)), try current())
    date += 7 * 86400
    assertDenied(try send(.request(codeUse(code))))
  }

  func testCodeAccessThatEndsDuringThePromptGivesNothing() throws {
    let other = Peer(uid: alice.uid, connection: UUID())
    var rule = try addCode()
    func refused(_ change: () throws -> Void, line: UInt = #line) throws {
      let asked = try challenge(codeUse(rule))
      try change()
      assertDenied(try send(.proof(proof(asked, codeUse(rule)))), line: line)
    }
    try refused { _ = try send(.request(.revoke(.one(rule.id))), from: other) }
    rule = try grant(self.rule(.otp, name: "site/otp", url: .some(nil)))
    try refused { date += 86400 }
    rule = try grant(self.rule(.otp, name: "site/otp", url: .some(nil)))
    try refused {
      let edit = ServiceRequest.describe(name: "site/otp", text: "changed")
      XCTAssertEqual(try send(.proof(proof(challenge(edit, from: other), edit)), from: other), .done)
    }
    // A new setup key needs a new approval, and then gives its own codes.
    let other32 = Self.stored.replacingOccurrences(of: "secret=GEZD", with: "secret=MFRG")
    try refused {
      let rotate = ServiceRequest.rotate(name: "site/otp", value: other32)
      XCTAssertEqual(try send(.proof(proof(challenge(rotate, from: other), rotate)), from: other), .done)
    }
    let fresh = try OTP(stored: other32).code(at: date)
    XCTAssertEqual(try approve(codeUse(rule)), .code(digits: fresh.digits, seconds: fresh.seconds))
    try approve(.rename(name: "site/otp", to: "site/new"))
    XCTAssertEqual(try grants(), [])
  }

  func testCodeGrantsAreOnlyForCodes() throws {
    _ = try addCode()
    try add("plain")
    let none = String?.none
    for bad in [
      try rule(.otp, name: "plain", url: .some(none)), try rule(.otp, url: .some(none)),
      try rule(.otp, name: "plain", url: .some(url)),
      try rule(.otp, name: "site/otp", agent: .claude, minutes: 5, url: .some(none)),
      try rule(.otp, name: "site/otp", agent: .claude, url: .some(none), days: 31),
      try rule(.check, name: "site/otp", agent: .claude), try rule(.fetch, name: "site/otp", agent: .claude),
    ] { assertFailed(try send(.request(.allow(bad)))) }
    let good = try rule(.otp, name: "site/otp", agent: .claude, url: .some(none), days: 30)
    XCTAssertEqual(
      try challenge(.allow(good)).text,
      "Allow \(Words.agent(.claude)) to ask for sign-in codes of site/otp, which it will see, in /tmp/project until "
        + "\(good.expires!.formatted(.iso8601)). Asks every time")
  }

  func testHistoryArrivesInFull() throws {
    vault.historyLimit = 4_194_304
    let lines = String(repeating: "2026-12-22T10:00:00Z list a success\n", count: 90_000)
    var before = Data()
    if let sealed = try vault.sealed(alice.uid) {
      before = try vault.history(uid: alice.uid)
      try sealed.record(lines.split(separator: "\n").map(String.init))
    } else {
      let log = root.appendingPathComponent("users/501/history.log")
      try Data(lines.utf8).save(to: log)
      XCTAssertEqual(Disk.setMode(log, 0o600), 0)
    }
    var data = Data()
    var more = true
    while more {
      guard case .history(let part, let next) = try send(.request(.history(skip: data.count))) else {
        return XCTFail()
      }
      data += part
      more = next
    }
    XCTAssertEqual(data, before + Data(lines.utf8))
    guard case .history(let theirs, _) = try send(.request(.history(skip: 0)), from: bob) else {
      return XCTFail()
    }
    XCTAssertFalse(theirs.contains(Data("list a".utf8)))
    assertFailed(try send(.request(.history(skip: -1))))
  }

  func testHistoriesAreMergedByTime() {
    let one = "2026-01-01T00:00:01Z a x success\n2026-01-01T00:00:03Z b x success\n"
    let two = "2026-01-01T00:00:02Z c y success\n2026-01-01T00:00:03Z d y success\n"
    let merged = String(decoding: mergeHistory(Data(one.utf8), Data(two.utf8)), as: UTF8.self)
    XCTAssertEqual(
      merged.split(separator: "\n").map { String($0.split(separator: " ")[1]) }, ["a", "c", "b", "d"])
    // Other programs can write to the first one, so each line says where it is from.
    let forged = "2026-01-01T00:00:01Z a \u{1b}[2Jx success (service)\n"
    XCTAssertEqual(
      String(decoding: mergeHistory(Data(forged.utf8), Data(two.utf8)), as: UTF8.self),
      """
      2026-01-01T00:00:01Z a ?[2Jx success (service) (your account)
      2026-01-01T00:00:02Z c y success (service)
      2026-01-01T00:00:03Z d y success (service)

      """)
  }
}

extension Data {
  fileprivate func contains(_ other: Data) -> Bool { range(of: other) != nil }
}
