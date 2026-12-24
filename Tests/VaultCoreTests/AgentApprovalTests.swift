import Foundation
import XCTest

@testable import VaultCore
import VaultTesting

/// Where the user is asked in a terminal, a request of an agent waits until the user decides about it with
/// `secret approve`, on a connection of their own.
final class AgentApprovalTests: ServiceTestCase {
  override var sealing: Bool { true }

  private let computer = PretendComputer()
  private let reader = PretendReader()
  private let key = SoftwareAuthenticator()
  private let site = ServiceAgentTests.Site()
  private let admin = Peer(uid: 0, connection: UUID())
  private let agent = Peer(uid: 501, connection: UUID()), second = Peer(uid: 501, connection: UUID())
  private let right = "a made-up passphrase"
  private let token = "tok_made_up_1"
  private let project = Workspace(path: "/tmp/project", device: 1, inode: 2)
  private var date = Date(timeIntervalSince1970: 1_800_000_000)
  /// `alice` is the connection of `secret approve`.
  private var user: Peer { alice }

  override func setUpWithError() throws {
    try super.setUpWithError()
    computer.usesTouchID = false
    computer.usesTerminal = true
    computer.securityKeys = [.securityKey]
    computer.fingerReader = reader
    service = Service(
      vault: vault, web: site.web, uptime: { self.now }, date: { self.date }, computer: computer)
    service.costs = { _ in SavedPassphrase.Cost.minimum }
    try setUp(key.proposal) { asked in
      try self.key.proof(asked, request: self.bytes(.propose(self.key.proposal)), uid: self.alice.uid)
    }
    try add("app/token", token, rule: "https://a.example/me")
  }

  // MARK: Helpers

  private func bytes(_ request: ServiceRequest) throws -> Data {
    try Wire.encode(ClientMessage.request(request))
  }
  private func setUp(_ proposal: Proposal, prove: (Challenge) throws -> Proof) throws {
    var reply = try send(.asUser(alice.uid, .request(.propose(proposal))), from: admin)
    if case .challenge(let asked) = reply {
      reply = try send(.asUser(alice.uid, .proof(prove(asked))), from: admin)
    }
    guard case .proposed(let code) = reply else { throw Failure("Not proposed: \(reply)") }
    _ = try send(.proposal(uid: alice.uid, code: code), from: admin)
    XCTAssertEqual(try send(.confirm(uid: alice.uid, code: code), from: admin), .done)
  }
  private func setUpFinger() throws {
    try setUp(.finger) { Proof(id: $0.id, finger: true, keys: []) }
  }
  private func setUpPassphrase() throws {
    try setUp(.passphrase(Data(right.utf8))) { _ in throw Failure("Asked") }
  }
  /// The user's own approval of their own request.
  private func own(_ request: ServiceRequest) throws -> ServiceMessage {
    try send(.proof(signed(challenge(request), request)))
  }
  private func signed(_ asked: Challenge, _ request: ServiceRequest) throws -> Proof {
    try key.proof(asked, request: bytes(request), uid: alice.uid, open: { try self.keys.open($0) })
  }
  @discardableResult
  private func grant(
    _ kind: AccessRule.Kind = .check, name: String = "app/token", for client: Client = .codex,
    action: Action? = nil
  ) throws -> AccessRule {
    let url = kind == .metadata || kind == .otp ? nil : action?.url ?? "https://a.example/me"
    let rule = AccessRule(
      id: UUID(), agent: client, workspace: project, name: name, url: url, minutes: 0, kind: kind,
      fields: kind == .fetch ? try FieldList("status,missing") : nil, action: action, created: date,
      expires: date.addingTimeInterval(86400))
    XCTAssertEqual(try own(.allow(rule)), .done)
    return rule
  }
  private func use(_ rule: AccessRule, _ how: GrantUse.How = .check) -> ClientMessage {
    .request(.use(GrantUse(grant: rule.id, agent: rule.agent, workspace: rule.workspace, how: how)))
  }
  private func ask(
    _ rule: AccessRule, _ how: GrantUse.How = .check, from peer: Peer? = nil, line: UInt = #line
  ) throws {
    XCTAssertEqual(try send(use(rule, how), from: peer ?? agent), .notYet, line: line)
  }
  private func waiting(_ peer: Peer? = nil) throws -> [AgentRequest] {
    let reply = try send(.agentRequests, from: peer)
    guard case .agentRequests(let found) = reply else { throw Failure("No list: \(reply)") }
    return found
  }
  private func only(line: UInt = #line) throws -> AgentRequest {
    let found = try waiting()
    XCTAssertEqual(found.count, 1, line: line)
    return try XCTUnwrap(found.first, line: line)
  }
  private func approval(_ request: AgentRequest) throws -> ClientMessage {
    .forAgent(request.challenge.id, .proof(try signed(request.challenge, request.request)))
  }
  private func isOver(_ peer: Peer? = nil, line: UInt = #line) throws {
    assertDenied(try send(.waiting, from: peer ?? agent), line: line)
    assertDenied(try send(.carryOut, from: peer ?? agent), line: line)
    XCTAssertEqual(try waiting(), [], line: line)
    XCTAssertEqual(site.requests, [], line: line)
  }

  // MARK: The whole way

  func testTheUserApprovesAndOnlyTheAgentGetsTheAnswer() throws {
    XCTAssertEqual(try waiting(), [])
    let rule = try grant(.fetch)
    try ask(rule, .fetch)
    XCTAssertEqual(try send(.waiting, from: agent), .notYet)
    let request = try only()
    XCTAssertTrue(request.challenge.text.hasPrefix("Read status, missing from https://a.example/me"))
    XCTAssertTrue(request.challenge.text.contains("/tmp/project"), request.challenge.text)
    assertDenied(try send(.carryOut, from: agent), "approval")
    // That ended it, like every answer without an approval.
    try isOver()

    try ask(rule, .fetch)
    XCTAssertEqual(try send(approval(only())), .done)
    XCTAssertEqual(site.requests, [], "the agent still has to be there")
    XCTAssertEqual(try waiting(), [])
    XCTAssertEqual(try send(.waiting, from: agent), .done)
    guard case .result(let text, "success", nil) = try send(.carryOut, from: agent) else {
      return XCTFail("Not used")
    }
    XCTAssertTrue(text.contains("status"))
    XCTAssertFalse(text.contains("private-field"))
    XCTAssertEqual(site.requests, ["GET https://a.example/me \(token) false"])
  }

  func testACodeGoesOnlyToTheAgent() throws {
    try add("site/otp", OTP(input: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").stored, rule: "otp")
    try ask(grant(.otp, name: "site/otp"), .code)
    let request = try only()
    XCTAssertTrue(request.challenge.text.contains("which it will see"), request.challenge.text)
    XCTAssertEqual(try send(approval(request)), .done)
    guard case .code(let digits, _) = try send(.carryOut, from: agent) else { return XCTFail("No code") }
    XCTAssertEqual(digits.count, 6)
  }

  func testNoValueIsShownOrWrittenDown() throws {
    try ask(grant())
    let request = try only()
    let shown = try Wire.encode(ServiceMessage.agentRequests([request]))
    XCTAssertEqual(try send(approval(request)), .done)
    guard case .result = try send(.carryOut, from: agent) else { return XCTFail("Not used") }
    guard case .history(let history, _) = try send(.request(.history(skip: 0))) else {
      return XCTFail("No history")
    }
    for text in ["attempt", "approved", "success"] {
      XCTAssertTrue(String(decoding: history, as: UTF8.self).contains(text), text)
    }
    for data in try [shown, history] + files().map({ try Data(contentsOf: $0) }) {
      XCTAssertNil(data.range(of: Data(token.utf8)))
    }
  }

  // MARK: The agent's side

  /// Sends the request like the server of an agent, and lets the user decide while it waits.
  private func perform(
    _ rule: AccessRule, meanwhile: @escaping () throws -> Bool, ready: () throws -> Void = {}
  ) throws -> ServiceMessage {
    let client = ServiceClient(
      clock: { self.now }, openVault: { _ in throw Failure("Asked for") },
      askPassphrase: { _ in throw Failure("Asked for") },
      exchange: { message, _ in self.service.handle(message, from: self.agent) })
    return try client.perform(
      .use(GrantUse(grant: rule.id, agent: .codex, workspace: project, how: .check)),
      prove: { _, _ in throw Failure("Asked for") }, unlock: { _, _ in throw Failure("Asked for") },
      isWanted: {
        do { return try meanwhile() } catch {
          XCTFail("\(error)")
          return false
        }
      }, ready: ready)
  }

  func testTheAgentsSideWaitsForTheUser() throws {
    let rule = try grant()
    var steps: [String] = []
    let reply = try perform(
      rule,
      meanwhile: {
        steps.append("waits")
        if steps.count == 3 { XCTAssertEqual(try self.send(self.approval(self.only())), .done) }
        return true
      },
      ready: { steps.append("ready \(self.site.requests.count)") })
    XCTAssertEqual(reply, .result(text: "HTTP 2xx", audit: "success", receipt: nil))
    XCTAssertEqual(steps, ["waits", "waits", "waits", "ready 0"])
    XCTAssertEqual(site.requests.count, 1)
  }

  func testTheAgentsSideEnds() throws {
    let rule = try grant()
    XCTAssertThrowsError(try perform(rule, meanwhile: { false })) { XCTAssertEqual("\($0)", "Cancelled") }
    try isOver()
    let refuse = { XCTAssertEqual(try self.send(.forAgent(self.only().challenge.id, .cancel)), .done) }
    XCTAssertThrowsError(
      try perform(rule) {
        try refuse()
        return true
      }
    ) { XCTAssertEqual("\($0)", ServiceClient.notApproved) }
    try isOver()
    now += 61
    // The last check of the agent's side, after the approval.
    XCTAssertThrowsError(
      try perform(
        rule,
        meanwhile: {
          XCTAssertEqual(try self.send(self.approval(self.only())), .done)
          return true
        }, ready: { throw Denied("Access changed") })
    ) { XCTAssertEqual("\($0)", "Access changed") }
    try isOver()
  }

  // MARK: One approval is for one use

  func testAnApprovalWorksOnce() throws {
    let rule = try grant()
    try ask(rule)
    let request = try only()
    let approval = try approval(request)
    XCTAssertEqual(try send(approval), .done)
    assertDenied(try send(approval), "does not wait")
    assertDenied(try send(.forAgent(request.challenge.id, .cancel)), "does not wait")
    XCTAssertEqual(try send(.waiting, from: agent), .done, "the first one still counts")
    guard case .result = try send(.carryOut, from: agent) else { return XCTFail("Not used") }
    assertDenied(try send(.carryOut, from: agent))
    XCTAssertEqual(site.requests.count, 1)
    try ask(rule)
    assertDenied(try send(approval))
    XCTAssertEqual(try send(.waiting, from: agent), .notYet)
    XCTAssertEqual(try send(.forAgent(only().challenge.id, .cancel)), .done)
    XCTAssertEqual(site.requests.count, 1)
  }

  func testAnApprovalNeverCoversLaterUses() throws {
    let rule = AccessRule(
      id: UUID(), agent: .codex, workspace: project, name: "app/token", url: "https://a.example/me",
      minutes: 5, kind: .check, fields: nil, action: nil, created: date,
      expires: date.addingTimeInterval(86400))
    assertFailed(try send(.request(.allow(rule))), "every use")
  }

  /// Not even with the mode that needs nobody for the user's own use.
  func testAnOpenCredentialIsApprovedToo() throws {
    let rule = try grant()
    XCTAssertEqual(try own(.limit(name: "app/token", to: Limits(mode: .open))), .done)
    try ask(rule)
    assertDenied(try send(.carryOut, from: agent), "approval")
    try isOver()
  }

  /// A program of the user could let its own request take the place of the one that the user reads.
  func testAnApprovalIsForNoOtherRequest() throws {
    let shown = try grant(), other = try grant(.fetch, for: .claude)
    try ask(shown)
    let read = try only()
    try ask(other, .fetch, from: second)
    let hidden = try XCTUnwrap(waiting().first { $0 != read })
    let proof = try signed(read.challenge, read.request)
    assertDenied(try send(.forAgent(hidden.challenge.id, .proof(proof))), "verified")
    // The same signature, with only the number of the other one.
    let forged = Proof(
      id: hidden.challenge.id, signature: proof.signature!, authenticatorData: proof.authenticatorData,
      keys: proof.keys)
    try ask(other, .fetch, from: second)
    let again = try XCTUnwrap(waiting().first { $0 != read })
    assertDenied(try send(.forAgent(again.challenge.id, .proof(forged))), "verified")
    // Neither can it change its request while it waits.
    assertFailed(try send(use(other, .fetch), from: agent), "still waiting")
    XCTAssertEqual(try send(.forAgent(read.challenge.id, .proof(proof))), .done)
    XCTAssertEqual(site.requests, [])
    guard case .result("HTTP 2xx", _, _) = try send(.carryOut, from: agent) else {
      return XCTFail("Not used")
    }
    assertDenied(try send(.carryOut, from: second))
  }

  func testAFingerOrPassphraseIsForNoOtherRequestEither() throws {
    try setUpFinger()
    try setUpPassphrase()
    let rule = try grant()
    for isFinger in [true, false] {
      try ask(rule)
      let read = try only().challenge
      try ask(rule, from: second)
      let hidden = try XCTUnwrap(waiting().first { $0.challenge != read }).challenge
      let keys = try read.locks.map { try self.keys.open($0) }
      let proof =
        isFinger
        ? Proof(id: read.id, finger: true, keys: keys)
        : Proof(id: read.id, passphrase: Data(right.utf8), keys: keys)
      let asked = reader.asked.count
      assertDenied(try send(.forAgent(hidden.id, .proof(proof))), "verified")
      XCTAssertEqual(reader.asked.count, asked)
      XCTAssertEqual(try send(.forAgent(read.id, .proof(proof))), .done)
      XCTAssertEqual(try send(.waiting, from: agent), .done)
      assertDenied(try send(.waiting, from: second))
      _ = try send(.cancel, from: agent)
      now += 120
    }
    XCTAssertEqual(site.requests, [])
  }

  // MARK: Who may say something about it

  func testTheAgentCannotApproveItsOwnRequest() throws {
    let rule = try grant()
    try setUpPassphrase()
    let ways: [(AgentRequest) throws -> ClientMessage] = [
      { .proof(try self.signed($0.challenge, $0.request)) },
      { .proof(Proof(id: $0.challenge.id, passphrase: Data(self.right.utf8), keys: [])) },
      { .unlocked(id: $0.challenge.id, keys: try $0.challenge.locks.map { try self.keys.open($0) }) },
      approval,
    ]
    for (number, way) in ways.enumerated() {
      try ask(rule)
      let request = try only()
      assertDenied(try send(way(request), from: agent))
      XCTAssertNotEqual(try send(.waiting, from: agent), .done, "\(number)")
      _ = try send(.cancel, from: agent)
      now += 61
      try isOver()
    }
  }

  func testAnotherUserSeesAndDecidesNothing() throws {
    let rule = try grant()
    // Even with access that looks the same.
    try add("app/token", rule: "https://a.example/me", from: bob)
    try vault.save(rule, uid: bob.uid)
    XCTAssertEqual(try vault.grants(uid: bob.uid).rules, [rule])
    try ask(rule)
    let request = try only()
    XCTAssertEqual(try waiting(bob), [])
    for message in [ClientMessage.waiting, .cancel, .proof(try signed(request.challenge, request.request))] {
      assertDenied(try send(.forAgent(request.challenge.id, message), from: bob))
      assertFailed(try send(.forAgent(request.challenge.id, message), from: admin))
      assertFailed(try send(.asUser(alice.uid, .forAgent(request.challenge.id, message)), from: admin))
    }
    XCTAssertEqual(try send(.waiting, from: agent), .notYet)
    assertFailed(try send(.asUser(alice.uid, .agentRequests), from: admin))
  }

  func testNothingElseCanBeSaidForAnAgent() throws {
    let rule = try grant()
    try ask(rule)
    let id = try only().challenge.id
    for message in [
      ClientMessage.carryOut, .request(read("app/token")), use(rule), .status, .unlock(Data()),
      .forAgent(id, .cancel), .asUser(alice.uid, .cancel),
    ] {
      assertFailed(try send(.forAgent(id, message)), "Unsupported message")
    }
    assertDenied(try send(.forAgent(UUID(), .waiting)))
    XCTAssertEqual(try send(.forAgent(id, .waiting)), .done)
    // Only what agents ask for. The user's own request is approved where it was made.
    try add("app/own")
    let own = try challenge(read("app/own"), from: second)
    assertDenied(try send(.forAgent(own.id, .cancel)))
    XCTAssertEqual(try send(.waiting, from: second), .done)
    XCTAssertEqual(try waiting().map(\.challenge.id), [id])
  }

  /// There, Touch ID asks on a screen that no agent controls.
  func testNotOnAMac() throws {
    let rule = try grant()
    computer.usesTerminal = false
    let asked = try challenge(.use(GrantUse(grant: rule.id, agent: .codex, workspace: project, how: .check)))
    for message in [ClientMessage.agentRequests, .carryOut, .forAgent(asked.id, .cancel)] {
      assertFailed(try send(message, from: second), "Unsupported message")
    }
    XCTAssertEqual(try send(.waiting), .done)
  }

  // MARK: What ends a request

  func testTheUserRefuses() throws {
    try ask(grant())
    XCTAssertEqual(try send(.forAgent(only().challenge.id, .cancel)), .done)
    try isOver()
  }

  func testNobodyAnswers() throws {
    let rule = try grant()
    for isApproved in [false, true] {
      try ask(rule)
      let request = try only()
      let approval = try approval(request)
      now += 179
      XCTAssertEqual(try send(.waiting, from: agent), .notYet)
      if isApproved { XCTAssertEqual(try send(approval), .done) }
      now += 1
      if !isApproved { assertDenied(try send(approval)) }
      try isOver()
    }
  }

  func testAccessEndsWhileItWaits() throws {
    for isApproved in [false, true] {
      let ends: [(String, (AccessRule) throws -> Void)] = [
        ("revoked", { XCTAssertEqual(try self.send(.request(.revoke(.one($0.id)))), .revoked(1)) }),
        ("everything was revoked", { _ in _ = try self.send(.request(.revoke(.all))) }),
        ("expired", { _ in self.date += 86401 }),
        ("the agent stopped", { _ in self.service.disconnected(self.agent) }),
        ("the agent gave up", { _ in XCTAssertEqual(try self.send(.cancel, from: self.agent), .done) }),
        (
          "the value was replaced",
          { _ in
            XCTAssertEqual(try self.own(.rotate(name: "app/token", value: "tok_made_up_2")), .done)
          }
        ),
      ]
      for (what, end) in ends {
        let rule = try grant()
        try ask(rule)
        let request = try only()
        let approval = try approval(request)
        if isApproved { XCTAssertEqual(try send(approval), .done) }
        try end(rule)
        // A new value does not end access, so only the agent's own request fails then.
        if !isApproved && what != "the value was replaced" {
          XCTAssertEqual(try waiting(), [], what)
          assertDenied(try send(approval), "does not wait")
        } else if !isApproved {
          _ = try send(approval)
        }
        assertDenied(try send(.carryOut, from: agent))
        try isOver()
        XCTAssertEqual(site.requests, [], what)
        _ = try send(.request(.revoke(.all)))
        now += 61
      }
    }
  }

  func testLockingEndsAnApprovalThatWasNotUsed() throws {
    let rule = try grant()
    let ends: [() throws -> Void] = [
      { XCTAssertEqual(try self.send(.request(.lock)), .done) },
      { self.computer.slept += 60 },
      { self.computer.present = [502] },
    ]
    for end in ends {
      try ask(rule)
      XCTAssertEqual(try send(approval(only())), .done)
      try end()
      try isOver()
      computer.present = [501, 502]
      now += 61
    }
  }

  /// If the user stops `secret approve`, a finger that comes later must not approve anything.
  func testTheUserLeavesWhileTheReaderWaits() throws {
    try setUpFinger()
    let rule = try grant()
    try ask(rule)
    let asked = try only().challenge
    reader.during = { self.service.disconnected(self.user) }
    assertDenied(try send(.forAgent(asked.id, .proof(finger(asked)))))
    try isOver()
    // Leaving after the approval changes nothing.
    reader.during = {}
    try ask(rule)
    let next = try only().challenge
    XCTAssertEqual(try send(.forAgent(next.id, .proof(finger(next)))), .done)
    service.disconnected(user)
    XCTAssertEqual(try send(.waiting, from: agent), .done)
  }

  private func finger(_ asked: Challenge) throws -> Proof {
    Proof(id: asked.id, finger: true, keys: try asked.locks.map { try keys.open($0) })
  }

  // MARK: Other ways to approve

  func testAnotherFinger() throws {
    try setUpFinger()
    try ask(grant())
    let asked = try only().challenge
    XCTAssertEqual(asked.takesFinger, true)
    reader.answer = .success(false)
    assertDenied(try send(.forAgent(asked.id, .proof(finger(asked)))), "not recognised")
    try isOver()
  }

  /// While one terminal waits for the finger, another one approves. The late answer changes nothing.
  func testTwoTerminalsDecideAtOnce() throws {
    try setUpFinger()
    for answer in [true, false] {
      try ask(grant())
      let request = try only()
      reader.answer = .success(answer)
      reader.during = { XCTAssertEqual(try? self.send(self.approval(request), from: self.second), .done) }
      assertDenied(try send(.forAgent(request.challenge.id, .proof(finger(request.challenge)))))
      XCTAssertEqual(try send(.waiting, from: agent), .done)
      XCTAssertEqual(site.requests, [])
      _ = try send(.cancel, from: agent)
      _ = try send(.request(.revoke(.all)))
      now += 61
    }
  }

  func testTwoTerminalsDecideAtOnceWithAPassphrase() throws {
    try setUpPassphrase()
    for typed in ["something else", right] {
      try ask(grant())
      let request = try only()
      service.checking = { XCTAssertEqual(try? self.send(self.approval(request), from: self.second), .done) }
      let keys = try request.challenge.locks.map { try self.keys.open($0) }
      let proof = Proof(id: request.challenge.id, passphrase: Data(typed.utf8), keys: keys)
      assertDenied(
        try send(.forAgent(request.challenge.id, .proof(proof))), typed == right ? "already" : "Wrong")
      XCTAssertEqual(try send(.waiting, from: agent), .done)
      XCTAssertEqual(try vault.wrongTries(uid: alice.uid), typed == right ? 0 : 1)
      _ = try send(.cancel, from: agent)
      _ = try send(.request(.revoke(.all)))
      now += 61
    }
  }

  func testAWrongPassphraseAsksAgain() throws {
    try setUpPassphrase()
    try ask(grant())
    let request = try only()
    let keys = try request.challenge.locks.map { try self.keys.open($0) }
    func type(_ text: String, _ asked: Challenge) throws -> ServiceMessage {
      try send(.forAgent(asked.id, .proof(Proof(id: asked.id, passphrase: Data(text.utf8), keys: keys))))
    }
    guard case .challenge(let again) = try type("something else", request.challenge) else {
      return XCTFail("Not asked again")
    }
    XCTAssertNotNil(again.note)
    XCTAssertEqual(try send(.waiting, from: agent), .notYet)
    XCTAssertEqual(try type(right, again), .done)
    guard case .result = try send(.carryOut, from: agent) else { return XCTFail("Not used") }
  }

  // MARK: Many requests

  func testAgentsCannotHoldUpTheUser() throws {
    let rule = try grant()
    try add("app/own")
    let agents = (0..<4).map { _ in Peer(uid: 501, connection: UUID()) }
    for peer in agents { try ask(rule, from: peer) }
    assertFailed(try send(use(rule), from: agent), "still waiting")
    XCTAssertEqual(try waiting().count, 4)
    guard case .values = try own(read("app/own")) else { return XCTFail("Held up") }
    for peer in agents.prefix(3) { XCTAssertEqual(try send(.cancel, from: peer), .done) }
    // The pause ends what other agents wait for too.
    XCTAssertEqual(try waiting(), [])
    assertDenied(try send(use(rule), from: agent), "Too many refused")
    guard case .values = try own(read("app/own")) else { return XCTFail("Held up by the pause") }
    now += 61
    try ask(rule)
  }

  /// Any program of the user can send a false proof for what an agent asked.
  func testFalseProofsForAnAgentHoldUpOnlyAgents() throws {
    let rule = try grant()
    try add("app/own")
    for _ in 1...3 {
      try ask(rule)
      let request = try only()
      let proof = try signed(request.challenge, read("app/own"))
      assertDenied(try send(.forAgent(request.challenge.id, .proof(proof))), "could not be verified")
    }
    assertDenied(try send(use(rule), from: agent), "Too many refused")
    guard case .values = try own(read("app/own")) else { return XCTFail("Held up") }
  }

  func testTheUsersOwnRefusalsDoNotHoldUpAgents() throws {
    let rule = try grant()
    try add("app/own")
    try ask(rule)
    for _ in 0..<3 {
      _ = try challenge(read("app/own"))
      _ = try send(.cancel)
    }
    assertDenied(try send(.request(read("app/own"))), "Too many refused")
    XCTAssertEqual(try send(approval(only())), .done)
    XCTAssertEqual(try send(.waiting, from: agent), .done)
  }

  /// A connection that shows a request is as busy as one with its own.
  func testTheConnectionOfTheUserStays() throws {
    try ask(grant())
    let id = try only().challenge.id
    XCTAssertFalse(service.isWaiting(user))
    XCTAssertEqual(try send(.forAgent(id, .waiting)), .done)
    XCTAssertTrue(service.isWaiting(user))
    XCTAssertTrue(service.isWaiting(agent))
    XCTAssertEqual(try send(.forAgent(id, .cancel)), .done)
    XCTAssertFalse(service.isWaiting(user))
  }

  // MARK: Changes

  func testAnOutcomeThatNobodyReadIsMentioned() throws {
    let action = try Action(
      file: Data(#"{"name":"restart","method":"POST","url":"https://a.example/restart"}"#.utf8))
    let rule = try grant(.action, action: action)
    try ask(rule, .act(choices: [:]))
    let first = try only()
    XCTAssertTrue(first.challenge.text.hasPrefix("Run restart: POST a.example/restart"), first.challenge.text)
    XCTAssertEqual(try send(approval(first)), .done)
    guard case .result = try send(.carryOut, from: agent) else { return XCTFail("Not sent") }
    service.disconnected(agent)
    try ask(rule, .act(choices: [:]), from: second)
    XCTAssertTrue(try only().challenge.text.hasPrefix("REPEAT: earlier result unknown. Run restart"))
    XCTAssertEqual(try send(approval(only())), .done)
    guard case .result(_, _, let receipt?) = try send(.carryOut, from: second) else {
      return XCTFail("Not sent")
    }
    XCTAssertEqual(try send(.request(.settle(receipt)), from: second), .done)
    try ask(rule, .act(choices: [:]), from: second)
    XCTAssertTrue(try only().challenge.text.hasPrefix("Run restart"))
  }
}
