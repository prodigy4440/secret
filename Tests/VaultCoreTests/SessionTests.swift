import XCTest

@testable import VaultCore
import VaultTesting

/// The same where another program has to say who is there, as on Linux.
final class SlowSessionTests: SessionTests {
  override func setUpWithError() throws {
    computer.takesLongToAsk = true
    try super.setUpWithError()
  }

  func testAQuestionHoldsUpNobodyElse() throws {
    try use(from: first)
    let asked = DispatchSemaphore(value: 0), gate = DispatchSemaphore(value: 0)
    computer.whenAsked = {
      guard $0 == 501 else { return }
      asked.signal()
      gate.wait()
    }
    let mine = expectation(description: "answered"), other = expectation(description: "answered another user")
    let status = try Wire.encode(ClientMessage.status),
      read = try Wire.encode(ClientMessage.request(read("app/key")))
    Thread.detachNewThread { [service, first] in
      _ = service!.handle(read, from: first)
      mine.fulfill()
    }
    XCTAssertEqual(asked.wait(timeout: .now() + 60), .success)
    Thread.detachNewThread { [service, bob] in
      _ = service!.handle(status, from: bob)
      other.fulfill()
    }
    wait(for: [other], timeout: 60)
    gate.signal()
    wait(for: [mine], timeout: 60)
  }

  func testOnlyWhatNeedsItAsksAnew() throws {
    var asked: [UserID] = []
    try use(from: first)
    XCTAssertFalse(try isAsked(first))
    now += 3
    computer.whenAsked = { asked.append($0) }
    for _ in 0..<3 { _ = try names() }
    XCTAssertEqual(asked, [501], "pages share one answer")
    now += 3
    _ = try names()
    XCTAssertEqual(asked, [501, 501], "but not for long")
    _ = try names(bob)
    XCTAssertEqual(asked, [501, 501, 502], "nobody waits for a question about somebody else")
    computer.present = []
    XCTAssertTrue(try isAsked(first), "what opens something never uses an old answer")
    computer.present = [501]
    XCTAssertTrue(try isAsked(first), "and that ended the session")
  }

  /// Otherwise one user could use up the connections that the bus of the system allows.
  func testManyRequestsShareOneQuestion() {
    let presences = Presences(), lock = NSLock(), ready = DispatchGroup(), done = DispatchGroup()
    var asked = 0
    computer.whenAsked = { _ in
      lock.withLock { asked += 1 }
      // Until all of them are about to ask.
      ready.wait()
    }
    for _ in 0..<8 { ready.enter() }
    for _ in 0..<8 {
      done.enter()
      Thread.detachNewThread { [computer] in
        ready.leave()
        XCTAssertEqual(presences.isPresent(501, after: 998, computer, now: { 1000 }), true)
        done.leave()
      }
    }
    XCTAssertEqual(done.wait(timeout: .now() + 60), .success)
    XCTAssertEqual(asked, 1)
  }

  func testAnAnswerThatNeverComesDelaysNobody() throws {
    let bobsTerminal = Peer(uid: 502, connection: UUID(), process: 201)
    func asBob(_ request: ServiceRequest) throws -> Bool {
      guard case .challenge(let asked) = try send(.request(request), from: bobsTerminal) else { return false }
      let message = try Wire.encode(ClientMessage.request(request))
      _ = try send(.proof(bobKeys.proof(asked, request: message, uid: 502)), from: bobsTerminal)
      return true
    }
    try add("app/key", from: bobsTerminal)
    _ = try asBob(.limit(name: "app/key", to: Limits(mode: .session, minutes: 15)))
    XCTAssertTrue(try asBob(read("app/key")))
    try use(from: first)
    let gate = DispatchSemaphore(value: 0)
    computer.whenAsked = { if $0 == 501 { gate.wait() } }
    computer.present = [501]
    // Twice, because the next look must not wait for the first question either.
    for _ in 0..<2 {
      let done = expectation(description: "looked")
      Thread.detachNewThread { [service] in
        _ = service!.checkPresence()
        done.fulfill()
      }
      wait(for: [done], timeout: 60)
    }
    computer.present = [501, 502]
    XCTAssertTrue(try asBob(read("app/key")), "this one was away")
    computer.whenAsked = { _ in }
    gate.signal()
    XCTAssertTrue(try isAsked(first), "and nobody could tell about this one")
  }

  func testWhoeverIsNotAskingIsWatched() throws {
    try use(from: first)
    computer.present = [502]
    _ = try names(bob)
    XCTAssertFalse(service.checkPresence())
    computer.present = [501, 502]
    XCTAssertTrue(try isAsked(first))
  }
}

/// One approval for a while, in one terminal.
class SessionTests: ServiceTestCase {
  override var sealing: Bool { true }

  fileprivate let computer = PretendComputer()
  /// Three commands: two in one terminal, and one in another.
  fileprivate let first = Peer(uid: 501, connection: UUID(), process: 101)
  private let second = Peer(uid: 501, connection: UUID(), process: 102)
  private let elsewhere = Peer(uid: 501, connection: UUID(), process: 201)
  private let nowhere = Peer(uid: 501, connection: UUID(), process: 301)
  private let session = Limits(mode: .session, minutes: 15)

  override func setUpWithError() throws {
    try super.setUpWithError()
    computer.terminals = [101: .init(leader: 100, started: "1", device: 7)]
    computer.terminals[102] = computer.terminals[101]
    computer.terminals[100] = computer.terminals[101]
    computer.terminals[201] = .init(leader: 200, started: "1", device: 8)
    computer.terminals[200] = computer.terminals[201]
    restart()
    try add("app/key")
    try set("app/key", session)
  }
  private func restart() {
    service = Service(vault: vault, uptime: { self.now }, computer: computer)
  }
  private func set(_ name: String, _ limits: Limits) throws {
    let request = ServiceRequest.limit(name: name, to: limits)
    let reply = try send(.request(request))
    guard case .challenge(let challenge) = reply else { return XCTAssertEqual(reply, .done) }
    XCTAssertEqual(try send(.proof(proof(challenge, request))), .done)
  }
  /// The prompt, which the user approves, or nil if there was none.
  @discardableResult
  fileprivate func use(
    _ request: ServiceRequest? = nil, from peer: Peer, between: () throws -> Void = {}
  ) throws -> (prompt: String?, reply: ServiceMessage) {
    let request = request ?? read("app/key")
    switch try send(.request(request), from: peer) {
    case .challenge(let challenge):
      try between()
      return (challenge.text, try send(.proof(proof(challenge, request)), from: peer))
    case .unlock(let id, let locks, _):
      try between()
      return (nil, try send(.unlocked(id: id, keys: locks.map { try keys.open($0) }), from: peer))
    case let other: throw Failure("Unexpected: \(other)")
    }
  }
  fileprivate func isAsked(_ peer: Peer, _ request: ServiceRequest? = nil) throws -> Bool {
    now += 0.001
    switch try send(.request(request ?? read("app/key")), from: peer) {
    case .challenge:
      now += 61
      _ = try send(.cancel, from: peer)
      return true
    case .unlock:
      _ = try send(.cancel, from: peer)
      return false
    case let other: throw Failure("Unexpected: \(other)")
    }
  }
  private func history() throws -> String {
    String(decoding: try vault.history(uid: alice.uid), as: UTF8.self)
  }

  func testOneApprovalCoversTheTerminal() throws {
    let opened = try use(from: first)
    XCTAssertEqual(
      opened.prompt, "show app/key in the terminal, and allow any use in this terminal for 15 minutes")
    XCTAssertEqual(opened.reply, .values(["value-one"]))
    for request in [read("app/key"), .read(names: ["app/key"], purpose: .run(program: "make"))] {
      let used = try use(request, from: second)
      XCTAssertNil(used.prompt)
      XCTAssertEqual(used.reply, .values(["value-one"]))
    }
    XCTAssertTrue(try isAsked(elsewhere))
    XCTAssertTrue(try isAsked(nowhere))
    XCTAssertTrue(try history().contains("run/make session app/key success"))
    // They were approved once, so nothing has to be noticed.
    XCTAssertEqual(try send(.request(.notices)), .notices([]))
  }

  func testOtherUsersHaveTheirOwn() throws {
    try use(from: first)
    let bob = Peer(uid: 502, connection: UUID(), process: 101)
    try add("app/key", from: bob)
    guard case .challenge = try send(.request(read("app/key")), from: bob) else {
      return XCTFail("Not asked")
    }
  }

  func testASessionCoversOnlyWhatWasNamed() throws {
    try add("app/other")
    try set("app/other", Limits(mode: .session, minutes: 60))
    try add("app/ask")
    try use(from: first)
    XCTAssertTrue(try isAsked(second, read("app/other")))
    let both = ServiceRequest.read(
      names: ["app/ask", "app/key", "app/other"], purpose: .run(program: "make"))
    let mixed = try use(both, from: second)
    XCTAssertEqual(
      mixed.prompt,
      "give app/ask, app/other to the program \"make\", "
        + "and allow any use of app/other for 60 minutes in this terminal")
    XCTAssertFalse(try isAsked(first, read("app/other")))
    XCTAssertTrue(try isAsked(first, read("app/ask")))
    // Each keeps its own time.
    now += 20 * 60
    XCTAssertTrue(try isAsked(first))
    XCTAssertFalse(try isAsked(first, read("app/other")))
  }

  func testAnApprovalForAskOpensNoSession() throws {
    try set("app/key", .strictest)
    XCTAssertEqual(try use(from: first).prompt, "show app/key in the terminal")
    try set("app/key", session)
    XCTAssertTrue(try isAsked(first))
  }

  func testWithoutATerminalNothingOpens() throws {
    XCTAssertEqual(try use(from: nowhere).prompt, "show app/key in the terminal")
    XCTAssertTrue(try isAsked(nowhere))
    XCTAssertTrue(try isAsked(first))
  }

  func testRefusedOrFailedOpensNothing() throws {
    XCTAssertTrue(try isAsked(first))
    XCTAssertTrue(try isAsked(first))
    let request = read("app/key")
    let challenge = try challenge(request, from: first)
    var bad = try proof(challenge, request)
    bad = Proof(id: bad.id, signature: Data(count: 64), keys: bad.keys)
    assertDenied(try send(.proof(bad), from: first))
    XCTAssertTrue(try isAsked(first))
  }

  func testTheTimeIsNotExtended() throws {
    let start = now
    try use(from: first)
    now = start + 14 * 60
    XCTAssertNil(try use(from: first).prompt)
    now = start + 15 * 60 - 1
    XCTAssertFalse(try isAsked(first))
    now = start + 15 * 60 + 1
    XCTAssertTrue(try isAsked(first))
  }

  func testEachWayASessionEnds() throws {
    let terminal = computer.terminals[101]!
    let ways: [(String, () throws -> Void)] = [
      ("lock command", { XCTAssertEqual(try self.send(.request(.lock), from: self.elsewhere), .done) }),
      ("restart", { self.restart() }),
      (
        "mode",
        {
          try self.set("app/key", .strictest); try self.set("app/key", self.session)
        }
      ),
      ("fewer minutes", { try self.set("app/key", Limits(mode: .session, minutes: 5)) }),
      ("value", { try self.approve(.rotate(name: "app/key", value: "value-one")) }),
      (
        "name",
        {
          try self.approve(.rename(name: "app/key", to: "app/new"))
          try self.approve(.rename(name: "app/new", to: "app/key"))
        }
      ),
      ("screen locked", { self.computer.present = [] }),
      ("nobody knows", { self.computer.present = nil }),
      ("another user", { self.computer.present = [502] }),
      ("sleep", { self.computer.slept += 5 }),
      (
        "process number used again",
        {
          for process: Int32 in [100, 101, 102] {
            self.computer.terminals[process] = .init(leader: 100, started: "2", device: 7)
          }
        }
      ),
      (
        "a new program without a terminal",
        {
          for process: Int32 in [100, 101, 102] {
            self.computer.terminals[process] = .init(leader: 100, started: "1", device: -1)
          }
        }
      ),
    ]
    for (name, end) in ways {
      now += 61
      try use(from: first)
      XCTAssertFalse(try isAsked(second), name)
      try end()
      XCTAssertTrue(try isAsked(second), name)
      for process: Int32 in [100, 101, 102] { computer.terminals[process] = terminal }
      computer.present = [501]
      try set("app/key", session)
    }
  }

  func testComingBackDoesNotReopen() throws {
    try use(from: first)
    computer.present = []
    XCTAssertFalse(service.checkPresence(), "nothing left to watch")
    computer.present = [501]
    XCTAssertTrue(try isAsked(first))
    // A closed terminal whose number is used again.
    try use(from: first)
    XCTAssertTrue(service.checkPresence())
    let terminal = computer.terminals[100]
    computer.terminals[100] = nil
    XCTAssertFalse(service.checkPresence())
    computer.terminals[100] = terminal
    XCTAssertTrue(try isAsked(first))
  }

  func testLockingBetweenApprovalAndUse() throws {
    // The user approved this one use, but no more.
    let locked = try use(from: first) { self.computer.present = [] }
    XCTAssertEqual(locked.reply, .values(["value-one"]))
    computer.present = [501]
    XCTAssertTrue(try isAsked(first))
    let moved = try use(from: first) { self.computer.terminals[101] = self.computer.terminals[201] }
    XCTAssertEqual(moved.reply, .values(["value-one"]))
    XCTAssertTrue(try isAsked(elsewhere))
    computer.terminals[101] = computer.terminals[100]
    XCTAssertTrue(try isAsked(first))
    // Nobody approved this one after the session ended.
    for end in [
      { self.computer.present = [] }, { _ = try? self.send(.request(.lock), from: self.elsewhere) },
      { self.now += 900 },
    ] {
      try use(from: first)
      assertDenied(try use(from: second, between: end).reply)
      computer.present = [501]
    }
  }

  func testLockingWhileAPromptIsShownOpensNothing() throws {
    let ends: [() throws -> Void] = [
      { XCTAssertEqual(try self.send(.request(.lock), from: self.elsewhere), .done) },
      { self.computer.slept += 60 },
      // Another request notices the sleep first.
      {
        self.computer.slept += 60; _ = try self.names()
      },
      // The screen was locked and is open again, before the approval arrives.
      {
        self.computer.present = []
        XCTAssertTrue(self.service.checkPresence())
        self.computer.present = [501]
      },
    ]
    for end in ends {
      now += 61
      XCTAssertEqual(try use(from: first, between: end).reply, .values(["value-one"]))
      XCTAssertTrue(try isAsked(first))
    }
    // Somebody else's lock changes nothing.
    now += 61
    let bob = Peer(uid: 502, connection: UUID())
    try use(from: first) { XCTAssertEqual(try self.send(.request(.lock), from: bob), .done) }
    XCTAssertFalse(try isAsked(first))
  }

  func testLockingWorksWithoutAHistory() throws {
    let files = FailingFiles(Disk.system)
    vault = try Vault(root: root, files: files, cleaning: true, sealing: true)
    try vault.unlock(
      with: vault.locks(uid: alice.uid).map { try keys.open($0.lock, for: .index) }, uid: alice.uid)
    restart()
    try use(from: first)
    files.left = 0
    guard case .warning(_, .done) = try send(.request(.lock)) else { return XCTFail("No warning") }
    files.left = nil
    XCTAssertTrue(try isAsked(first))
    // Also before the vault is open.
    vault = try Vault(root: root, sealing: true)
    restart()
    XCTAssertEqual(try send(.request(.lock)), .done)
  }

  func testANewTouchIDKeyEndsIt() throws {
    try use(from: first)
    let new = SoftwareKeys()
    let request = ServiceRequest.propose(
      .signing(key: new.record.signing, handle: new.record.signingHandle))
    guard case .proposed(let code) = try send(.request(request)) else { return XCTFail("Not proposed") }
    let admin = Peer(uid: 0, connection: UUID())
    XCTAssertEqual(try send(.confirm(uid: 501, code: code), from: admin), .done)
    XCTAssertTrue(try isAsked(first))
  }

  func testAnotherApprovalDoesNotExtendASession() throws {
    let start = now
    try use(from: first)
    try add("app/ask")
    now = start + 600
    let both = ServiceRequest.read(names: ["app/ask", "app/key"], purpose: .show)
    XCTAssertNotNil(try use(both, from: first).prompt)
    // Also if the approval opens a session for another credential.
    try add("app/other")
    try set("app/other", session)
    let more = ServiceRequest.read(names: ["app/other", "app/key"], purpose: .show)
    XCTAssertNotNil(try use(more, from: first).prompt)
    now = start + 901
    XCTAssertTrue(try isAsked(first))
    XCTAssertFalse(try isAsked(first, read("app/other")))
  }

  func testAnExpiredPromptIsNotWatched() throws {
    _ = try send(.request(read("app/key")), from: first)
    XCTAssertTrue(service.checkPresence())
    now += 3600
    XCTAssertFalse(service.checkPresence())
  }

  func testOnlyUsesAreCovered() throws {
    try use(from: first)
    for request: ServiceRequest in [
      .rotate(name: "app/key", value: "x"), .delete(name: "app/key"), .rename(name: "app/key", to: "b"),
      .read(names: ["app/key"], purpose: .move), .limit(name: "app/key", to: Limits(mode: .open)),
      .export(login: 0, production: false, path: fullPath("/x")),
    ] { XCTAssertTrue(try isAsked(first, request), "\(request)") }
  }

  func testProductionNamesAndCodesHaveNoSessions() throws {
    try approve(.setDefault(session))
    try add("app/prod/key")
    _ = try send(
      .request(
        .add(name: "app/code", value: "otp:sha1:6:30:JBSWY3DPEHPK3PXP", description: "", rule: "otp")))
    try use(read("app/prod/key"), from: first)
    XCTAssertTrue(try isAsked(first, read("app/prod/key")))
  }

  func testManyNamesStillFitThePrompt() throws {
    let many = (0..<3).map { "app/\(String(repeating: "n", count: 40))\($0)" }
    for name in many { try add(name) }
    for (index, name) in many.enumerated() {
      try set(name, Limits(mode: .session, minutes: 5 + index % 2))
    }
    let request = ServiceRequest.read(names: many, purpose: .run(program: "make"))
    // Without room to say it, no session opens.
    let prompt = try XCTUnwrap(use(request, from: first).prompt)
    XCTAssertFalse(prompt.contains("allow any use"))
    XCTAssertTrue(try isAsked(first, read(many[0])))
  }

  func testAMissingNoteAlwaysAsks() throws {
    try use(from: first)
    let sealed = try XCTUnwrap(vault.sealed(alice.uid))
    try Disk.remove(
      sealed.folder.appendingPathComponent("notes/" + entryFile("app/key").lastPathComponent))
    XCTAssertTrue(try isAsked(first))
    XCTAssertTrue(try isAsked(first))
  }

  func testTheServiceWatchesOnlyWhileNeeded() throws {
    var started = 0
    service.watch = { started += 1 }
    // A prompt that opens nothing needs no watching. One that opens a session does.
    try add("app/ask")
    XCTAssertTrue(try isAsked(first, read("app/ask")))
    XCTAssertEqual(started, 0)
    XCTAssertTrue(try isAsked(first))
    XCTAssertEqual(started, 1)
    XCTAssertFalse(service.checkPresence())
    try use(from: first)
    XCTAssertEqual(started, 3)
    XCTAssertTrue(service.checkPresence())
    now += 16 * 60
    XCTAssertFalse(service.checkPresence())
  }
}
