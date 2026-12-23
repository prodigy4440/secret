import XCTest

@testable import VaultCore
import VaultTesting

/// Made-up credentials that tell the user about programs looking for some.
final class DecoyTests: ServiceTestCase {
  override var sealing: Bool { true }

  private let sentence = "This is a decoy. A program is looking for credentials. "
  private let open = Limits(mode: .open)
  private let session = Limits(mode: .session, minutes: 15)
  private let computer = PretendComputer()
  private let files = FailingFiles(Disk.system)

  override func setUpWithError() throws {
    try super.setUpWithError()
    computer.terminals = [101: .init(leader: 100, started: "1", device: 7)]
    computer.terminals[100] = computer.terminals[101]
    try restart()
  }

  // MARK: Helpers

  private func restart() throws {
    vault = try Vault(root: root, files: files, cleaning: true, sealing: true)
    for (keys, peer) in [(keys, alice), (bobKeys, bob)] {
      try vault.unlock(
        with: vault.locks(uid: peer.uid).map { try keys.open($0.lock, for: .index) }, uid: peer.uid)
    }
    service = Service(vault: vault, uptime: { self.now }, computer: computer)
  }
  /// Another command.
  private func other(process: Int32? = nil) -> Peer {
    Peer(uid: alice.uid, connection: UUID(), process: process)
  }
  private func decoy(_ name: String, _ limits: Limits? = nil) throws {
    let peer = other()
    XCTAssertEqual(try send(.request(.addDecoy(name: name)), from: peer), .done)
    guard let limits else { return }
    XCTAssertEqual(try allow(.limit(name: name, to: limits), from: peer).reply, .done)
  }
  /// Sends a request and approves it if needed. Every command has its own connection.
  @discardableResult
  private func allow(_ request: ServiceRequest, from peer: Peer? = nil) throws -> (
    prompt: String?, reply: ServiceMessage
  ) {
    let peer = peer ?? other()
    switch try send(.request(request), from: peer) {
    case .challenge(let challenge):
      return (challenge.text, try send(.proof(proof(challenge, request)), from: peer))
    case .unlock(let id, let locks, _):
      return (nil, try send(.unlocked(id: id, keys: locks.map { try keys.open($0) }), from: peer))
    case let reply: return (nil, reply)
    }
  }
  private func prompt(_ request: ServiceRequest) throws -> String {
    // Three refusals in a minute would be too many.
    now += 61
    let peer = other()
    defer { _ = try? send(.cancel, from: peer) }
    return try challenge(request, from: peer).text
  }
  private func alerts(_ peer: Peer? = nil) throws -> [Notice] {
    guard case .alerts(let all, lost: false) = try send(.request(.alerts), from: peer) else {
      throw Failure("No alerts")
    }
    return all
  }
  private func clear() throws {
    if try !alerts().isEmpty { XCTAssertEqual(try allow(.clearAlerts).reply, .done) }
  }
  private func listed(_ name: String) throws -> IsolatedEntry {
    guard case .entries(let entries, _, _) = try send(.request(.list(after: ""))),
      let entry = entries.first(where: { $0.name == name })
    else { throw Failure("Not listed") }
    return entry
  }
  private func history() throws -> [String] {
    String(decoding: try vault.history(uid: alice.uid), as: UTF8.self).split(separator: "\n").map {
      // Without the time.
      $0.split(separator: " ").dropFirst().joined(separator: " ")
    }
  }
  private var alertsFile: URL {
    get throws { try XCTUnwrap(vault.sealed(alice.uid)).folder.appendingPathComponent("alerts") }
  }

  // MARK: Adding and listing

  func testOnlyAnApprovalTellsWhichAreDecoys() throws {
    try add("app/real")
    try decoy("app/b")
    try decoy("app/a")
    XCTAssertEqual(try prompt(.decoys), "show which credentials are decoys")
    XCTAssertEqual(try allow(.decoys).reply, .names(["app/a", "app/b"]))
    XCTAssertEqual(try alerts(), [], "Neither adding nor listing is a request for one")
    XCTAssertEqual(try allow(.delete(name: "app/a")).reply, .done)
    XCTAssertEqual(try allow(.decoys).reply, .names(["app/b"]))
    // Asked even if there are none.
    guard case .challenge = try send(.request(.decoys), from: bob) else { return XCTFail("Not asked") }
    let text = try history().joined(separator: "\n")
    XCTAssertFalse(text.contains("decoy") || text.contains("alert"), text)
  }

  func testDecoysNeedTheEncryptedVault() throws {
    let plain = try Vault(root: root.appendingPathComponent("plain"))
    try plain.enroll(keys.record, uid: alice.uid)
    service = Service(vault: plain, uptime: { self.now }, computer: computer)
    for request: ServiceRequest in [.addDecoy(name: "app/a"), .decoys, .clearAlerts] {
      assertFailed(try send(.request(request)), "encrypted vault")
    }
    XCTAssertEqual(try alerts(), [])
  }

  func testValuesLookUsual() throws {
    for (name, shape) in [
      ("aws/access-key-id", #"^AKIA[A-Z2-7]{16}$"#), ("aws/prod/root-key", #"^[A-Za-z0-9+/]{40}$"#),
      ("github/token", #"^[0-9a-f]{40}$"#), ("stripe/key", #"^sk_test_[A-Za-z0-9]{24}$"#),
      ("prod/stripe", #"^sk_live_[A-Za-z0-9]{24}$"#),
      ("slack/bot", #"^xoxb-[0-9]{12}-[0-9]{13}-[A-Za-z0-9]{24}$"#),
      ("openai", #"^sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}$"#),
      ("google/maps", #"^AIza[A-Za-z0-9_-]{35}$"#),
      ("app/database-url", #"^postgres://app:[A-Za-z0-9]{24}@db\.internal:5432/app$"#),
      // As `secret generate` makes them.
      ("app/key", #"^[A-Za-z0-9_-]{32}$"#),
    ] {
      let value = Decoy.value(for: name)
      XCTAssertNotNil(value.range(of: shape, options: .regularExpression), name)
      XCTAssertNotEqual(value, Decoy.value(for: name), name)
    }
  }

  // MARK: Looking like the others

  /// Does the same with a decoy and with another credential, and compares everything but the prompts.
  func testNothingElseTellsThemApart() throws {
    let names = ["app/one", "app/two"]
    try add("web/taken")
    func twin(_ make: (String) -> ServiceRequest, approving: Bool = true, line: UInt = #line) throws {
      now += 61
      var seen: [String] = []
      for name in names {
        let peer = other(process: 101)
        let request = make(name)
        var reply = try send(.request(request), from: peer)
        switch reply {
        case .challenge(let challenge) where approving:
          seen.append("asked \(challenge.locks.count) \(challenge.takesPassphrase) \(challenge.expires)")
          reply = try send(.proof(proof(challenge, request)), from: peer)
        case .unlock(let id, let locks, _) where approving:
          seen.append("not asked \(locks.count)")
          reply = try send(.unlocked(id: id, keys: locks.map { try keys.open($0) }), from: peer)
        case .challenge, .unlock:
          seen.append("asked")
          reply = try send(.cancel, from: peer)
        default: break
        }
        if case .values(let values) = reply { reply = .values(values.map { _ in "value" }) }
        seen.append("\(reply)".replacingOccurrences(of: name, with: "NAME"))
      }
      XCTAssertEqual(seen.prefix(seen.count / 2), seen.suffix(seen.count / 2), line: line)
    }
    func looksAlike(line: UInt = #line) throws {
      let parts = try names.map { name -> [String] in
        let entry = try listed(name)
        return [
          entry.description, entry.rule, "\(entry.kind)", "\(entry.mode!)", "\(entry.minutes ?? 0)",
          entry.expires ?? "", entry.use ?? "", entry.username ?? "", "\(entry.used == nil)",
          "\(entry.since == nil)",
        ]
      }
      XCTAssertEqual(parts[0], parts[1], line: line)
      XCTAssertEqual(try notices(names[0]), try notices(names[1]), line: line)
      let lines = try history()
      let own = names.map { name in
        lines.filter { $0.contains(" \(name)") }.map { $0.replacingOccurrences(of: name, with: "NAME") }
      }
      XCTAssertEqual(own[0], own[1], line: line)
      XCTAssertFalse(own[0].isEmpty, line: line)
    }
    // Whoever adds one with a mode does what everybody else does too.
    try twin {
      $0 == "app/two" ? .addDecoy(name: $0) : .add(name: $0, value: "v", description: "", rule: "touch")
    }
    try looksAlike()
    let purposes: [ServiceRequest.Purpose] = [.show, .copy, .output, .run(program: "make"), .move]
    for limits in [Limits.strictest, session, open] {
      try twin { .limit(name: $0, to: limits) }
      for purpose in purposes {
        try twin { .read(names: [$0], purpose: purpose) }
      }
      try twin({ .read(names: [$0], purpose: .show) }, approving: false)
      try looksAlike()
      try twin({ .code(name: $0, purpose: .show) })
      try twin { .broker(name: $0) }
      try twin { .compare(name: $0, value: "wrong") }
      try twin { .describe(name: $0, text: "note") }
      try twin { .setUsername(name: $0, username: "me") }
      try twin { .setUsername(name: $0, username: "") }
      try twin { .expire(name: $0, date: "2030-01-01") }
      try twin { .expire(name: $0, date: "tomorrow") }
      try twin { .rotate(name: $0, value: "two") }
      try twin { .rename(name: $0, to: "web/taken") }
      try twin { .finishMove(name: $0) }
      try twin { .exportValue(name: $0, key: Data()) }
      try twin { .reopen(name: $0) }
      try twin { .add(name: $0, value: "v", description: "", rule: "touch") }
      try twin { .addDecoy(name: $0) }
      try twin { .limit(name: $0, to: Limits(mode: .session, minutes: 1)) }
      try looksAlike()
    }
    // A real one can be made broker-only, so a decoy can too.
    try twin { .protect(name: $0, rule: "https://a.example/me") }
    try twin { .read(names: [$0], purpose: .show) }
    try twin { .protect(name: $0, rule: "touch") }
    try twin({ .broker(name: $0) }, approving: false)
    try looksAlike()
    XCTAssertEqual(try allow(.decoys).reply, .names(["app/two"]), "It is still a decoy")
    try twin { .delete(name: $0) }
    try twin { .read(names: [$0], purpose: .show) }
  }
  private func notices(_ name: String) throws -> [String] {
    guard case .notices(let all) = try send(.request(.notices)) else { throw Failure("No notices") }
    return all.filter { $0.name == name }.map { "\($0.count) \($0.use) \($0.program ?? "")" }
  }

  func testAFullDiskFailsTheSameWay() throws {
    try add("app/one")
    try decoy("app/two")
    var replies: [ServiceMessage] = []
    for name in ["app/one", "app/two"] {
      files.left = 0
      replies.append(try send(.request(read(name)), from: other()))
      files.left = nil
    }
    assertFailed(replies[0])
    XCTAssertEqual(replies[0], replies[1])
  }

  /// Names that fit without the sentence must not be refused with it.
  func testLongNamesAreNotRefused() throws {
    let name = String(repeating: "a", count: Service.maximumName)
    let new = String(repeating: "b", count: Service.maximumName)
    try decoy(name)
    XCTAssertTrue(try prompt(.rename(name: name, to: new)).hasPrefix(sentence + "rename aaa"))
    XCTAssertEqual(try allow(.rename(name: name, to: new)).reply, .done)
    XCTAssertEqual(try alerts().map(\.name), [new])
  }

  func testGoingBackNamesThemOnlyAfterAnApproval() throws {
    try add("app/one")
    try decoy("app/two")
    guard case .downgrade(let plan) = try send(.request(.downgradePlan)) else { return XCTFail("No plan") }
    XCTAssertEqual(plan.left, [])
    try vault.prepareDowngrade(uid: alice.uid)
    try? Disk.remove(root.appendingPathComponent("users/501/entries/" + PlainVault.canary))
    let old = try PlainVault(root: root, files: Disk.system, cleaning: true)
    XCTAssertEqual(try old.all(uid: alice.uid).entries.map(\.name), ["app/one"])
  }

  // MARK: Alerts

  func testEveryRequestIsReportedBeforeItsAnswer() throws {
    let rule = AccessRule(
      id: UUID(), agent: .codex, workspace: Samples().project, name: "app/a", url: nil, minutes: 0,
      kind: .metadata, created: Date(), expires: Date().addingTimeInterval(3600))
    for (request, use) in [
      (.read(names: ["app/a"], purpose: .show), "show"), (.read(names: ["app/a"], purpose: .copy), "copy"),
      (.read(names: ["app/a"], purpose: .output), "output"),
      (.read(names: ["app/a"], purpose: .move), "move"),
      (.read(names: ["app/a"], purpose: .run(program: "make")), "run"), (.broker(name: "app/a"), "broker"),
      (.code(name: "app/a", purpose: .show), "code"), (.compare(name: "app/a", value: "x"), "compare"),
      (.delete(name: "app/a"), "delete"), (.rename(name: "app/a", to: "app/b"), "rename"),
      (.describe(name: "app/a", text: "x"), "describe"), (.rotate(name: "app/a", value: "x"), "rotate"),
      (.setUsername(name: "app/a", username: "x"), "username"),
      (.protect(name: "app/a", rule: "touch"), "protect"),
      (.limit(name: "app/a", to: .strictest), "mode"), (.expire(name: "app/a", date: ""), "expires"),
      (.allow(rule), "allow"), (.finishMove(name: "app/a"), "moved"), (.reopen(name: "app/a"), "verify"),
      (.verify(name: "app/a", value: "x", key: Data()), "verify"),
      (.exportValue(name: "app/a", key: Data()), "backup"),
      (.export(login: 0, production: false, path: "/tmp/x"), "backup"),
    ] as [(ServiceRequest, String)] {
      try? Disk.remove(root)
      try setUpWithError()
      try add("app/real")
      try decoy("app/a")
      // Nobody has answered anything yet, and the program stops right here.
      _ = try send(.request(request), from: other())
      try restart()
      let alert = try XCTUnwrap(alerts().first, use)
      XCTAssertEqual([alert.name, alert.use, "\(alert.count)"], ["app/a", use, "1"])
      XCTAssertEqual(alert.program, use == "run" ? "make" : nil)
      XCTAssertLessThan(abs(alert.last - StoredEntry.Details.now()), 60_000)
      XCTAssertEqual(try alerts().count, 1)
    }
  }

  func testNothingIsReleasedIfTheAlertCannotBeSaved() throws {
    try add("app/real")
    try decoy("app/a", open)
    let before = try history()
    files.closed = "vault"
    for request in [read("app/a"), read("app/real", "app/a"), .delete(name: "app/a")] {
      assertFailed(try send(.request(request), from: other()))
    }
    XCTAssertEqual(try history(), before, "Refused before anything else")
    guard case .challenge = try send(.request(read("app/real")), from: other()) else {
      return XCTFail("Others are not affected")
    }
    files.closed = nil
    guard case .values = try allow(read("app/a")).reply else { return XCTFail("Not released") }
  }

  func testOneLineForEachDecoyWithItsCount() throws {
    try decoy("app/a", open)
    try decoy("app/b")
    for _ in 0..<3 { try allow(read("app/a")) }
    try allow(.read(names: ["app/a", "app/b"], purpose: .run(program: "make")))
    let all = try alerts()
    XCTAssertEqual(all.map(\.name), ["app/a", "app/b"])
    XCTAssertEqual(all.map(\.count), [4, 1])
    XCTAssertEqual(all.map(\.use), ["run", "run"])
    XCTAssertLessThanOrEqual(try XCTUnwrap(all.first).first, all[0].last)
    XCTAssertEqual(try alerts(bob), [])
    // What is not the name of a program is not shown to the user.
    _ = try send(.request(.read(names: ["app/a"], purpose: .run(program: "a\u{1B}[2J"))), from: other())
    XCTAssertEqual(try alerts()[0].count, 5)
    XCTAssertNil(try alerts()[0].program)
  }

  func testACommandWithSeveralRequestsCountsOnce() throws {
    try decoy("app/a")
    let peer = other()
    XCTAssertEqual(try allow(.export(login: 0, production: false, path: "/tmp/x"), from: peer).reply, .done)
    guard case .lock(let lock, _) = try send(.request(.reopen(name: "app/a")), from: peer),
      case .values = try send(.request(.exportValue(name: "app/a", key: keys.open(lock))), from: peer)
    else { return XCTFail("Not exported") }
    XCTAssertEqual(try alerts().map(\.count), [1])
    try allow(.read(names: ["app/a"], purpose: .move), from: peer)
    XCTAssertEqual(try send(.request(.finishMove(name: "app/a")), from: peer), .done)
    XCTAssertEqual(try alerts().map(\.count), [2], "Also after it is gone")
  }

  func testAlertsStayUntilTheUserClearsThem() throws {
    assertFailed(try send(.request(.clearAlerts)), "No alerts")
    try decoy("app/a", open)
    try decoy("app/b", open)
    try allow(read("app/a"))
    try allow(read("app/b"))
    for _ in 0..<2 { XCTAssertEqual(try alerts().count, 2) }
    try allow(.clearNotices)
    XCTAssertEqual(try prompt(.clearAlerts), "clear the alerts about 2 requests for decoys")
    XCTAssertEqual(try alerts().count, 2, "Refused")
    // One that comes while the user is asked stays.
    let peer = other()
    let challenge = try challenge(.clearAlerts, from: peer)
    try allow(read("app/b"))
    XCTAssertEqual(try send(.proof(proof(challenge, .clearAlerts)), from: peer), .done)
    XCTAssertEqual(try alerts().map(\.name), ["app/b"])
    XCTAssertEqual(try alerts().map(\.count), [2])
    // Deleting the decoy does not delete the alert.
    try allow(.delete(name: "app/b"))
    try restart()
    XCTAssertEqual(try alerts().map(\.name), ["app/b"])
    try clear()
    XCTAssertEqual(try alerts(), [])
  }

  func testDamagedAlertsAreReportedAndReplaced() throws {
    try decoy("app/a", open)
    try allow(read("app/a"))
    try Data("junk".utf8).save(to: alertsFile)
    XCTAssertEqual(try send(.request(.alerts)), .alerts([], lost: true))
    XCTAssertTrue(try prompt(.setDefault(open)).contains("ALERT"))
    guard case .values = try allow(read("app/a")).reply else { return XCTFail("Not released") }
    guard case .alerts(let new, lost: true) = try send(.request(.alerts)) else { return XCTFail("Forgotten") }
    XCTAssertEqual(new.map(\.count), [1])
    try allow(.clearAlerts)
    XCTAssertEqual(try alerts(), [])
  }

  func testAlertsOfALaterVersionAreNotReplaced() throws {
    try decoy("app/a", open)
    let sealed = try XCTUnwrap(vault.sealed(alice.uid))
    try allow(read("app/a"))
    for text in [#"{"alerts":[],"new":1}"#, #"{"alerts":[{"credential":"a","name":"b","new":1}]}"#] {
      XCTAssertThrowsError(try Alerts.decode(Data(text.utf8))) { XCTAssertTrue($0 is NeedsNewerVersion) }
    }
    XCTAssertThrowsError(try Alerts.decode(Data(#"{"alerts":1}"#.utf8))) { XCTAssertTrue($0 is Damaged) }
    XCTAssertEqual(try sealed.alerts().alerts.count, 1)
  }

  func testRenamingKeepsOneLine() throws {
    try decoy("site/password")
    XCTAssertEqual(try allow(.rename(name: "site/password", to: "web/password")).reply, .done)
    XCTAssertEqual(try alerts().map(\.name), ["web/password"])
    XCTAssertEqual(try allow(.renameLogin(from: "web", to: "app", code: false)).reply, .done)
    XCTAssertEqual(try alerts().map(\.name), ["app/password"])
    try allow(read("app/password"))
    XCTAssertEqual(try alerts().map(\.count), [3])
    XCTAssertEqual(try allow(.decoys).reply, .names(["app/password"]))
    let login = ServiceRequest.deleteLogin(name: "app", code: false)
    XCTAssertTrue(try prompt(login).hasPrefix(sentence))
    XCTAssertEqual(try allow(login).reply, .done)
  }

  // MARK: Prompts

  func testThePromptSaysItIsADecoy() throws {
    try add("app/real")
    try decoy("app/a")
    try decoy("app/b", open)
    XCTAssertEqual(try prompt(read("app/a")), sentence + "show app/a in the terminal")
    XCTAssertEqual(
      try prompt(.rename(name: "app/a", to: "app/c")), sentence + "rename app/a to app/c")
    try clear()
    XCTAssertEqual(
      try prompt(read("app/a", "app/real")),
      "app/a is a decoy. A program is looking for credentials. show app/a, app/real in the terminal")
    try clear()
    // Also about one that is open, so that the user would not be asked about it.
    XCTAssertEqual(
      try prompt(read("app/b", "app/real")),
      "app/b is a decoy. A program is looking for credentials. show app/real in the terminal")
    try clear()
    XCTAssertEqual(
      try prompt(read("app/a", "app/b")),
      "These are decoys. A program is looking for credentials. show app/a in the terminal")
    try clear()
    XCTAssertEqual(
      try prompt(read("app/a", "app/b", "app/real")),
      "2 of these are decoys. A program is looking for credentials. show app/a, app/real in the terminal")
    try clear()
    XCTAssertEqual(
      try prompt(.export(login: 0, production: false, path: "/tmp/x")),
      "Export all 3 credentials (3 isolated) to /tmp/x. 2 of them are decoys, which a restore makes ordinary")
  }

  func testChoosingTheModeOfANewOneIsNoAlarm() throws {
    let peer = other()
    XCTAssertEqual(try send(.request(.addDecoy(name: "app/a")), from: peer), .done)
    XCTAssertEqual(
      try allow(.limit(name: "app/a", to: open), from: peer).prompt,
      "This is a decoy. change app/a from ask to open, without any approval")
    XCTAssertEqual(try alerts(), [])
    try allow(read("app/a"), from: peer)
    XCTAssertEqual(try alerts().count, 1, "Only for its mode")
  }

  func testTheNextPromptsMentionAlerts() throws {
    try add("app/real")
    try decoy("app/a", open)
    try decoy("app/b", open)
    XCTAssertEqual(try prompt(read("app/real")), "show app/real in the terminal")
    try allow(read("app/a"))
    for _ in 0..<2 {
      XCTAssertEqual(
        try prompt(read("app/real")),
        "show app/real in the terminal. ALERT: a program asked for a decoy. Run secret list in a terminal")
    }
    try allow(read("app/b"))
    XCTAssertTrue(
      try prompt(read("app/real")).hasSuffix(
        "ALERT: a program asked for 2 decoys. Run secret list in a terminal"))
    try clear()
    XCTAssertEqual(try prompt(read("app/real")), "show app/real in the terminal")
  }

  func testASessionOfADecoyIsReportedEachTime() throws {
    try decoy("app/a", session)
    XCTAssertEqual(
      try allow(read("app/a"), from: other(process: 101)).prompt,
      sentence + "show app/a in the terminal, and allow any use in this terminal for 15 minutes")
    XCTAssertNil(try allow(read("app/a"), from: other(process: 101)).prompt)
    XCTAssertEqual(try alerts().map(\.count), [2])
  }

  // MARK: Agents

  func testAgentsLearnNothing() throws {
    try add("app/one", rule: "https://a.example/me")
    try decoy("app/two")
    try allow(.protect(name: "app/two", rule: "https://a.example/me"))
    try clear()
    var replies: [[String]] = []
    for name in ["app/one", "app/two"] {
      let start = Date()
      let rule = AccessRule(
        id: UUID(), agent: .codex, workspace: Samples().project, name: name, url: "https://a.example/me",
        minutes: 5, kind: .check, created: start, expires: start.addingTimeInterval(3600))
      let use = ServiceRequest.use(
        GrantUse(grant: rule.id, agent: rule.agent, workspace: rule.workspace, how: .check))
      var seen = ["\(try send(.request(use), from: other()))"]
      let given = try allow(.allow(rule))
      XCTAssertEqual(given.prompt?.hasPrefix(sentence), name == "app/two")
      seen.append("\(given.reply)")
      let peer = other()
      let asked = try allow(use, from: peer)
      XCTAssertEqual(asked.prompt?.hasPrefix(sentence), name == "app/two")
      seen.append("\(asked.reply)")
      guard case .grants(let rules, _, _) = try send(.request(.grants(after: ""))) else {
        return XCTFail("No grants")
      }
      seen.append("\(rules.filter { $0.name == name }.count)")
      replies.append(seen)
    }
    XCTAssertEqual(replies[0], replies[1])
    let alert = try XCTUnwrap(alerts().first)
    XCTAssertEqual([alert.name, alert.use, alert.program], ["app/two", "agent", "codex"])
    XCTAssertEqual(alert.count, 2)
  }
}
