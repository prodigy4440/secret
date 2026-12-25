import XCTest

@testable import VaultCore

/// What a page means for a sign-in.
final class SignInStepTests: XCTestCase {
  private let sso = "https://sso.example.com/realms/staff/", app = "https://app.example.com/"

  private func step(
    _ address: String, _ fields: [BrowserReport.Field] = [], forms: Int = 1, target: String? = nil,
    filled: Set<BrowserReport.Field> = [], at page: String? = nil, sites: Sites? = nil
  ) throws -> SignInStep {
    SignInStep(
      .page(
        address: address, forms: fields.isEmpty ? 0 : forms, fields: fields, target: target ?? sso + "go"),
      sites: try sites ?? Sites(start: app, signIn: [sso]), after: SignInProgress(filled, at: page))
  }
  private func outcome(_ step: SignInStep) -> SignInResult.Outcome? {
    if case .end(let result) = step { return result.outcome }
    return nil
  }

  func testPagesThatCanBeFilledIn() throws {
    let both: [BrowserReport.Field] = [.username, .password]
    let pages: [(fields: [BrowserReport.Field], filled: Set<BrowserReport.Field>)] = [
      (both, []), ([.password], []), ([.username], []), ([.password], [.username]), (both, [.username]),
    ]
    for (fields, filled) in pages {
      XCTAssertEqual(
        try step(sso + "a?b=c", fields, filled: filled),
        .fill(SignInPage(address: sso + "a?b=c", target: sso + "go", fields: fields)), "\(fields) \(filled)")
    }
    XCTAssertEqual(
      try step(sso, [.code], filled: Set(both)),
      .code(SignInPage(address: sso, target: sso + "go", fields: [.code])))
  }

  func testNothingIsFilledInAnywhereElse() throws {
    let both: [BrowserReport.Field] = [.username, .password]
    for (name, step) in [
      ("another realm", try step("https://sso.example.com/realms/other/", both)),
      ("another site", try step("https://sso.example.com.evil.example/realms/staff/", both)),
      ("HTTP", try step("http://sso.example.com/realms/staff/", both)),
      ("the app itself", try step(app + "login", both)),
      ("two forms", try step(sso, both, forms: 2)),
      ("two passwords", try step(sso, [.password, .password])),
      ("a new password", try step(sso, [.username, .newPassword])),
      ("a form for another site", try step(sso, both, target: "https://evil.example/")),
      ("a form for another realm", try step(sso, both, target: "https://sso.example.com/realms/other/go")),
      ("no form", try step(sso, both, target: "")),
      ("a code first", try step(sso, [.code])),
      ("a code with the password", try step(sso, both + [.code])),
      ("nothing known", try step(sso)),
    ] { XCTAssertEqual(outcome(step), .refused, name) }
  }

  func testResults() throws {
    let password: Set<BrowserReport.Field> = [.username, .password], all = password.union([.code])
    XCTAssertEqual(outcome(try step(app + "home", filled: password)), .signedIn)
    // Many sites ask for a mail address somewhere.
    XCTAssertEqual(outcome(try step(app + "home", [.username], filled: all)), .signedIn)
    XCTAssertEqual(outcome(try step(app)), .alreadySignedIn)
    XCTAssertEqual(outcome(try step(app, filled: [.username])), .refused)
    XCTAssertEqual(outcome(try step(sso, [.username, .password], filled: password)), .rejected)
    XCTAssertEqual(outcome(try step(sso, [.username], filled: [.username])), .rejected)
    XCTAssertEqual(
      outcome(try step(sso + "a?x=2", [.username], filled: password, at: sso + "a?x=1")), .rejected)
    XCTAssertEqual(outcome(try step(sso + "b", [.username], filled: password, at: sso + "a")), .unknown)
    XCTAssertEqual(outcome(try step(app + "new", [.newPassword], filled: password)), .unknown)
    XCTAssertEqual(outcome(try step(sso, [.code], filled: all)), .rejected)
    XCTAssertEqual(outcome(try step(sso, [.password], filled: all)), .rejected)
    // The password was accepted or not, so nobody may say that it was refused.
    XCTAssertEqual(outcome(try step(sso, filled: password)), .unknown)
    XCTAssertEqual(outcome(try step(sso, [.newPassword, .newPassword], filled: password)), .unknown)
    XCTAssertEqual(outcome(try step("https://evil.example/", [.password], filled: password)), .unknown)
  }

  /// The login has one address for everything.
  func testASiteThatSignsInItself() throws {
    let sites = try Sites(start: "https://a.example/", signIn: [])
    XCTAssertEqual(
      try step("https://a.example/login", [.password], target: "https://a.example/login", sites: sites),
      .fill(
        SignInPage(address: "https://a.example/login", target: "https://a.example/login", fields: [.password])
      ))
    XCTAssertEqual(outcome(try step("https://a.example/home", filled: [.password], sites: sites)), .signedIn)
    XCTAssertEqual(outcome(try step("https://a.example/home", sites: sites)), .alreadySignedIn)
    // The home page asks for a mail address, for example for news.
    let page = "https://a.example/login"
    XCTAssertEqual(
      outcome(try step("https://a.example/home", [.username], filled: [.password], at: page, sites: sites)),
      .signedIn)
    XCTAssertEqual(
      outcome(try step(page + "?again", [.username], filled: [.password], at: page, sites: sites)), .rejected)
  }

  func testThePromptNamesEveryPlace() throws {
    let one = "https://id.one.example/", two = "https://sso.two.example/realms/a/"
    let sites = try Sites(start: app, signIn: [one, two])
    func places(_ target: String, _ fields: [BrowserReport.Field]) -> [String] {
      sites.places(for: SignInPage(address: one + "x?token", target: target, fields: fields))
    }
    XCTAssertEqual(places(one, [.password]), ["id.one.example"])
    XCTAssertEqual(places(two + "go", [.password]), ["id.one.example", "sso.two.example/realms/a"])
    // The password can be asked for at the other one next, with the same approval.
    XCTAssertEqual(places(one, [.username]), ["id.one.example", "sso.two.example/realms/a"])
  }

  func testServersThatReadPathsDifferently() throws {
    let sites = try Sites(start: app, signIn: [sso])
    for path in ["..;/other/", "..;x=1/other/", ".;/a", "%2e%2e/other/", "..\\other/"] {
      XCTAssertFalse(sites.allowsSignIn(at: sso + path), path)
    }
  }

  func testProblems() throws {
    let sites = try Sites(start: app, signIn: [sso])
    for problem in [BrowserReport.Problem.debugger, .changed, .closed, .late, .unsafe] {
      XCTAssertEqual(outcome(SignInStep(.problem(problem), sites: sites, after: SignInProgress())), .refused)
      XCTAssertEqual(
        outcome(
          SignInStep(.problem(problem, submitted: true), sites: sites, after: SignInProgress([.password]))),
        .unknown)
    }
  }

  func testNotesHaveNoAddress() throws {
    for filled: Set<BrowserReport.Field> in [[], [.username, .password]] {
      for place in [sso, app, "https://evil.example/"] {
        for fields: [BrowserReport.Field] in [[], [.username], [.password], [.code], [.newPassword]] {
          guard
            case .end(let result) = try step(
              place + "secret-path?code=token", fields, target: "x", filled: filled)
          else { continue }
          XCTAssertFalse(result.note.contains("token") || result.note.contains("secret-path"), result.note)
        }
      }
    }
  }
}

/// A sign-in for an agent, with a test as the browser.
extension BrowserTests {
  private var project: Workspace { Workspace(path: "/tmp/project", device: 1, inode: 2) }
  private var home: BrowserReport { .page(address: start + "home", forms: 0, fields: []) }
  private func page(_ fields: BrowserReport.Field...) -> BrowserReport {
    .page(address: staff + "auth?state=token", forms: 1, fields: fields, target: staff + "go")
  }

  private func allow(_ change: (AccessRule) -> AccessRule = { $0 }) throws -> AccessRule {
    let created = Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down))
    let rule = change(
      AccessRule(
        id: UUID(), agent: .claude, workspace: project, name: "site/password", url: nil, minutes: 0,
        kind: .signIn, browser: "work", created: created, expires: created.addingTimeInterval(86400)))
    XCTAssertEqual(try approve(.allow(rule)), .done)
    return rule
  }
  private func use(_ rule: AccessRule, _ how: GrantUse.How = .signIn) -> ServiceRequest {
    .use(GrantUse(grant: rule.id, agent: rule.agent, workspace: rule.workspace, how: how))
  }
  private func setUpLogin(code: Bool = false) throws -> (peer: Peer, rule: AccessRule) {
    try addLogin()
    XCTAssertEqual(try approve(.setUsername(name: "site/password", username: "me")), .done)
    if code {
      try add(
        "site/otp",
        "otpauth://totp/secret?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=30",
        rule: "otp")
    }
    return (try pair(), try allow())
  }
  private func next(_ peer: Peer) throws -> BrowserTask {
    guard case .browserTask(let task) = try say(.wait, from: peer) else { throw Failure("No task") }
    return task
  }
  /// Answers the next step of the browser.
  @discardableResult
  private func react(_ report: BrowserReport, _ peer: Peer) throws -> BrowserTask.Step {
    let task = try next(peer)
    XCTAssertEqual(try say(.report(task.id, report), from: peer), .done)
    return task.step
  }
  private func values(_ step: BrowserTask.Step) -> [String]? {
    guard case .fill(let fill) = step else { return nil }
    XCTAssertEqual(fill.target, staff + "go")
    XCTAssertEqual(fill.address, staff + "auth?state=token")
    return fill.values.map(\.text)
  }
  /// Until the user is asked.
  private func ask(_ rule: AccessRule, _ peer: Peer, _ first: BrowserReport) throws -> Challenge {
    let answer = try begin(.request(use(rule)))
    XCTAssertEqual(try react(first, peer), .open(try Sites(start: start, signIn: [staff]), keeps: true))
    let reply = try answer()
    guard case .challenge(let challenge) = reply else { throw Failure("No challenge: \(reply)") }
    return challenge
  }
  private func result(_ message: ServiceMessage, line: UInt = #line) -> SignInResult.Outcome? {
    guard case .signIn(let result) = message else {
      XCTFail("No result: \(message)", line: line)
      return nil
    }
    return result.outcome
  }
  /// Until something is ready that the browser has not asked for yet.
  private func waitForTask(_ peer: Peer) {
    let end = Date() + 5
    while service.lock.withLock({ service.links[peer]?.queue.isEmpty != false }), Date() < end {
      Thread.sleep(forTimeInterval: 0.001)
    }
  }
  private func assertClosed(_ peer: Peer, line: UInt = #line) throws {
    XCTAssertEqual(try react(.closed, peer), .close, line: line)
  }
  private func history() throws -> String {
    guard case .history(let data, _) = try send(.request(.history(skip: 0))) else {
      throw Failure("No history")
    }
    return String(decoding: data, as: UTF8.self)
  }

  func testSigningIn() throws {
    let (peer, rule) = try setUpLogin()
    let asked = try ask(rule, peer, page(.username, .password))
    for part in [
      "site", "\"me\"", "sso.example.com/realms/staff ", "claude", "\"work\"", "/tmp/project", "Other sites",
    ] {
      XCTAssertTrue(asked.text.contains(part), "\(part) missing from: \(asked.text)")
    }
    XCTAssertFalse(asked.text.contains("token"), asked.text)
    let answer = try begin(.proof(proof(asked, use(rule))))
    XCTAssertEqual(values(try react(home, peer)), ["me", "value-one"])
    let message = try answer()
    XCTAssertEqual(result(message), .signedIn)
    XCTAssertNil(try Wire.encode(message).range(of: Data("value-one".utf8)))
    try assertClosed(peer)
    let text = try history()
    XCTAssertTrue(text.contains("sign-in/work site/password success"), text)
    for part in ["example.com", "token", "value-one"] { XCTAssertFalse(text.contains(part), text) }
    // Every sign-in needs its own approval.
    _ = try ask(rule, peer, page(.username, .password))
  }

  func testUsernameAndPasswordOnTwoPagesNeedOneApproval() throws {
    let (peer, rule) = try setUpLogin()
    let answer = try begin(.proof(proof(ask(rule, peer, page(.username)), use(rule))))
    XCTAssertEqual(values(try react(page(.password), peer)), ["me"])
    XCTAssertEqual(values(try react(home, peer)), ["value-one"])
    XCTAssertEqual(result(try answer()), .signedIn)
    try assertClosed(peer)
  }

  func testTheSecondPageIsCheckedToo() throws {
    let (peer, rule) = try setUpLogin()
    let answer = try begin(.proof(proof(ask(rule, peer, page(.username)), use(rule))))
    try react(.page(address: "https://evil.example/", forms: 1, fields: [.password], target: staff), peer)
    XCTAssertEqual(result(try answer()), .refused)
    try assertClosed(peer)
  }

  func testACodeNeedsASecondApproval() throws {
    let (peer, rule) = try setUpLogin(code: true)
    var answer = try begin(.proof(proof(ask(rule, peer, page(.username, .password)), use(rule))))
    try react(page(.code), peer)
    XCTAssertEqual(result(try answer()), .needsCode)
    let request = use(rule, .signInCode)
    let asked = try challenge(request)
    XCTAssertTrue(asked.text.contains("code for site at sso.example.com"), asked.text)
    answer = try begin(.proof(proof(asked, request)))
    let code = try XCTUnwrap(values(try react(home, peer))?.first)
    XCTAssertNotNil(code.wholeMatch(of: #/[0-9]{6}/#))
    let message = try answer()
    XCTAssertEqual(result(message), .signedIn)
    XCTAssertFalse(String(decoding: try Wire.encode(message), as: UTF8.self).contains(code))
    try assertClosed(peer)
    let text = try history()
    XCTAssertTrue(text.contains("sign-in-code/work site/otp success"), text)
  }

  func testACodeOnlyFollowsAPassword() throws {
    let (peer, rule) = try setUpLogin(code: true)
    assertDenied(try send(.request(use(rule, .signInCode))), "No sign-in")
    // The user takes too long, or refuses.
    for wait in [true, false] {
      let answer = try begin(.proof(proof(ask(rule, peer, page(.username, .password)), use(rule))))
      try react(page(.code), peer)
      XCTAssertEqual(result(try answer()), .needsCode)
      if wait {
        now += 11
      } else {
        _ = try challenge(use(rule, .signInCode))
        XCTAssertEqual(try send(.cancel), .done)
      }
      assertDenied(try send(.request(use(rule, .signInCode))), "No sign-in")
      try assertClosed(peer)
    }
  }

  func testALoginWithoutItsCode() throws {
    let (peer, rule) = try setUpLogin()
    let answer = try begin(.proof(proof(ask(rule, peer, page(.username, .password)), use(rule))))
    try react(page(.code), peer)
    XCTAssertEqual(result(try answer()), .refused)
    try assertClosed(peer)
  }

  func testAWrongPassword() throws {
    let (peer, rule) = try setUpLogin()
    let answer = try begin(.proof(proof(ask(rule, peer, page(.username, .password)), use(rule))))
    try react(page(.username, .password), peer)
    XCTAssertEqual(result(try answer()), .rejected)
    try assertClosed(peer)
    XCTAssertTrue(try history().contains("sign-in/work site/password rejected"))
  }

  func testTheUserIsNotAskedInVain() throws {
    let (peer, rule) = try setUpLogin()
    for report in [
      home, .problem(.debugger), .problem(.access),
      .page(address: staff, forms: 2, fields: [.password, .password]),
      .page(address: "https://evil.example/", forms: 1, fields: [.password], target: staff),
    ] {
      let answer = try begin(.request(use(rule)))
      try react(report, peer)
      XCTAssertEqual(result(try answer()), report == home ? .alreadySignedIn : .refused)
      try assertClosed(peer)
    }
    XCTAssertEqual(try approve(.setUsername(name: "site/password", username: "")), .done)
    let answer = try begin(.request(use(rule)))
    try react(page(.username, .password), peer)
    XCTAssertEqual(result(try answer()), .refused)
    try assertClosed(peer)
    service.disconnected(peer)
    XCTAssertEqual(result(try send(.request(use(rule)))), .refused)
  }

  func testRefusingClosesTheTab() throws {
    let (peer, rule) = try setUpLogin()
    _ = try ask(rule, peer, page(.username, .password))
    XCTAssertEqual(try send(.cancel), .done)
    try assertClosed(peer)
    // Nobody answers in time.
    _ = try ask(rule, peer, page(.username, .password))
    now += 300
    _ = try send(.status)
    try assertClosed(peer)
    // Another approval cannot be used for it.
    let asked = try ask(rule, peer, page(.username, .password))
    let wrong = try proof(asked, use(rule, .signInCode))
    assertDenied(try send(.proof(wrong)))
    try assertClosed(peer)
  }

  func testAChangeDuringTheApprovalEndsIt() throws {
    for change in ["revoked", "browser removed", "addresses", "browser gone", "agent gone"] {
      let (peer, rule) = try setUpLogin()
      let agent = helper(), user = helper()
      let answer = try begin(.request(use(rule)), from: agent)
      try react(page(.username, .password), peer)
      guard case .challenge(let asked) = try answer() else { return XCTFail("Not asked") }
      switch change {
      case "revoked": _ = try send(.request(.revoke(.one(rule.id))), from: user)
      case "browser removed": _ = try send(.request(.removeBrowser(name: "work")), from: user)
      case "addresses":
        XCTAssertEqual(
          try approve(
            .setSites(name: "site/password", sites: Sites(start: "https://other.example/", signIn: []))),
          .done)
      case "browser gone": service.disconnected(peer)
      default: service.disconnected(agent)
      }
      assertDenied(try send(.proof(proof(asked, use(rule))), from: agent))
      if change != "browser gone" { try assertClosed(peer) }
      try Disk.remove(root)
      try setUpWithError()
    }
  }

  func testLosingTheBrowserWhileItFillsInIsUnknown() throws {
    for change in ["gone", "removed", "slow"] {
      let (peer, rule) = try setUpLogin()
      let answer = try begin(.proof(proof(ask(rule, peer, page(.username, .password)), use(rule))))
      let task = try next(peer)
      XCTAssertNotNil(values(task.step))
      switch change {
      case "gone": service.disconnected(peer)
      case "removed": _ = try send(.request(.removeBrowser(name: "work")), from: helper())
      default: _ = try say(.report(task.id, .problem(.slow, submitted: true)), from: peer)
      }
      XCTAssertEqual(result(try answer()), .unknown, change)
      try Disk.remove(root)
      try setUpWithError()
    }
  }

  func testAFillThatWasNotSentIsForgotten() throws {
    let (peer, rule) = try setUpLogin()
    let agent = helper()
    let answer = try begin(.request(use(rule)), from: agent)
    try react(page(.username, .password), peer)
    guard case .challenge(let asked) = try answer() else { return XCTFail("Not asked") }
    _ = try begin(.proof(proof(asked, use(rule))), from: agent)
    waitForTask(peer)
    service.disconnected(agent)
    XCTAssertEqual(try next(peer).step, .close)
  }

  func testRevokingBetweenTwoPagesStopsThePassword() throws {
    let (peer, rule) = try setUpLogin()
    let answer = try begin(.proof(proof(ask(rule, peer, page(.username)), use(rule))))
    let task = try next(peer)
    _ = try send(.request(.revoke(.one(rule.id))), from: helper())
    // The username may have been sent, so nobody can call it refused.
    XCTAssertEqual(result(try answer()), .unknown)
    assertFailed(try say(.report(task.id, page(.password)), from: peer), "Nobody")
    try assertClosed(peer)
  }

  func testRevokingStopsAFillThatWasNotSent() throws {
    let (peer, rule) = try setUpLogin()
    let answer = try begin(.proof(proof(ask(rule, peer, page(.username)), use(rule))))
    try react(page(.password), peer)
    // The password is ready, but the browser has not asked for it yet.
    waitForTask(peer)
    _ = try send(.request(.revoke(.one(rule.id))), from: helper())
    XCTAssertEqual(result(try answer()), .refused)
    try assertClosed(peer)
  }

  func testAnotherPasswordBetweenTwoPagesStopsIt() throws {
    let (peer, rule) = try setUpLogin()
    let answer = try begin(.proof(proof(ask(rule, peer, page(.username)), use(rule))))
    let task = try next(peer)
    let user = helper(), change = ServiceRequest.rotate(name: "site/password", value: "value-two")
    XCTAssertEqual(try send(.proof(proof(challenge(change, from: user), change)), from: user), .done)
    XCTAssertEqual(try say(.report(task.id, page(.password)), from: peer), .done)
    assertDenied(try answer(), "Access changed")
    try assertClosed(peer)
  }

  /// The wait of the helper can end in the same moment as a task arrives for it.
  func testATaskIsNotLostWithAWaitThatHasEnded() throws {
    let (peer, rule) = try setUpLogin()
    let ended = LaterAnswer<ServiceMessage>()
    ended.give(.notYet)
    service.lock.withLock { service.links[peer]?.waiting = ended }
    _ = try begin(.request(use(rule)))
    XCTAssertEqual(try next(peer).step, .open(try Sites(start: start, signIn: [staff]), keeps: true))
  }

  func testThePromptEndsWithTheBrowser() throws {
    let (peer, rule) = try setUpLogin()
    _ = try ask(rule, peer, page(.username, .password))
    service.disconnected(peer)
    assertDenied(try send(.waiting), "No approval")
  }

  func testOnlyWithItsOwnGrant() throws {
    let (peer, rule) = try setUpLogin()
    let other = Workspace(path: "/tmp/other", device: 1, inode: 3)
    for (agent, folder) in [(Client.codex, project), (.claude, other)] {
      assertDenied(
        try send(.request(.use(GrantUse(grant: rule.id, agent: agent, workspace: folder, how: .signIn)))))
    }
    // It gives neither the password nor the code.
    for how in [GrantUse.How.code, .check, .fetch] { assertDenied(try send(.request(use(rule, how)))) }
    // The browser was not asked to do anything.
    service.lock.withLock { XCTAssertEqual(service.links[peer]?.queue, []) }
  }

  func testGrantsNeedAddressesAndABrowser() throws {
    try addLogin(sites: false)
    let created = Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down))
    func rule(_ name: String, _ browser: String?) -> ServiceRequest {
      .allow(
        AccessRule(
          id: UUID(), agent: .claude, workspace: project, name: name, url: nil, minutes: 0, kind: .signIn,
          browser: browser, created: created, expires: created.addingTimeInterval(86400)))
    }
    assertFailed(try send(.request(rule("site/password", "work"))), "no addresses")
    try add("other")
    assertFailed(try send(.request(rule("other", "work"))), "type")
    assertFailed(try send(.request(rule("site/password", nil))), "type")
    let sites = try Sites(start: start, signIn: [staff])
    XCTAssertEqual(try approve(.setSites(name: "site/password", sites: sites)), .done)
    assertFailed(try send(.request(rule("site/password", "work"))), "no browser")
    _ = try pair()
    XCTAssertEqual(try approve(rule("site/password", "work")), .done)
  }

  func testRemovingABrowserEndsItsGrants() throws {
    for name in ["work", nil] {
      let (_, rule) = try setUpLogin()
      XCTAssertEqual(try send(.request(.removeBrowser(name: name))), .done)
      // Another browser with the same name does not get them.
      _ = try pair()
      assertDenied(try send(.request(use(rule))), "No matching")
      try Disk.remove(root)
      try setUpWithError()
    }
  }
}
