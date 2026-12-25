import Foundation

import WindowsCalls
import XCTest

@testable import VaultCore
@testable import VaultWindows

/// What an agent gets, and what the user sees of it on the separate screen.
final class AgentTests: HostTestCase {
  private let workspace = Workspace(path: #"C:\made up\project"#, device: 1, inode: 2)
  private let site = "https://api.example.invalid/user"

  override func setUpWithError() throws {
    try super.setUpWithError()
    XCTAssertEqual(
      try client().send(.request(.add(name: "app/site", value: "made-up", description: "", rule: site))),
      .done)
    try vault.replaceSigning(
      screen.key.publicKey, handle: screen.key.credential, kind: screen.key.kind, uid: 1000)
  }

  private func rule(_ kind: AccessRule.Kind = .check, minutes: Int = 0, action: Action? = nil) -> AccessRule {
    let now = Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down))
    return AccessRule(
      id: UUID(), agent: .claude, workspace: workspace, name: "app/site", url: site, minutes: minutes,
      kind: kind, fields: nil, action: action, created: now, expires: now.addingTimeInterval(86400))
  }
  /// The user allows something, which is asked on the same screen.
  private func allow(_ rule: AccessRule) throws -> ServiceMessage {
    let before = screen.answer
    defer { screen.answer = before }
    screen.answer = { _ in .key }
    return try client().send(.request(.allow(rule)))
  }
  private func use(_ rule: AccessRule, as agent: Client = .claude) -> ServiceRequest {
    .use(GrantUse(grant: rule.id, agent: agent, workspace: workspace, how: .check))
  }
  /// Like `secret mcp`, which never proves anything.
  private func ask(
    _ request: ServiceRequest, isWanted: () -> Bool = { true }, ready: () throws -> Void = {}
  ) throws -> ServiceMessage {
    try client().perform(
      request, prove: { _, _ in throw Failure("The agent was asked") },
      unlock: { _, _ in throw Failure("The agent was asked") }, isWanted: isWanted, ready: ready)
  }
  private func failure(_ work: () throws -> Void) -> String {
    do { try work() } catch { return "\(error)" }
    return "it worked"
  }

  func testEveryUseIsApprovedOnTheScreen() throws {
    let rule = rule()
    XCTAssertEqual(try allow(rule), .done)
    screen.answer = { _ in .key }
    for number in 1...2 {
      let before = screen.questions.count
      XCTAssertEqual(try ask(use(rule)), .result(text: "HTTP 2xx", audit: "success", receipt: nil))
      XCTAssertEqual(screen.questions.count, before + 1)
      XCTAssertEqual(fetches.count, number)
    }
    let text = try XCTUnwrap(screen.questions.last?.text)
    for part in ["An agent asks", "one use", "claude (agent not verified)", "app/site", site, workspace.path]
    {
      XCTAssertTrue(text.contains(part), "\(part) in \(text)")
    }
    XCTAssertTrue(eventually { screen.open == 0 && host.busy == 0 })
    // Nobody can allow it for a while.
    guard case .failed(let reason, _) = try allow(self.rule(minutes: 5)) else { return XCTFail("Allowed") }
    XCTAssertTrue(reason.contains("every use by an agent"), reason)
  }

  func testARefusalSendsNothing() throws {
    let rule = rule()
    XCTAssertEqual(try allow(rule), .done)
    screen.answer = { _ in throw Denied("Cancelled") }
    XCTAssertEqual(failure { _ = try ask(use(rule)) }, ServiceClient.notApproved)
    XCTAssertTrue(ServiceClient.notApproved.contains("separate screen"))
    // Another agent, and access that nobody gave.
    let before = screen.questions.count
    XCTAssertEqual(failure { _ = try ask(use(rule, as: .codex)) }, "No matching permission")
    XCTAssertEqual(failure { _ = try ask(use(self.rule())) }, "No matching permission")
    XCTAssertEqual(screen.questions.count, before)
    XCTAssertEqual(fetches.count, 0)
  }

  func testAnAgentCannotGoOnByItself() throws {
    let rule = rule()
    XCTAssertEqual(try allow(rule), .done)
    screen.answer = nil
    let agent = try client(), other = try client()
    XCTAssertEqual(try agent.send(.request(use(rule))), .notYet)
    XCTAssertTrue(eventually { screen.open == 1 })
    XCTAssertEqual(try agent.send(.waiting), .notYet)
    for client in [other, agent] {
      guard case .failed(_, true) = try client.send(.carryOut) else { return XCTFail("It went on") }
    }
    XCTAssertEqual(fetches.count, 0)
    XCTAssertTrue(eventually { screen.open == 0 }, "that refused it, so nobody is asked any more")
  }

  func testTheQuestionDisappears() throws {
    let rule = rule()
    XCTAssertEqual(try allow(rule), .done)
    screen.answer = nil
    var isWanted = true
    XCTAssertEqual(
      failure {
        _ = try ask(
          use(rule),
          isWanted: { [self] in
            let isShown = eventually { screen.open == 1 }
            if isShown { isWanted = false }
            return isWanted
          })
      }, "Cancelled")
    XCTAssertTrue(eventually { screen.open == 0 }, "the agent cancelled")

    var agent: ServiceClient? = try self.client()
    XCTAssertEqual(try agent?.send(.request(use(rule))), .notYet)
    XCTAssertTrue(eventually { screen.open == 1 })
    agent = nil
    XCTAssertTrue(eventually { screen.open == 0 && service.pending.isEmpty }, "the agent is gone")

    agent = try client()
    XCTAssertEqual(try agent?.send(.request(use(rule))), .notYet)
    XCTAssertTrue(eventually { screen.open == 1 })
    guard case .revoked(1, _, _) = try client().send(.request(.revoke(.all))) else {
      return XCTFail("Not revoked")
    }
    XCTAssertTrue(eventually { screen.open == 0 }, "the access ended")
    XCTAssertEqual(fetches.count, 0)
  }

  /// Between the approval and the use, the agent's side looks again, as elsewhere.
  func testTheAgentsSideCanStillStop() throws {
    let rule = rule()
    XCTAssertEqual(try allow(rule), .done)
    screen.answer = { _ in .key }
    XCTAssertEqual(
      failure { _ = try ask(use(rule), ready: { throw Denied("Access changed") }) }, "Access changed")
    XCTAssertEqual(fetches.count, 0)
  }

  func testAChangeIsShownInFull() throws {
    let file =
      #"{"name":"restart","method":"POST","url":"https://api.example.invalid/restart","body":{"made":"up"}}"#
    let action = try Action(file: Data(file.utf8))
    let now = Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down))
    let rule = AccessRule(
      id: UUID(), agent: .claude, workspace: workspace, name: "app/site", url: action.url, minutes: 0,
      kind: .action, fields: nil, action: action, created: now, expires: now.addingTimeInterval(86400))
    XCTAssertEqual(try allow(rule), .done)
    let question = try XCTUnwrap(screen.questions.last)
    XCTAssertTrue(question.text.contains(rule.reviewText), question.text)
    XCTAssertLessThanOrEqual(question.seconds, 110)
  }

  // MARK: Which agent

  private func process(_ number: UInt32, _ parent: UInt32, started: Int64) -> win_process {
    var one = win_process()
    (one.number, one.parent, one.session, one.started) = (number, parent, 1, started)
    return one
  }

  func testTheNearestNameCounts() throws {
    let all: [Int32: win_process] = [
      10: process(10, 1, started: 1), 20: process(20, 10, started: 2), 30: process(30, 20, started: 3),
    ]
    func find(_ files: [Int32: String], from process: Int32 = 30) throws -> Client {
      try Agent.find(from: process, among: all) { files[$0] }
    }
    let cmd = #"C:\Windows\System32\cmd.exe"#
    XCTAssertEqual(try find([30: cmd, 20: #"C:\a\Codex.exe"#, 10: #"C:\a\claude.exe"#]), .codex)
    XCTAssertEqual(try find([30: cmd, 20: cmd, 10: #"C:\a\claude.exe"#]), .claude)
    XCTAssertThrowsError(try find([30: cmd, 20: #"C:\claude\x.exe"#, 10: #"C:\a\claude.txt"#]))
    XCTAssertThrowsError(try find([30: cmd, 10: #"C:\a\claude.exe"#]), "somebody else's in between")
    XCTAssertThrowsError(try find([:], from: 99)) { XCTAssertTrue($0 is Denied, "\($0)") }
  }

  func testARealProcess() throws {
    let file = root.appendingPathComponent("omp.exe")
    try FileManager.default.copyItem(
      at: URL(fileURLWithPath: #"C:\Windows\System32\ping.exe"#), to: file)
    let process = Process()
    process.executableURL = file
    process.arguments = ["-n", "30", "127.0.0.1"]
    process.standardOutput = FileHandle.nullDevice
    try process.run()
    defer { process.terminate() }
    XCTAssertEqual(try Platform.agent(process.processIdentifier), .omp)
    XCTAssertThrowsError(try Client.omp.verifyExecutable(file)) {
      XCTAssertTrue("\($0)".contains("not verified"), "\($0)")
    }
  }
}
