import XCTest

@testable import VaultCore
@testable import VaultMac
import VaultTesting
@testable import secret

final class AllowTests: XCTestCase {
  let day: TimeInterval = 86400
  func parse(_ text: String) throws -> AllowRequest {
    try parseAllow(text.split(separator: " ").map(String.init))
  }

  func testDefaults() throws {
    XCTAssertEqual(
      try parse("codex app/dev/key"),
      AllowRequest(
        agent: .codex, name: "app/dev/key", kind: .metadata, fields: nil, action: nil, minutes: 0,
        lifetime: 30 * day, repo: false))
    XCTAssertEqual(try parse("claude app/dev/key --broker --minutes 5").kind, .check)
  }

  func testOptionsInAnyOrder() throws {
    let expected = AllowRequest(
      agent: .omp, name: "app/dev/key", kind: .fetch, fields: try FieldList("status,plan.name"),
      action: nil,
      minutes: 5, lifetime: 7 * day, repo: false)
    XCTAssertEqual(
      try parse("omp app/dev/key --fetch status,plan.name --minutes 5 --expires 7d"), expected)
    XCTAssertEqual(
      try parse("omp app/dev/key --expires 7d --minutes 5 --fetch status,plan.name"), expected)
  }

  func testRepoFlag() throws {
    XCTAssertFalse(try parse("codex app/dev/key").repo)
    XCTAssertTrue(try parse("codex app/dev/key --repo").repo)
  }

  func testRepoScopeCapturedAndRequiresRepo() throws {
    let scope = RepoScope(path: "/r/.git", device: 1, inode: 7)
    let ws = Workspace(path: "/wt/A", device: 1, inode: 10)
    let policy = "https://api.example.com/x"
    let req = try parse("codex app/dev/key --broker --repo")
    let rule = try req.rule(workspace: ws, repoScope: scope, policy: policy)
    XCTAssertEqual(rule.repoScope, scope)
    XCTAssertTrue(rule.approval.contains("whole repository"), rule.approval)
    XCTAssertTrue((rule.command ?? "").contains("--repo"), rule.command ?? "nil")
    XCTAssertEqual(rule.summary(at: Date()).repo, true)
    // --repo outside a git repository (no resolved scope) is refused.
    XCTAssertThrowsError(try req.rule(workspace: ws, repoScope: nil, policy: policy))
    // Without --repo, no repo scope even if one is available.
    let plain = try parse("codex app/dev/key --broker")
    XCTAssertNil(try plain.rule(workspace: ws, repoScope: scope, policy: policy).repoScope)
  }

  func testActionFile() throws {
    let file = Data(Samples.action.utf8)
    func parse(_ text: String) throws -> AllowRequest {
      try parseAllow(text.split(separator: " ").map(String.init)) { path in
        XCTAssertEqual(path, "restart.json")
        return file
      }
    }
    let request = try parse("codex app/dev/key --action restart.json")
    XCTAssertEqual(request.kind, .action)
    XCTAssertEqual(request.action, try Action(file: file))
    XCTAssertEqual(request.lifetime, 7 * day)
    XCTAssertEqual(
      try parse("codex app/prod/key --expires 30d --action restart.json").lifetime, 30 * day)
    for extra in ["--expires 31d", "--minutes 0", "--minutes 5", "--broker", "--fetch id"] {
      XCTAssertThrowsError(try parse("codex a --action restart.json \(extra)"), extra)
    }
  }

  func testActionPrompts() throws {
    let action = try Action(file: Data(Samples.action.utf8))
    let rule = AccessRule(
      id: UUID(), agent: .codex, workspace: Workspace(path: "/work/app", device: 1, inode: 2),
      name: "app/dev/key", url: action.url, minutes: 0, kind: .action, action: action,
      created: Date(timeIntervalSince1970: 1_800_000_000),
      expires: Date(timeIntervalSince1970: 1_800_086_400))
    #if os(macOS)
      let agent = "codex (verified)"
    #else
      let agent = "codex (unverified)"
    #endif
    XCTAssertEqual(
      rule.actPrompt("count=2, service=web"),
      "Run restart-staging with count=2, service=web: POST api.example.com/restart"
        + " using app/dev/key for \(agent) in /work/app")
    XCTAssertEqual(
      rule.actPrompt(""),
      "Run restart-staging: POST api.example.com/restart using app/dev/key for \(agent) in /work/app")
    XCTAssertTrue(rule.approval.contains("run restart-staging"), rule.approval)
    for part in ["codex", "app/dev/key", "/work/app", "2027-01-16", action.review] {
      XCTAssertTrue(rule.reviewText.contains(part), part)
    }
    XCTAssertTrue(
      rule.reviewText.hasPrefix(
        "Action: restart-staging\nSends: POST https://api.example.com/restart\nAgent: \(agent)\n"))
    let data = try JSONEncoder().encode(rule.summary(at: rule.created!))
    let json = try JSONSerialization.jsonObject(with: data) as! [String: Any]
    XCTAssertEqual(json["action"] as? String, "restart-staging")
    XCTAssertTrue((json["definition"] as? String)?.contains("staging") == true)
  }

  func testExpiryLimits() throws {
    XCTAssertEqual(try parse("codex a --expires 1h").lifetime, 3600)
    XCTAssertEqual(try parse("codex a --expires 90d").lifetime, 90 * day)
    for value in ["0h", "91d", "2161h", "7", "d", "-1d", "1.5d", "7D", "99999999999999999999d"] {
      XCTAssertThrowsError(try parse("codex a --expires \(value)"), value)
    }
  }

  func testInvalidRequests() {
    for text in [
      "", "codex", "other a", "codex ../a", "codex a --broker --fetch x", "codex a --minutes 5",
      "codex a --broker --broker", "codex a --fetch x --fetch y", "codex a --fetch",
      "codex a --broker --minutes 16", "codex a --broker --minutes x", "codex a --unknown",
      "codex a b", "codex a --expires 1d --expires 2d", "codex app/prod/a --broker --minutes 1",
    ] {
      XCTAssertThrowsError(try parse(text), text)
    }
  }

  func rule(_ kind: AccessRule.Kind, fields: String? = nil) throws -> AccessRule {
    AccessRule(
      id: UUID(), agent: .codex, workspace: Workspace(path: "/work/app", device: 1, inode: 2),
      name: "app/dev/key", url: kind == .metadata ? nil : "https://example.invalid/account",
      minutes: 0, kind: kind, fields: try fields.map { try FieldList($0) },
      created: Date(timeIntervalSince1970: 1_800_000_000),
      expires: Date(timeIntervalSince1970: 1_800_086_400))
  }

  func testApprovalNamesEveryLimit() throws {
    let text = try rule(.fetch, fields: "status,plan.name").approval
    for part in [
      "codex", "status, plan.name", "https://example.invalid/account", "app/dev/key", "/work/app",
      "2027-01-16",
    ] {
      XCTAssertTrue(text.contains(part), "\(part) missing from: \(text)")
    }
    XCTAssertTrue(try rule(.metadata).approval.contains("name only"))
  }

  func testSummaryKeepsOldKeysAndShowsExpiry() throws {
    func json(_ rule: AccessRule, _ now: Date) throws -> [String: Any] {
      let data = try JSONEncoder().encode(rule.summary(at: now))
      return try JSONSerialization.jsonObject(with: data) as! [String: Any]
    }
    let grant = try rule(.fetch, fields: "status")
    let active = try json(grant, grant.created!)
    XCTAssertEqual(
      Set(active.keys),
      ["id", "agent", "workspace", "name", "url", "minutes", "kind", "fields", "expires", "expired"])
    XCTAssertEqual(active["expires"] as? String, "2027-01-16T08:00:00Z")
    XCTAssertEqual(active["expired"] as? Bool, false)
    XCTAssertEqual(try json(grant, grant.expires!)["expired"] as? Bool, true)
  }

  func testCodes() throws {
    let request = try parse("claude github/otp --otp")
    XCTAssertEqual(request.kind, .otp)
    XCTAssertEqual(request.lifetime, 7 * 86400)
    XCTAssertEqual(try parse("claude github/otp --expires 30d --otp").lifetime, 30 * 86400)
    for extra in ["--expires 31d", "--minutes 0", "--minutes 5", "--broker", "--fetch id", "--otp"] {
      XCTAssertThrowsError(try parse("claude github/otp --otp \(extra)"), extra)
    }
    let folder = Workspace(path: "/w", device: 1, inode: 1)
    let rule = try request.rule(workspace: folder, repoScope: nil, policy: "otp")
    XCTAssertNil(rule.url)
    XCTAssertEqual(try GrantFormat.decode(GrantFormat.encode(rule)), rule)
    for policy in ["", "touch", "https://a.example/"] {
      XCTAssertThrowsError(try request.rule(workspace: folder, repoScope: nil, policy: policy), policy)
    }
  }
}
