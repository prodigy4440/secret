import XCTest

@testable import VaultCore
@testable import VaultMac
import VaultTesting
@testable import secret

/// Copy of the v0.4.0 grant decoder, to prove older binaries refuse newer grants.
private struct GrantV040: Codable {
  let id: UUID
  let agent: Client
  let workspace: Workspace
  let name: String
  let url: String?
  let minutes: Int
}

final class GrantTests: XCTestCase {
  let samples = Samples()
  var project: Workspace { samples.project }
  var start: Date { samples.start }
  var directory: URL!
  var file: AccessFile { AccessFile(directory: directory) }

  override func setUpWithError() throws {
    directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
  }
  override func tearDown() { try? FileManager.default.removeItem(at: directory) }

  func testActionsSitBesideOneNormalGrant() throws {
    let normal = try samples.grant()
    let restart = try samples.actionGrant()
    let deploy = try samples.actionGrant("deploy")
    for rule in [normal, restart, deploy] { try file.insert(rule) }
    XCTAssertEqual(Set(try file.matching(.codex, project, now: start)), [normal, restart, deploy])
    try file.insert(samples.actionGrant())
    XCTAssertThrowsError(try file.matching(.codex, project, now: start))
  }

  func testWhichUnreadableFilesCouldAllowAccess() {
    for (text, expected) in [
      ("junk", false), ("", false), ("[]", false), (#"{"version":2,"grant":{"name":"a""#, false),
      (#"{"version":3,"grant":{"name":"a"}}"#, true), (#"{"version":3,"grant":{"name":"b"}}"#, false),
      (#"{"name":"a","new":1}"#, true), (#"{"name":"b"}"#, false), (#"{"version":3,"names":["b"]}"#, true),
    ] { XCTAssertEqual(GrantFormat.couldAllow("a", Data(text.utf8)), expected, text) }
  }

  func testTheCommandThatAllowsTheSameAgain() throws {
    func command(_ kind: AccessRule.Kind, minutes: Int = 0, hours: Double = 24, fields: String? = nil) throws
      -> String?
    {
      AccessRule(
        id: UUID(), agent: .codex, workspace: project, name: "app/key",
        url: kind == .metadata || kind == .otp ? nil : "https://a.example/me", minutes: minutes, kind: kind,
        fields: try fields.map { try FieldList($0) }, created: Date(timeIntervalSinceNow: -60),
        expires: Date(timeIntervalSinceNow: hours * 3600 - 60)
      ).command
    }
    for (found, expected) in [
      (try command(.metadata), "--expires 1d"), (try command(.metadata, hours: 36), "--expires 36h"),
      (try command(.check, minutes: 5), "--broker --minutes 5 --expires 1d"),
      (try command(.fetch, fields: "a,b.c"), "--fetch a,b.c --expires 1d"),
      (try command(.action), "--action FILE --expires 1d"), (try command(.otp), "--otp --expires 1d"),
    ] {
      let words = try XCTUnwrap(found).split(separator: " ").map(String.init)
      XCTAssertEqual(words.joined(separator: " "), "secret access allow codex app/key " + expected)
      let options = Array(words.dropFirst(3)).filter { $0 != "--action" && $0 != "FILE" }
      XCTAssertNoThrow(try parseAllow(options))
    }
    XCTAssertNil(try command(.metadata, hours: 0), "already ended")
  }

  func testEditedActionIsRefused() throws {
    let rule = try samples.actionGrant()
    try file.insert(rule)
    try edit(rule) { json in
      var inner = json["grant"] as! [String: Any]
      inner["action"] = (inner["action"] as! String).replacingOccurrences(of: "POST", with: "DELETE")
      json["grant"] = inner
    }
    XCTAssertThrowsError(try file.rules())
  }

  func edit(_ rule: AccessRule, _ change: (inout [String: Any]) -> Void) throws {
    let path = file.file(rule.id)
    var json = try JSONSerialization.jsonObject(with: Data(contentsOf: path)) as! [String: Any]
    change(&json)
    try JSONSerialization.data(withJSONObject: json).write(to: path)
  }

  func testRoundTrip() throws {
    let rule = try samples.grant()
    try file.insert(rule)
    XCTAssertEqual(try file.rules(), [rule])
  }

  func testRepoScopeRoundTripsAndV2DecodesAsNil() throws {
    func withRepo(_ r: AccessRule, _ s: RepoScope) -> AccessRule {
      AccessRule(
        id: r.id, agent: r.agent, workspace: r.workspace, name: r.name, url: r.url, minutes: r.minutes,
        kind: r.kind, fields: r.fields, action: r.action, created: r.created, expires: r.expires,
        repoScope: s)
    }
    let scope = RepoScope(path: "/repo/.git", device: 1, inode: 300)
    let scoped = withRepo(try samples.grant(), scope)
    let data = try GrantFormat.encode(scoped)
    XCTAssertTrue(
      String(decoding: data, as: UTF8.self).contains("\"version\":3"), String(decoding: data, as: UTF8.self))
    XCTAssertEqual(try GrantFormat.decode(data), scoped)
    XCTAssertEqual(try GrantFormat.decode(data).repoScope, scope)

    // An ordinary grant stays version 2 with no repoScope key, so an older version still reads it.
    let plain = try samples.grant()
    let plainData = try GrantFormat.encode(plain)
    let plainJson = String(decoding: plainData, as: UTF8.self)
    XCTAssertTrue(plainJson.contains("\"version\":2"), plainJson)
    XCTAssertFalse(plainJson.contains("repoScope"), plainJson)
    let decoded = try GrantFormat.decode(plainData)
    XCTAssertNil(decoded.repoScope)
    XCTAssertEqual(decoded, plain)
  }

  func testV040GrantStillWorksWithoutExpiry() throws {
    for (url, kind) in [(nil, AccessRule.Kind.metadata), ("https://example.invalid", .check)] {
      let old = GrantV040(
        id: UUID(), agent: .codex, workspace: project, name: "app/dev/\(kind)", url: url,
        minutes: 0)
      try JSONEncoder().encode(old).write(to: file.file(old.id))
      let rule = try XCTUnwrap(file.rules().first { $0.id == old.id })
      XCTAssertEqual(rule.kind, kind)
      XCTAssertNil(rule.expires)
      XCTAssertTrue(rule.active(at: .distantFuture))
    }
  }

  func testV040DecoderRefusesNewGrant() throws {
    for rule in [try samples.grant(), try samples.grant(kind: .metadata, url: nil, fields: nil)] {
      try file.insert(rule)
      let data = try Data(contentsOf: file.file(rule.id))
      XCTAssertThrowsError(try JSONDecoder().decode(GrantV040.self, from: data))
    }
  }

  func testRepoScopeMatchesSiblingWorktrees() throws {
    let repo = RepoScope(path: "/r/.git", device: 1, inode: 7)
    let base = try samples.grant()
    let scoped = AccessRule(
      id: base.id, agent: base.agent, workspace: base.workspace, name: base.name, url: base.url,
      minutes: base.minutes, kind: base.kind, fields: base.fields, action: base.action,
      created: base.created, expires: base.expires, repoScope: repo)
    try file.insert(scoped)
    let sibling = Workspace(path: "/work/sibling", device: 9, inode: 9)
    // A sibling worktree of the same repository matches.
    XCTAssertEqual(try file.matching(.codex, sibling, repo: repo, now: start), [scoped])
    // No repo resolved, or a different repo: no match (fail closed).
    XCTAssertEqual(try file.matching(.codex, sibling, repo: nil, now: start), [])
    XCTAssertEqual(
      try file.matching(.codex, sibling, repo: RepoScope(path: "/x/.git", device: 1, inode: 1), now: start),
      [])
    // The grant's own directory still matches even without a resolved repo.
    XCTAssertEqual(try file.matching(.codex, base.workspace, repo: nil, now: start), [scoped])
  }

  func testMatchingSkipsExpiredGrants() throws {
    let rule = try samples.grant()
    try file.insert(rule)
    XCTAssertEqual(try file.matching(.codex, project, now: start), [rule])
    XCTAssertEqual(try file.matching(.codex, project, now: start.addingTimeInterval(3600)), [])
    XCTAssertEqual(try file.rules(), [rule])
  }

  func testInconsistentGrantsRefused() throws {
    let day: TimeInterval = 86400
    for rule in [
      try samples.grant(url: nil), try samples.grant(fields: nil), try samples.grant(kind: .check),
      try samples.grant(kind: .metadata, fields: nil), try samples.grant(kind: .metadata, url: nil),
      try samples.grant(seconds: 0), try samples.grant(seconds: 3599),
      try samples.grant(seconds: 90 * day + 1),
      try samples.grant(minutes: 16),
    ] {
      XCTAssertThrowsError(try file.insert(rule))
    }
    XCTAssertNoThrow(try file.insert(samples.grant(minutes: 15, seconds: 90 * day)))
  }

  func testUnknownContentRefusedNamingTheFile() throws {
    let changes: [(inout [String: Any]) -> Void] = [
      { $0["version"] = 4 }, { $0["version"] = true }, { $0["extra"] = 1 },
      { json in
        var inner = json["grant"] as! [String: Any]
        inner["limit"] = 1
        json["grant"] = inner
      },
      { json in
        var inner = json["grant"] as! [String: Any]
        inner["kind"] = "everything"
        json["grant"] = inner
      },
      { json in
        var inner = json["grant"] as! [String: Any]
        inner["expires"] = nil
        json["grant"] = inner
      },
      { json in
        var inner = json["grant"] as! [String: Any]
        inner["expires"] = nil
        inner["created"] = nil
        json["grant"] = inner
      },
    ]
    for change in changes {
      let rule = try samples.grant()
      try file.insert(rule)
      try edit(rule, change)
      XCTAssertThrowsError(try file.rules()) {
        XCTAssertTrue("\($0)".contains(rule.id.uuidString), "\($0)")
      }
      try FileManager.default.removeItem(at: file.file(rule.id))
    }
    let id = UUID()
    try Data("{".utf8).write(to: file.file(id))
    XCTAssertThrowsError(try file.matching(.codex, project)) {
      XCTAssertTrue("\($0)".contains(id.uuidString), "\($0)")
      XCTAssertTrue($0 is Denied)
    }
  }
}
