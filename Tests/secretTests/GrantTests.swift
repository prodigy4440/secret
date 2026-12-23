import XCTest

@testable import VaultCore
@testable import VaultMac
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
  let project = Workspace(path: "/work/app", device: 42, inode: 7)
  let start = Date(timeIntervalSince1970: 1_800_000_000)
  var directory: URL!
  var file: AccessFile { AccessFile(directory: directory) }

  override func setUpWithError() throws {
    directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
  }
  override func tearDown() { try? FileManager.default.removeItem(at: directory) }

  func grant(
    kind: AccessRule.Kind = .fetch, url: String? = "https://example.invalid",
    fields: String? = "status", minutes: Int = 0, seconds: TimeInterval = 3600
  ) throws -> AccessRule {
    AccessRule(
      id: UUID(), agent: .codex, workspace: project, name: "app/dev/key", url: url,
      minutes: minutes, kind: kind, fields: try fields.map { try FieldList($0) },
      created: start, expires: start.addingTimeInterval(seconds))
  }

  func actionGrant(
    _ name: String = "restart", url: String? = nil, minutes: Int = 0, fields: String? = nil,
    seconds: TimeInterval = 3600, kind: AccessRule.Kind = .action
  ) throws -> AccessRule {
    let action = try Action(
      file: Data(#"{"name":"\#(name)","method":"POST","url":"https://a.example/x"}"#.utf8))
    return AccessRule(
      id: UUID(), agent: .codex, workspace: project, name: "app/dev/key", url: url ?? action.url,
      minutes: minutes, kind: kind, fields: try fields.map { try FieldList($0) }, action: action,
      created: start, expires: start.addingTimeInterval(seconds))
  }

  func testActionsSitBesideOneNormalGrant() throws {
    let normal = try grant()
    let restart = try actionGrant()
    let deploy = try actionGrant("deploy")
    for rule in [normal, restart, deploy] { try file.insert(rule) }
    XCTAssertEqual(Set(try file.matching(.codex, project, now: start)), [normal, restart, deploy])
    try file.insert(actionGrant())
    XCTAssertThrowsError(try file.matching(.codex, project, now: start))
  }

  func testActionLimits() throws {
    let day: TimeInterval = 86400
    XCTAssertNoThrow(try actionGrant(seconds: 30 * day).validateRule())
    for rule in [
      try actionGrant(seconds: 30 * day + 1), try actionGrant(minutes: 1),
      try actionGrant(fields: "id"), try actionGrant(url: "https://a.example/other"),
      try actionGrant(kind: .check), try grant(kind: .action, fields: nil),
    ] {
      XCTAssertThrowsError(try rule.validateRule())
    }
  }

  func testEditedActionIsRefused() throws {
    let rule = try actionGrant()
    try file.insert(rule)
    try edit(rule) { json in
      var inner = json["grant"] as! [String: Any]
      inner["action"] = (inner["action"] as! String).replacingOccurrences(of: "POST", with: "DELETE")
      json["grant"] = inner
    }
    XCTAssertThrowsError(try file.rules())
  }

  func testActionMustUseTheRegisteredHost() throws {
    let url = "https://api.example.com/restart"
    for registered in [
      "https://api.example.com/account", "https://API.example.com", "https://api.example.com:443/x",
    ] {
      XCTAssertNoThrow(try checkHost(of: url, matches: registered), registered)
    }
    for registered in [
      "https://example.com/", "https://api.example.com:8443/", "https://api.example.com.evil.test/",
      "touch", "",
    ] {
      XCTAssertThrowsError(try checkHost(of: url, matches: registered), registered)
    }
  }

  func edit(_ rule: AccessRule, _ change: (inout [String: Any]) -> Void) throws {
    let path = file.file(rule.id)
    var json = try JSONSerialization.jsonObject(with: Data(contentsOf: path)) as! [String: Any]
    change(&json)
    try JSONSerialization.data(withJSONObject: json).write(to: path)
  }

  func testRoundTrip() throws {
    let rule = try grant()
    try file.insert(rule)
    XCTAssertEqual(try file.rules(), [rule])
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
    for rule in [try grant(), try grant(kind: .metadata, url: nil, fields: nil)] {
      try file.insert(rule)
      let data = try Data(contentsOf: file.file(rule.id))
      XCTAssertThrowsError(try JSONDecoder().decode(GrantV040.self, from: data))
    }
  }

  func testExpiryBoundaries() throws {
    let rule = try grant()
    XCTAssertFalse(rule.active(at: start.addingTimeInterval(-1)))
    XCTAssertTrue(rule.active(at: start))
    XCTAssertTrue(rule.active(at: start.addingTimeInterval(3599)))
    XCTAssertFalse(rule.active(at: start.addingTimeInterval(3600)))
  }

  func testMatchingSkipsExpiredGrants() throws {
    let rule = try grant()
    try file.insert(rule)
    XCTAssertEqual(try file.matching(.codex, project, now: start), [rule])
    XCTAssertEqual(try file.matching(.codex, project, now: start.addingTimeInterval(3600)), [])
    XCTAssertEqual(try file.rules(), [rule])
  }

  func testInconsistentGrantsRefused() throws {
    let day: TimeInterval = 86400
    for rule in [
      try grant(url: nil), try grant(fields: nil), try grant(kind: .check),
      try grant(kind: .metadata, fields: nil), try grant(kind: .metadata, url: nil),
      try grant(seconds: 0), try grant(seconds: 3599), try grant(seconds: 90 * day + 1),
      try grant(minutes: 16),
    ] {
      XCTAssertThrowsError(try file.insert(rule))
    }
    XCTAssertNoThrow(try file.insert(grant(minutes: 15, seconds: 90 * day)))
  }

  func testUnknownContentRefusedNamingTheFile() throws {
    let changes: [(inout [String: Any]) -> Void] = [
      { $0["version"] = 3 }, { $0["version"] = true }, { $0["extra"] = 1 },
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
      let rule = try grant()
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
