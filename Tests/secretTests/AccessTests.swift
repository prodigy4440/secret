import Foundation
import Security
import XCTest

@testable import VaultCore
@testable import VaultMac
@testable import secret

final class AccessTests: XCTestCase {
  let project = Workspace(path: "/work/app", device: 42, inode: 7)
  func rule(name: String = "app/dev/key", minutes: Int = 5) -> AccessRule {
    AccessRule(
      id: UUID(), agent: .codex, workspace: project, name: name, url: "https://example.invalid",
      minutes: minutes,
      created: Date(timeIntervalSinceNow: -60), expires: Date(timeIntervalSinceNow: 86400))
  }

  func testExpiryAndRotation() throws {
    let entry = rule()
    let start = ContinuousClock.now
    let modified = Date()
    var count = 0
    var sessions = Approvals()
    XCTAssertFalse(try sessions.confirm(entry, modified: modified, now: start) { count += 1 })
    XCTAssertTrue(
      try sessions.confirm(entry, modified: modified, now: start.advanced(by: .seconds(299))) { count += 1 })
    XCTAssertFalse(
      try sessions.confirm(entry, modified: modified, now: start.advanced(by: .seconds(300))) { count += 1 })
    XCTAssertFalse(
      try sessions.confirm(
        entry, modified: modified.addingTimeInterval(1), now: start.advanced(by: .seconds(301))
      ) { count += 1 })
    XCTAssertEqual(count, 3)
  }

  func testDeniedPromptAndLock() throws {
    let entry = rule()
    let modified = Date()
    var approvals = Approvals()
    XCTAssertThrowsError(try approvals.confirm(entry, modified: modified) { throw Denied("cancel") })
    XCTAssertFalse(try approvals.confirm(entry, modified: modified) {})
    approvals.clear()
    XCTAssertFalse(try approvals.confirm(entry, modified: modified) {})
    XCTAssertFalse(try approvals.confirm(entry, modified: nil) {})
  }

  func testNoProductionReuseOrInvalidDurations() throws {
    for value in [-1, 16, Int.max] { XCTAssertThrowsError(try rule(minutes: value).validateRule()) }
    XCTAssertThrowsError(try rule(name: "app/PROD/token").validateRule())
    let entry = rule(name: "app/production/key", minutes: 0)
    var approvals = Approvals()
    let modified = Date()
    for _ in 1...2 { XCTAssertFalse(try approvals.confirm(entry, modified: modified) {}) }
  }

  func testWorkspaceAndClientBoundary() throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: dir) }
    let file = AccessFile(directory: dir)
    let entry = rule()
    try file.insert(entry)
    XCTAssertEqual(try file.matching(.codex, project), [entry])
    XCTAssertTrue(try file.matching(.omp, project).isEmpty)
    XCTAssertTrue(try file.matching(.codex, Workspace(path: project.path, device: 42, inode: 8)).isEmpty)
    XCTAssertTrue(try file.matching(.codex, Workspace(path: "/work/moved", device: 42, inode: 7)).isEmpty)
    try file.insert(rule())
    XCTAssertThrowsError(try file.matching(.codex, project))
  }

  func testSigningRequirements() {
    for client in Client.allCases {
      var req: SecRequirement?
      XCTAssertEqual(SecRequirementCreateWithString(client.requirement as CFString, [], &req), errSecSuccess)
    }
    XCTAssertThrowsError(try Client.identify(1))
  }
}
