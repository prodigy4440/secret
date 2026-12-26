import Foundation
import XCTest

@testable import VaultCore
import VaultTesting

final class GrantRuleTests: XCTestCase {
  let samples = Samples()
  var start: Date { samples.start }

  func testActionLimits() throws {
    let day: TimeInterval = 86400
    XCTAssertNoThrow(try samples.actionGrant(seconds: 30 * day).validateRule())
    for rule in [
      try samples.actionGrant(seconds: 30 * day + 1), try samples.actionGrant(minutes: 1),
      try samples.actionGrant(fields: "id"), try samples.actionGrant(url: "https://a.example/other"),
      try samples.actionGrant(kind: .check), try samples.grant(kind: .action, fields: nil),
    ] {
      XCTAssertThrowsError(try rule.validateRule())
    }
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

  func testPromptsCarryTheAgentLabel() throws {
    let rule = try samples.grant()
    let label = Words.agent(rule.agent)
    for text in [rule.approval, rule.usePrompt, rule.codePrompt, rule.actPrompt(""), rule.reviewText] {
      XCTAssertTrue(text.contains(label), text)
    }
  }

  func testExpiryBoundaries() throws {
    let rule = try samples.grant()
    XCTAssertFalse(rule.active(at: start.addingTimeInterval(-1)))
    XCTAssertTrue(rule.active(at: start))
    XCTAssertTrue(rule.active(at: start.addingTimeInterval(3599)))
    XCTAssertFalse(rule.active(at: start.addingTimeInterval(3600)))
  }
}
