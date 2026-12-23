import Foundation
import XCTest

@testable import VaultCore

/// What counts as a safe address, credential and reply, and what is known after a change.
final class ReplyTests: XCTestCase {
  func testTokenRefusedInAnySpelling() {
    for body in [
      #"{"x":"ab/cd"}"#, #"{"x":"ab\/cd"}"#, #"{"x":"Bearer \u0061b\/cd!"}"#,
      #"{"ab\/cd":1}"#, #"{"x":[1,{"y":["ab\/cd"]}]}"#,
    ] {
      XCTAssertThrowsError(try rejectToken("ab/cd", body: Data(body.utf8)), body)
    }
    XCTAssertThrowsError(try rejectToken("12345", body: Data(#"{"x":12345}"#.utf8)))
  }

  func testOverflowingNumbersRefusedWithoutCrashing() {
    for number in ["-1e400", "1e400"] {
      XCTAssertThrowsError(try rejectToken("token", body: Data(#"{"x":\#(number)}"#.utf8)))
    }
  }

  func testSafeResponseIsDecoded() throws {
    let json = try rejectToken("ab/cd", body: Data(#"{"x":"ab-cd"}"#.utf8))
    XCTAssertEqual(json as? [String: String], ["x": "ab-cd"])
  }

  func testProduction() {
    XCTAssertTrue(production("Prod/token"))
    XCTAssertTrue(production("app/PRODUCTION/key"))
    XCTAssertFalse(production("products/dev"))
  }

  func testBrokerEndpoint() throws {
    XCTAssertEqual(try endpoint("https://example.org/api").host, "example.org")
    for value in [
      "http://example.org", "https://user@example.org", "https://example.org/?token=1",
      "https://example.org/#x", "touch",
    ] {
      XCTAssertThrowsError(try endpoint(value))
    }
  }

  func testBearerValidationBeforeUpdatingBroker() {
    XCTAssertNoThrow(try validateBearer("test-value.1=="))
    for input in ["", "invalid value", "value\nheader"] {
      XCTAssertThrowsError(try validateBearer(input))
    }
  }

  func classify(_ status: Int?, _ body: String? = nil, _ failure: SendFailure? = nil, started: Bool = true)
    -> String
  {
    let outcome = Outcome.classify(
      status: status, body: body.map { Data($0.utf8) }, failure: failure, started: started,
      token: "ab/cd")
    switch outcome {
    case .succeeded(let status, let reply):
      switch reply {
      case .json(let json): return "succeeded \(status) \((try? jsonText(json)) ?? "?")"
      case .empty: return "succeeded \(status) empty"
      case .withheld: return "succeeded \(status) withheld"
      }
    case .rejected(let status): return "rejected \(status)"
    case .unknown(let status): return "unknown \(status.map(String.init) ?? "-")"
    case .notSent: return "notSent"
    }
  }

  func testWhatIsKnownAfterAChange() {
    XCTAssertEqual(classify(201, #"{"id":1}"#), #"succeeded 201 {"id":1}"#)
    XCTAssertEqual(classify(204, ""), "succeeded 204 empty")
    for body in ["<html>", #"{"x":"ab\/cd"}"#, #"{"x":-1e400}"#] {
      XCTAssertEqual(classify(200, body), "succeeded 200 withheld", body)
    }
    XCTAssertEqual(classify(200, nil, .other), "succeeded 200 withheld")
    XCTAssertEqual(classify(200, "{}", .other), "succeeded 200 withheld")
    for status in [400, 404, 429] { XCTAssertEqual(classify(status, "{}"), "rejected \(status)") }
    for status in [302, 408, 500, 504] { XCTAssertEqual(classify(status, "{}"), "unknown \(status)") }
    XCTAssertEqual(classify(nil, nil, .connecting, started: false), "notSent")
    XCTAssertEqual(classify(nil, nil, .connecting, started: true), "unknown -")
    XCTAssertEqual(classify(nil, nil, .other, started: false), "unknown -")
    XCTAssertEqual(classify(nil), "unknown -")
  }
}
