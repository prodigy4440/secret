import Foundation
import XCTest

@testable import VaultCore

/// Every system must read the same JSON the same way, because an agent's limits depend on it.
final class JSONTests: XCTestCase {
  /// The value as it arrives inside a message.
  private func parsed(_ text: String) throws -> Any {
    let list = try JSONSerialization.jsonObject(with: Data("[\(text)]".utf8)) as! [Any]
    return list[0]
  }

  func testOnlyWholeNumbersAndTextAreChoices() throws {
    for (text, expected): (String, Action.Value?) in [
      ("1", .number(1)), ("0", .number(0)), ("-1", .number(-1)), ("\"1\"", .text("1")),
      ("9223372036854775807", .number(.max)), ("-100000000000000001", .number(-100_000_000_000_000_001)),
      ("9223372036854775808", nil), ("18446744073709551615", nil), ("1e400", nil),
      ("true", nil), ("false", nil), ("null", nil), ("1.5", nil), ("1.0", nil), ("1e2", nil),
      ("[1]", nil), ("{}", nil),
    ] {
      // Some systems refuse to read a number this large at all.
      guard let json = try? parsed(text) else {
        XCTAssertNil(expected, text)
        continue
      }
      XCTAssertEqual(Action.Value(json), expected, text)
    }
  }

  /// Linux refuses negative numbers of 19 digits. They must never become another number.
  func testVeryLowNumbersAreExactOrRefused() throws {
    for number in [Int.min, -.max, -.max + 1, -9_000_000_000_000_000_001, -1_000_000_000_000_000_001] {
      let value = Action.Value(try parsed("\(number)"))
      XCTAssertTrue(value == nil || value == .number(number), "\(number)")
    }
  }

  func testRequestIDsKeepTheirType() throws {
    for (text, expected) in [
      ("1", "number 1"), ("0", "number 0"), ("-7", "number -7"), ("\"1\"", "text 1"),
      ("true", nil), ("false", nil), ("null", nil), ("[1]", nil),
    ] { XCTAssertEqual(Inbox.key(try parsed(text)), expected, text) }
    XCTAssertNil(Inbox.key(nil))
  }

  func testNumbersAreWrittenAsTheyWereRead() throws {
    let fields = try FieldList("a")
    for text in [
      "19.99", "0.1", "-1.1", "1", "0", "-3", "9007199254740993", "9223372036854775807", "true",
      "false",
    ] {
      let selected = fields.select(from: ["a": try parsed(text)]).fields
      XCTAssertEqual(try jsonText(selected), "{\"a\":\(text)}", text)
    }
  }
}
