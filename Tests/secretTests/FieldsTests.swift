import XCTest

@testable import VaultCore
@testable import VaultMac
@testable import secret

final class FieldsTests: XCTestCase {
  func json(_ text: String) throws -> Any {
    try JSONSerialization.jsonObject(with: Data(text.utf8))
  }

  func testValidPaths() throws {
    XCTAssertEqual(try FieldList("status,plan.name").paths, ["status", "plan.name"])
    XCTAssertEqual(try FieldList("a.b.c.d.e").paths, ["a.b.c.d.e"])
    XCTAssertNoThrow(try FieldList(String(repeating: "a", count: 64)))
    let widest = [60, 60, 60, 17].enumerated().map {
      String(repeating: Character(UnicodeScalar(97 + UInt8($0.offset))), count: $0.element)
    }.joined(separator: ",")
    XCTAssertEqual(widest.count, 200)
    XCTAssertNoThrow(try FieldList(widest))
    XCTAssertThrowsError(try FieldList(widest + "x"))
  }

  func testInvalidPaths() {
    for text in [
      "", ",", "a,", "a,,b", "a,a", ".a", "a.", "a..b", "a b", "a[0]", "é", "a\nb",
      "a.b.c.d.e.f", String(repeating: "a", count: 65),
      (1...21).map { "f\($0)" }.joined(separator: ","),
    ] {
      XCTAssertThrowsError(try FieldList(text), text)
    }
  }

  func testSelectsNestedScalars() throws {
    let result = try FieldList("plan.name,count,ratio,active").select(
      from: json(#"{"plan":{"name":"pro","hidden":"x"},"count":1,"ratio":1.5,"active":true}"#))
    XCTAssertEqual(result.unavailable, [])
    XCTAssertEqual(Set(result.fields.keys), ["plan.name", "count", "ratio", "active"])
    let output = try JSONSerialization.data(withJSONObject: result.fields, options: .sortedKeys)
    XCTAssertEqual(
      String(decoding: output, as: UTF8.self),
      #"{"active":true,"count":1,"plan.name":"pro","ratio":1.5}"#)
  }

  func testUnavailableValues() throws {
    let long = String(repeating: "a", count: 257)
    let body =
      #"{"null":null,"list":["x"],"object":{"a":1},"long":"\#(long)","#
      + #""control":"a\u001b[2J","newline":"a\nb","text":"x"}"#
    let names = ["missing", "null", "list", "object", "long", "control", "newline", "text.deeper"]
    let result = try FieldList(names.joined(separator: ",")).select(from: json(body))
    XCTAssertTrue(result.fields.isEmpty)
    XCTAssertEqual(result.unavailable, names)
  }

  func testHiddenTextCannotPassTheLimit() throws {
    let accents = "a" + String(repeating: "\u{301}", count: 256)
    XCTAssertEqual(accents.count, 1)
    for text in [accents, "ok\u{E0101}", "ok\u{200B}", "ok\u{E0041}", "ok\u{3164}"] {
      XCTAssertEqual(try FieldList("x").select(from: ["x": text]).unavailable, ["x"])
    }
  }

  func testDecimalsPrintAsWritten() throws {
    let body = #"{"a":19.99,"b":0.1,"c":-1.1,"d":9007199254740993,"e":true,"f":1e300,"g":1e-200}"#
    let result = try FieldList("a,b,c,d,e,f,g").select(from: json(body))
    let output = String(
      decoding: try JSONSerialization.data(withJSONObject: result.fields, options: .sortedKeys),
      as: UTF8.self)
    XCTAssertTrue(
      output.hasPrefix(#"{"a":19.99,"b":0.1,"c":-1.1,"d":9007199254740993,"e":true,"#), output)
    let again = try json(output) as! [String: Any]
    XCTAssertEqual(again["f"] as? Double, 1e300)
    XCTAssertEqual(again["g"] as? Double, 1e-200)
  }

  func testLongestTextAndTopLevelArray() throws {
    let longest = String(repeating: "é", count: 256)
    let fields = try FieldList("x")
    XCTAssertEqual(fields.select(from: ["x": longest]).fields["x"] as? String, longest)
    XCTAssertEqual(fields.select(from: [["x": "y"]]).unavailable, ["x"])
  }
}
