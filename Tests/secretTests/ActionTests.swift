import XCTest

@testable import VaultCore
@testable import VaultMac
@testable import secret

final class ActionTests: XCTestCase {
  static let example = #"""
    {"name":"restart-staging","method":"POST","url":"https://api.example.com/restart",
     "body":{"service":"{{service}}","count":"{{count}}","environment":"staging","list":["{{service}}",{"price":19.99}]},
     "choices":{"service":["web","api"],"count":[1,2]},"return":["id","status"]}
    """#

  func action(_ text: String = example) throws -> Action { try Action(file: Data(text.utf8)) }

  /// The example with one top-level key replaced, or removed when the value is nil.
  func changed(_ key: String, _ value: Any?) throws -> Data {
    var json =
      try JSONSerialization.jsonObject(with: Data(Self.example.utf8)) as! [String: Any]
    json[key] = value
    return try JSONSerialization.data(withJSONObject: json)
  }

  func testChosenValuesFillTheBody() throws {
    let request = try action().choose(["service": "web", "count": 2])
    XCTAssertEqual(request.summary, "count=2, service=web")
    XCTAssertEqual(
      request.body.map { String(decoding: $0, as: UTF8.self) },
      #"{"count":2,"environment":"staging","list":["web",{"price":19.99}],"service":"web"}"#)
  }

  func testDefinition() throws {
    let action = try action()
    XCTAssertEqual(action.name, "restart-staging")
    XCTAssertEqual(action.method, "POST")
    XCTAssertEqual(action.url, "https://api.example.com/restart")
    XCTAssertEqual(action.fields?.paths, ["id", "status"])
  }

  func testMinimalActionHasNoBodyOrFields() throws {
    let action = try action(#"{"name":"go","method":"PUT","url":"https://a.example/x"}"#)
    XCTAssertNil(action.fields)
    let request = try action.choose([:])
    XCTAssertNil(request.body)
    XCTAssertEqual(request.summary, "")
    XCTAssertThrowsError(try action.choose(["service": "web"]))
  }

  func testChoicesMatchByTypeAndContent() throws {
    let action = try action()
    for input: [String: Any] in [
      [:], ["service": "web"], ["service": "web", "count": 1, "extra": 1],
      ["service": "database", "count": 1], ["service": "WEB", "count": 1],
      ["service": "web", "count": "1"], ["service": "web", "count": true],
      ["service": "web", "count": 1.5], ["service": "web", "count": 3],
      ["service": ["web"], "count": 1], ["service": NSNull(), "count": 1],
    ] {
      XCTAssertThrowsError(try action.choose(input), "\(input)")
    }
  }

  func testLookAlikeCharactersAreNotListedChoices() throws {
    let action = try action(
      #"{"name":"a","method":"POST","url":"https://a.example/","body":{"v":"{{K}}"},"#
        + #""choices":{"K":["K1",";","`"]}}"#)
    XCTAssertNoThrow(try action.choose(["K": "K1"]))
    // Swift treats each of these as equal to a listed text, but its bytes differ.
    for value in ["\u{212A}1", "\u{37E}", "\u{1FEF}"] {
      XCTAssertThrowsError(try action.choose(["K": value]), value)
    }
    XCTAssertThrowsError(try action.choose(["\u{212A}": "K1"]))
  }

  func testDifferentChoicesNeverLookTheSame() throws {
    let action = try action(
      #"{"name":"a","method":"POST","url":"https://a.example/","body":{"a":"{{a}}","b":"{{b}}"},"#
        + #""choices":{"a":["x","x, b=y","say \"hi\"","Live check","web: POST other.example"],"b":["y, b=y","y"]}}"#
    )
    let first = try action.choose(["a": "x", "b": "y, b=y"]).summary
    let second = try action.choose(["a": "x, b=y", "b": "y"]).summary
    XCTAssertEqual(first, #"a=x, b="y, b=y""#)
    XCTAssertEqual(second, #"a="x, b=y", b=y"#)
    XCTAssertEqual(try action.choose(["a": "say \"hi\"", "b": "y"]).summary, #"a="say \"hi\"", b=y"#)
    XCTAssertEqual(
      try action.choose(["a": "web: POST other.example", "b": "y"]).summary,
      #"a="web: POST other.example", b=y"#)
    XCTAssertEqual(try action.choose(["a": "Live check", "b": "y"]).summary, #"a="Live check", b=y"#)
  }

  func testInvalidDefinitions() throws {
    let long = String(repeating: "a", count: 65)
    let cases: [(String, Any?)] = [
      ("name", nil), ("name", "Has Space"), ("name", "-a"), ("name", long), ("name", 1),
      ("method", nil), ("method", "DELETE"), ("method", "GET"), ("method", "post"),
      ("url", nil), ("url", "http://api.example.com/x"), ("url", "https://api.example.com/x?a=1"),
      ("url", "https://api.example.com/{{service}}"), ("retrun", ["id"]),
      ("body", nil), ("body", "text"), ("body", ["{{service}}", "{{count}}"]),
      ("body", ["a": "{{service}}"]),
      ("body", ["a": "{{service}}", "b": "{{count}}", "c": "{{other}}"]),
      ("body", ["a": "{{service}}", "b": "{{count}}", "c": "x-{{service}}"]),
      ("body", ["a": "{{service}}", "b": "{{count}}", "{{service}}": 1]),
      ("choices", nil), ("choices", ["service": ["web"]]), ("choices", ["web"]),
      ("choices", ["service": ["web"], "count": [Any]()]),
      ("choices", ["service": ["web"], "count": [1, 1]]),
      ("choices", ["service": ["web"], "count": [1, "1"]]),
      ("choices", ["service": ["web"], "count": [true]]),
      ("choices", ["service": ["web"], "count": [1.5]]),
      ("choices", ["service": ["web"], "count": Array(1...21)]),
      ("choices", ["service": [long], "count": [1]]), ("choices", ["service": [""], "count": [1]]),
      ("choices", ["service": ["a\nb"], "count": [1]]),
      ("choices", ["service": ["é"], "count": [1]]),
      ("return", "id"), ("return", ["a b"]), ("return", [1]),
    ]
    for (key, value) in cases {
      XCTAssertThrowsError(try Action(file: changed(key, value)), "\(key) \(value ?? "missing")")
    }
    for text in ["", "[]", "{", #"{"name":"a"}"#] { XCTAssertThrowsError(try action(text), text) }
  }

  func testHiddenTextCannotDisguiseTheReview() throws {
    let hidden = ["\u{202E}", "\u{200B}", "\u{E0041}", "\u{2028}", "\n", "\u{1B}"]
    for text in hidden {
      for body in [["note": "a\(text)b"], ["a\(text)b": "note"]] {
        let data = try JSONSerialization.data(withJSONObject: [
          "name": "go", "method": "POST", "url": "https://a.example/x", "body": body,
        ])
        XCTAssertThrowsError(try Action(file: data), "\(body)".debugDescription)
      }
    }
    XCTAssertNoThrow(
      try action(#"{"name":"go","method":"POST","url":"https://a.example/x","body":{"n":"café"}}"#))
  }

  func testSizeLimits() throws {
    func definition(keys: Int, length: Int) -> String {
      let names = (0..<keys).map { "k\($0)" }
      let body = names.map { #""\#($0)":"{{\#($0)}}""# }.joined(separator: ",")
      let value = String(repeating: "a", count: length)
      let choices = names.map { #""\#($0)":["\#(value)"]"# }.joined(separator: ",")
      return #"{"name":"a","method":"POST","url":"https://a.example/","body":{\#(body)},"#
        + #""choices":{\#(choices)}}"#
    }
    // Five "k0=" labels and four separators take 23 characters.
    XCTAssertNoThrow(try action(definition(keys: 5, length: 35)))
    XCTAssertThrowsError(try action(definition(keys: 5, length: 36)))
    XCTAssertThrowsError(try action(definition(keys: 6, length: 1)))
    let padded = Self.example + String(repeating: " ", count: 16384 - Self.example.utf8.count)
    XCTAssertNoThrow(try action(padded))
    XCTAssertThrowsError(try action(padded + " "))
  }

  func testStoredCopyIsCheckedAgain() throws {
    let action = try action()
    let data = try JSONEncoder().encode([action])
    XCTAssertEqual(try JSONDecoder().decode([Action].self, from: data), [action])
    let edited = String(decoding: data, as: UTF8.self).replacingOccurrences(
      of: "POST", with: "DELETE")
    XCTAssertThrowsError(try JSONDecoder().decode([Action].self, from: Data(edited.utf8)))
  }

  func testReviewShowsEverything() throws {
    let text = try action().review
    for part in [
      "restart-staging", "POST", "https://api.example.com/restart", "\"environment\"", "staging",
      "19.99", "\"web\"", "\"api\"", "\"id\"", "\"status\"",
    ] {
      XCTAssertTrue(text.contains(part), "\(part) missing from: \(text)")
    }
  }
}
