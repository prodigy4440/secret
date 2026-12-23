import Foundation

/// One change the user defined. The agent may only pick from the listed choices.
package struct Action: Hashable {
  package static let maximumSize = 16384

  package enum Value: Hashable {
    case text(String)
    case number(Int)

    package init?(_ json: Any) {
      if let text = json as? String {
        self = .text(text)
      } else if let number = json as? NSNumber, !isBoolean(number),
        !isFraction(number), let value = Int(exactly: number)
      {
        self = .number(value)
      } else {
        return nil
      }
    }
    package var json: Any {
      switch self {
      case .text(let text): return text
      case .number(let number): return number
      }
    }
    var display: String { "\(json)" }
    /// Text for the prompt. Quotes keep a value from looking like other parts of it. Without `.literal`,
    /// a quotation mark with an accent would be another character.
    var shown: String {
      let text = display
      guard text.wholeMatch(of: #/[A-Za-z0-9_.\/@+-]+/#) == nil else { return text }
      let escaped = text.replacingOccurrences(of: "\\", with: "\\\\", options: .literal)
        .replacingOccurrences(of: "\"", with: "\\\"", options: .literal)
      return "\"\(escaped)\""
    }
  }

  package let name: String
  package let method: String
  package let url: String
  package let choices: [String: [Value]]
  package let fields: FieldList?
  /// The complete definition in one fixed form. This is what gets stored and reviewed.
  let definition: String

  package init(file: Data) throws {
    guard file.count <= Self.maximumSize else { throw Failure("Action files are limited to 16 KiB") }
    guard let json = try? JSONSerialization.jsonObject(with: file) as? [String: Any],
      JSONSerialization.isValidJSONObject(json)
    else { throw Failure("Expected an action written as a JSON object") }
    let known: Set = ["name", "method", "url", "body", "choices", "return"]
    if let key = json.keys.sorted().first(where: { !known.contains($0) }) {
      throw Failure("Unknown action setting \(key)")
    }
    guard let name = json["name"] as? String,
      name.wholeMatch(of: #/[a-z0-9][a-z0-9-]{0,63}/#) != nil
    else { throw Failure("Name the action with a-z, 0-9 and hyphens") }
    guard let method = json["method"] as? String, ["POST", "PUT", "PATCH"].contains(method) else {
      throw Failure("Use POST, PUT or PATCH")
    }
    guard let url = json["url"] as? String, !url.contains("{") else {
      throw Failure("Use a fixed HTTPS URL without choices")
    }
    _ = try endpoint(url)
    guard json["body"] == nil || json["body"] is [String: Any] else {
      throw Failure("The body must be a JSON object")
    }
    var gaps = Set<String>()
    try Self.findGaps(in: json["body"] ?? [:], &gaps)
    choices = try Self.parseChoices(json["choices"])
    guard gaps == Set(choices.keys) else {
      throw Failure("Every {{gap}} needs a list of choices, and every list must be used")
    }
    if let list = json["return"] {
      guard let paths = list as? [String] else { throw Failure("List the fields to return") }
      fields = paths.isEmpty ? nil : try FieldList(paths.joined(separator: ","))
    } else {
      fields = nil
    }
    self.name = name
    self.method = method
    self.url = url
    definition = String(decoding: try Self.write(json), as: UTF8.self)
  }

  /// Refuses anything that was not listed, then fills the gaps.
  package func choose(_ input: [String: Any]) throws -> (summary: String, body: Data?) {
    // Listed text is plain ASCII. Swift also calls some look-alike characters equal to it.
    func plain(_ text: String) -> Bool { text.utf8.allSatisfy { $0 < 128 } }
    guard Set(input.keys) == Set(choices.keys), input.keys.allSatisfy(plain) else {
      throw Denied("Choices do not match")
    }
    var chosen = [String: Value]()
    for (key, json) in input {
      guard let value = Value(json), plain(value.display), choices[key]?.contains(value) == true
      else { throw Denied("Choice is not listed") }
      chosen[key] = value
    }
    let summary = Self.describe(chosen)
    guard let body = try parsed()["body"] else { return (summary, nil) }
    return (summary, try Self.write(Self.fill(body, chosen)))
  }

  /// The complete definition, laid out for the approval window.
  package var review: String {
    guard let json = try? parsed(),
      let data = try? JSONSerialization.data(
        withJSONObject: Self.fill(json, [:]),
        options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
    else { return definition }
    return String(decoding: data, as: UTF8.self)
  }

  private func parsed() throws -> [String: Any] {
    guard
      let json = try JSONSerialization.jsonObject(with: Data(definition.utf8)) as? [String: Any]
    else { throw Failure("Invalid action") }
    return json
  }

  package static func describe(_ chosen: [String: Value]) -> String {
    chosen.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value.shown)" }
      .joined(separator: ", ")
  }

  private static func parseChoices(_ json: Any?) throws -> [String: [Value]] {
    guard let json else { return [:] }
    guard let lists = json as? [String: [Any]], lists.count <= 5 else {
      throw Failure("Use up to 5 lists of choices")
    }
    var choices = [String: [Value]]()
    for (key, list) in lists {
      let values = list.compactMap(Value.init)
      guard key.wholeMatch(of: #/[A-Za-z][A-Za-z0-9_]{0,31}/#) != nil,
        values.count == list.count, (1...20).contains(values.count),
        // Compare displayed text: 1 and "1" would look the same in the prompt.
        Set(values.map(\.display)).count == values.count,
        values.allSatisfy({ $0.display.wholeMatch(of: #/[\x20-\x7E]{1,64}/#) != nil })
      else {
        throw Failure("Choices for \(key) need 1–20 different whole numbers or short plain texts")
      }
      choices[key] = values
    }
    let longest = choices.compactMapValues { $0.max { $0.shown.count < $1.shown.count } }
    guard describe(longest).count <= 200 else {
      throw Failure("Shorten the choices to fit the approval prompt (200 characters in total)")
    }
    return choices
  }

  private static func gap(_ text: String) -> String? {
    text.wholeMatch(of: #/\{\{([A-Za-z][A-Za-z0-9_]{0,31})\}\}/#).map { String($0.1) }
  }

  private static func findGaps(in json: Any, _ gaps: inout Set<String>) throws {
    func plain(_ text: String) throws -> Bool {
      guard !hasHiddenText(text) else {
        throw Failure("Remove line breaks and invisible characters from the action")
      }
      return !text.contains("{{") && !text.contains("}}")
    }
    switch json {
    case let text as String:
      if let key = gap(text) {
        gaps.insert(key)
      } else if try !plain(text) {
        throw Failure("A {{gap}} must be the whole value")
      }
    case let list as [Any]: for item in list { try findGaps(in: item, &gaps) }
    case let object as [String: Any]:
      for (key, value) in object {
        guard try plain(key) else { throw Failure("A {{gap}} cannot be a key") }
        try findGaps(in: value, &gaps)
      }
    default: break
    }
  }

  /// Fills gaps and keeps decimals exactly as the user wrote them.
  private static func fill(_ json: Any, _ chosen: [String: Value]) -> Any {
    switch json {
    case let text as String: return gap(text).flatMap { chosen[$0]?.json } ?? text
    case let list as [Any]: return list.map { fill($0, chosen) }
    case let object as [String: Any]: return object.mapValues { fill($0, chosen) }
    case let number as NSNumber: return readable(number)
    default: return json
    }
  }

  private static func write(_ json: Any) throws -> Data {
    try JSONSerialization.data(
      withJSONObject: fill(json, [:]), options: [.sortedKeys, .withoutEscapingSlashes])
  }
}

extension Action.Value: Codable {
  package init(from decoder: Decoder) throws {
    let container = try decoder.singleValueContainer()
    if let number = try? container.decode(Int.self) {
      self = .number(number)
    } else {
      self = .text(try container.decode(String.self))
    }
  }
  package func encode(to encoder: Encoder) throws {
    var container = encoder.singleValueContainer()
    switch self {
    case .text(let text): try container.encode(text)
    case .number(let number): try container.encode(number)
    }
  }
}

// Stored as its definition, so loading a grant repeats every check above.
extension Action: Codable {
  package init(from decoder: Decoder) throws {
    try self.init(file: Data(decoder.singleValueContainer().decode(String.self).utf8))
  }
  package func encode(to encoder: Encoder) throws {
    var container = encoder.singleValueContainer()
    try container.encode(definition)
  }
}
