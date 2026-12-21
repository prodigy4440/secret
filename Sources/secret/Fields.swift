import Foundation

/// Response fields the user approved, written as dot paths into JSON objects.
struct FieldList: Hashable {
  static let maximumText = 256
  let paths: [String]

  init(_ text: String) throws {
    let paths = text.split(separator: ",", omittingEmptySubsequences: false).map(String.init)
    // The total is limited so the approval prompt can show every field.
    guard text.count <= 200, (1...20).contains(paths.count), Set(paths).count == paths.count,
      paths.allSatisfy({
        $0.wholeMatch(of: #/[A-Za-z0-9_-]{1,64}(\.[A-Za-z0-9_-]{1,64}){0,4}/#) != nil
      })
    else {
      throw Failure("Use 1–20 unique fields such as status,plan.name (200 characters in total)")
    }
    self.paths = paths
  }

  /// Returns approved text, numbers and booleans. Everything else is only named as unavailable.
  func select(from json: Any) -> (fields: [String: Any], unavailable: [String]) {
    var fields = [String: Any]()
    var unavailable = [String]()
    for path in paths {
      var value: Any? = json
      for key in path.split(separator: ".") { value = (value as? [String: Any])?[String(key)] }
      if let text = value as? String, text.count <= Self.maximumText,
        !text.unicodeScalars.contains(where: Self.unsafe.contains)
      {
        fields[path] = text
      } else if let number = value as? NSNumber {
        fields[path] = number
      } else {
        unavailable.append(path)
      }
    }
    return (fields, unavailable)
  }

  private static let unsafe = CharacterSet.controlCharacters.union(.newlines)
}

extension FieldList: Codable {
  init(from decoder: Decoder) throws {
    try self.init([String](from: decoder).joined(separator: ","))
  }
  func encode(to encoder: Encoder) throws { try paths.encode(to: encoder) }
}
