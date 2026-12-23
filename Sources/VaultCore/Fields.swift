import Foundation

/// Response fields the user approved, written as dot paths into JSON objects.
package struct FieldList: Hashable {
  static let maximumText = 256
  let paths: [String]

  package init(_ text: String) throws {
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
  package func select(from json: Any) -> (fields: [String: Any], unavailable: [String]) {
    var fields = [String: Any]()
    var unavailable = [String]()
    for path in paths {
      var value: Any? = json
      for key in path.split(separator: ".") { value = (value as? [String: Any])?[String(key)] }
      // Count scalars: one visible character can carry unlimited combining marks.
      if let text = value as? String, text.unicodeScalars.count <= Self.maximumText,
        !hasHiddenText(text)
      {
        fields[path] = text
      } else if let number = value as? NSNumber {
        fields[path] = readable(number)
      } else {
        unavailable.append(path)
      }
    }
    return (fields, unavailable)
  }

}

/// Line breaks, control characters and invisible characters can disguise what a person reads.
package func hasHiddenText(_ text: String) -> Bool {
  let unsafe = CharacterSet.controlCharacters.union(.newlines)
  return text.unicodeScalars.contains {
    unsafe.contains($0) || $0.properties.isDefaultIgnorableCodePoint
  }
}

/// JSONSerialization prints 19.99 as 19.989999999999998. Agents and services
/// read that text directly.
func readable(_ number: NSNumber) -> NSNumber {
  // Already exact. Its doubleValue is not, so converting twice would change it.
  if number is NSDecimalNumber { return number }
  guard CFGetTypeID(number) != CFBooleanGetTypeID(), CFNumberIsFloatType(number) else {
    return number
  }
  let decimal = NSDecimalNumber(
    string: "\(number.doubleValue)", locale: Locale(identifier: "en_US_POSIX"))
  // Very large or small values do not fit a decimal, so keep the original.
  // Compare as text because NSDecimalNumber.doubleValue is not exact.
  return Double(decimal.stringValue) == number.doubleValue ? decimal : number
}

extension FieldList: Codable {
  package init(from decoder: Decoder) throws {
    try self.init([String](from: decoder).joined(separator: ","))
  }
  package func encode(to encoder: Encoder) throws { try paths.encode(to: encoder) }
}
