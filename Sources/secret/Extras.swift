import Foundation
import VaultCore

func parseEnv(_ text: String, prefix: String) throws -> [(String, String)] {
  try validate(prefix)
  var seen = Set<String>()
  var rows = [(String, String)]()
  for (index, line) in text.components(separatedBy: .newlines).enumerated() {
    let s = line.trimmingCharacters(in: .whitespaces)
    if s.isEmpty || s.hasPrefix("#") { continue }
    let error = Failure("Invalid or duplicate .env entry at line \(index+1)")
    guard let m = s.wholeMatch(of: #/(?:export\s+)?([A-Za-z_][A-Za-z_0-9]*)\s*=\s*(.*)/#),
      seen.insert(m.1.lowercased()).inserted
    else { throw error }
    var value = String(m.2)
    if let quote = value.first, quote == "'" || quote == "\"" {
      guard value.count >= 2, value.last == quote else { throw error }
      value = String(value.dropFirst().dropLast())
      guard !value.contains(quote) else { throw error }
    } else if value.contains(where: { $0.isWhitespace }) {
      throw error
    }
    guard !value.contains("\0"), (1...8192).contains(value.utf8.count) else { throw error }
    rows.append(("\(prefix)/\(m.1)", value))
  }
  guard !rows.isEmpty else { throw Failure("No entries") }
  return rows
}

let commands =
  (hasLoginKeychain ? "browser move unprotect " : "") + (Platform.agentsWait ? "approve " : "")
  + "mcp access init add setup agents doctor exists validate version generate edit rotate set get copy pick info rename delete list search run import backup restore service vault lock notices review decoy otp login protect history broker completions help"
