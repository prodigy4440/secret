import Foundation

/// Where a login belongs: the page that a sign-in starts from, and the only places where its password may be
/// filled in. Visible without an approval, like the username.
package struct Sites: Codable, Equatable {
  package static let maximum = 5
  static let fields: Set = ["signIn", "start"]

  package let start: String
  /// Each ends in `/` and covers every page below it. Different realms of one server can share a host, so the
  /// path counts too.
  package let signIn: [String]

  /// Without a place to sign in, the page it starts from is the only one.
  package init(start: String, signIn: [String]) throws {
    self.start = Self.hasPath(start) ? start : start + "/"
    self.signIn = (signIn.isEmpty ? [start] : signIn).map { $0.hasSuffix("/") ? $0 : $0 + "/" }
    try check()
  }

  /// A page's address is compared as text, so only one spelling of each address is accepted.
  package func check() throws {
    guard (1...Self.maximum).contains(signIn.count), Set(signIn).count == signIn.count else {
      throw Failure("Use 1 to \(Self.maximum) different addresses to sign in at")
    }
    guard Self.hasPath(start), signIn.allSatisfy({ $0.hasSuffix("/") }) else {
      throw Failure("Each address needs a path, such as /")
    }
    for address in [start] + signIn { try Self.check(address) }
  }

  private static func hasPath(_ address: String) -> Bool {
    address.dropFirst("https://".count).contains("/")
  }

  private static func check(_ address: String) throws {
    let error = Failure(
      "Use an address such as https://example.com/login, in small letters up to the path, without a "
        + "username, a query, a fragment or % signs")
    guard address.utf8.count <= 256, address.utf8.allSatisfy({ $0 < 128 }),
      let parts = address.wholeMatch(
        of: #/https://([a-z0-9.\-]+)(?::([0-9]+))?(/[A-Za-z0-9._~!$&'()*+,;=:@/\-]*)/#),
      parts.1.split(separator: ".", omittingEmptySubsequences: false).allSatisfy({
        (1...63).contains($0.utf8.count) && !$0.hasPrefix("-") && !$0.hasSuffix("-")
      }),
      // Browsers leave out 443, and turn these parts of a path into another one.
      parts.2.map({ !$0.hasPrefix("0") && $0 != "443" && UInt16($0) != nil }) ?? true,
      !parts.3.contains("//"), !parts.3.split(separator: "/").contains(where: { $0 == "." || $0 == ".." })
    else { throw error }
  }

  package var text: String { "\(signIn.joined(separator: " and ")), starting from \(start)" }

  /// Options of `secret login edit`.
  package var options: String {
    (["--start '\(quoted(start))'"] + signIn.map { "--sign-in '\(quoted($0))'" }).joined(separator: " ")
  }

  private func quoted(_ address: String) -> String {
    address.replacingOccurrences(of: "'", with: #"'\''"#, options: .literal)
  }
}
