#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
import Foundation

/// One profile of a browser that the user connected. Its extension proves with a key that it is the same one.
package struct Browser: Codable, Equatable {
  package static let maximum = 20
  static let fields: Set = ["created", "key", "name"]
  private static let purpose = Data("local.secret.browser.v1\n".utf8)

  package let name: String
  /// The public key, as 65 bytes.
  package let key: Data
  /// Whole milliseconds since 1970.
  package let created: Int

  package static func check(name: String) throws {
    guard name.wholeMatch(of: #/[A-Za-z0-9][A-Za-z0-9_\-]{0,29}/#) != nil else {
      throw Failure("Use a name of up to 30 letters, digits, - and _ for the browser")
    }
  }

  package static func check(key: Data) throws {
    guard (try? P256.Signing.PublicKey(x963Representation: key)) != nil else {
      throw Failure("The browser sent an unusable key")
    }
  }

  func check() throws {
    try Self.check(name: name)
    try Self.check(key: key)
  }

  /// What the extension signs, so that its key is good for nothing else.
  package static func statement(_ nonce: Data) -> Data { purpose + nonce }

  static func isSigned(_ signature: Data, nonce: Data, by key: Data) -> Bool {
    guard let key = try? P256.Signing.PublicKey(x963Representation: key),
      let signature = try? P256.Signing.ECDSASignature(rawRepresentation: signature)
    else { return false }
    return key.isValidSignature(signature, for: statement(nonce))
  }
}

/// The content of the file `browsers`.
struct Browsers: Codable, Equatable {
  static let fields: Set = ["browsers"]
  var browsers: [Browser] = []

  static func decode(_ content: Data) throws -> [Browser] {
    let all = try Record.decode(Browsers.self, from: content, fields: fields).browsers
    let json = try JSONSerialization.jsonObject(with: content) as? [String: Any]
    for row in json?["browsers"] as? [[String: Any]] ?? [] where !Set(row.keys).isSubset(of: Browser.fields) {
      throw NeedsNewerVersion()
    }
    guard all.count <= Browser.maximum, Set(all.map(\.name)).count == all.count,
      Set(all.map(\.key)).count == all.count, all.allSatisfy({ (try? $0.check()) != nil })
    else { throw Damaged() }
    return all
  }
}

package struct BrowserStatus: Codable, Equatable {
  package let name: String
  package let created: Int
  package let isConnected: Bool
}

/// What the helper of a browser says. It only passes on what the extension says, and never sees the vault.
package enum BrowserMessage: Codable, Equatable {
  /// `offers` if the user has just clicked the extension, to connect this profile.
  case hello(key: Data, offers: Bool)
  /// Signs the nonce that `hello` was answered with.
  case prove(Data)
  /// Answered with a task, or with `notYet` after a while.
  case wait
  case report(UUID, BrowserReport)
}

/// A page to open in a tab of its own.
package struct BrowserTask: Codable, Equatable {
  package let id: UUID
  package let sites: Sites
}

package enum BrowserReport: Codable, Equatable {
  package enum Problem: String, Codable {
    /// The user has not let the extension see these sites yet.
    case access
    /// A program could read what is on the page.
    case debugger
    case closed, slow, failed
  }
  package enum Field: String, Codable { case username, password, code }

  /// `forms` counts those with any of these fields.
  case page(address: String, forms: Int, fields: [Field])
  case problem(Problem)
}

/// What the user hears about a page. Never its address, because one can contain a token.
package struct PageFound: Codable, Equatable {
  package enum Place: String, Codable { case signIn, start, elsewhere }
  package let place: Place
  package let host: String
  package let forms: Int
  package let fields: [BrowserReport.Field]
}

extension Sites {
  /// Without the query and the fragment. Nil if two programs could read it differently.
  private static func page(_ address: String) -> String? {
    let page = address.prefix { $0 != "?" && $0 != "#" }
    guard page.utf8.count <= 2048, page.utf8.allSatisfy({ $0 > 32 && $0 < 127 }),
      !page.contains("%"), !page.contains("\\"), !page.dropFirst("https://".count).contains("//"),
      !page.split(separator: "/").contains(where: { $0 == "." || $0 == ".." })
    else { return nil }
    return String(page)
  }

  /// Whether the password may be filled in on this page.
  package func allowsSignIn(at address: String) -> Bool {
    guard let page = Self.page(address) else { return false }
    return signIn.contains { page.hasPrefix($0) || page + "/" == $0 }
  }

  /// Whether this page is on the site that a sign-in starts from.
  package func isStart(_ address: String) -> Bool {
    let origin = start.split(separator: "/", omittingEmptySubsequences: false).prefix(3).joined(
      separator: "/")
    return address == origin || ["/", "?", "#"].contains { address.hasPrefix(origin + $0) }
  }

  func place(of address: String) -> PageFound.Place {
    allowsSignIn(at: address) ? .signIn : isStart(address) ? .start : .elsewhere
  }

  static func host(of address: String) -> String {
    guard let host = URLComponents(string: address)?.host, host.utf8.count <= 253,
      host.wholeMatch(of: #/[A-Za-z0-9.\-]+/#) != nil
    else { return "a page without a usual address" }
    return host
  }
}
