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

/// One step in a tab of its own. Each is answered with one report.
package struct BrowserTask: Codable, Equatable {
  package enum Step: Codable, Equatable {
    /// `keeps` if the tab has to stay for the next step.
    case open(Sites, keeps: Bool)
    case fill(BrowserFill)
    case close
  }
  /// The same for every step in one tab.
  package let id: UUID
  package let step: Step
}

/// What to fill in and send. Only on exactly this page, and only if its form still sends to `target`.
package struct BrowserFill: Codable, Equatable {
  package struct Value: Codable, Equatable {
    package let field: BrowserReport.Field
    package let text: String
  }
  package let address: String
  package let target: String
  package let values: [Value]
}

package enum BrowserReport: Codable, Equatable {
  package enum Problem: String, Codable {
    /// The user has not let the extension see these sites yet.
    case access
    /// A program could read what is on the page.
    case debugger
    /// Another page or form than the one that was approved.
    case changed
    /// The form would not send what is filled in the way that keeps it out of addresses.
    case unsafe
    /// The form does not take these values, so the browser would not send it.
    case invalid
    case closed, slow, failed
    // Only the service says these.
    case late, disconnected, removed, revoked
  }
  /// `newPassword` is where a password would be chosen, so nothing is filled in there.
  package enum Field: String, Codable { case username, password, code, newPassword }

  /// `forms` counts those with any of these fields, and `target` is where the only one sends them. A field is
  /// listed as often as it is there.
  case page(address: String, forms: Int, fields: [Field], target: String = "")
  /// `submitted` if something may have been sent to the site in this step.
  case problem(Problem, submitted: Bool = false)
  case closed
}

/// What an agent hears about a sign-in.
package struct SignInResult: Codable, Equatable {
  package enum Outcome: String, Codable {
    case signedIn = "signed_in"
    /// The site asked for nothing, so nobody knows which account it is.
    case alreadySignedIn = "already_signed_in"
    case rejected, refused, unknown
    /// Only between the service and `secret`, which then asks for the code.
    case needsCode = "needs_code"
  }
  package let outcome: Outcome
  /// Never has an address, only the name of a site.
  package let note: String

  init(_ outcome: Outcome, _ note: String) { (self.outcome, self.note) = (outcome, note) }

  /// For the history.
  package var audit: String {
    switch outcome {
    case .signedIn, .alreadySignedIn, .needsCode: return "success"
    case .rejected, .unknown: return outcome.rawValue
    case .refused: return "denied"
    }
  }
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
      // Some servers read `..;` as `..`.
      !page.split(separator: "/").contains(where: { [".", ".."].contains($0.prefix { $0 != ";" }) })
    else { return nil }
    return String(page)
  }

  /// The saved address that lets the password be filled in on this page.
  func signIn(for address: String) -> String? {
    guard let page = Self.page(address) else { return nil }
    return signIn.first { page.hasPrefix($0) || page + "/" == $0 }
  }

  /// Whether the password may be filled in on this page.
  package func allowsSignIn(at address: String) -> Bool { signIn(for: address) != nil }

  /// A saved address as a prompt shows it. Different realms of one server can share a host.
  static func short(_ address: String) -> String {
    let text = address.dropFirst("https://".count)
    return String(text.hasSuffix("/") ? text.dropLast() : text)
  }

  /// Every place that an approval for this page lets the values go to, the page itself first. If it asks only for a
  /// username, nobody knows yet which of the addresses asks for the password.
  func places(for page: SignInPage) -> [String] {
    var places = [signIn(for: page.address), signIn(for: page.target)].compactMap { $0 }
    if page.fields == [.username] { places += signIn }
    return places.enumerated().filter { places.firstIndex(of: $1) == $0 }.map { Self.short($1) }
  }

  /// Whether this page is on the site that a sign-in starts from.
  package func isStart(_ address: String) -> Bool {
    let origin = start.split(separator: "/", omittingEmptySubsequences: false).prefix(3).joined(
      separator: "/")
    return address == origin || ["/", "?", "#"].contains { address.hasPrefix(origin + $0) }
  }

  static func missing(_ login: String) -> String {
    "\(login) has no addresses. Add them with secret login edit \(login) --start HTTPS_URL"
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
