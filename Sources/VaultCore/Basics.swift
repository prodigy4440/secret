import Foundation

/// A user's number. The same type as `uid_t` on macOS, so stored files are the same everywhere.
package typealias UserID = UInt32

package let version = "0.8.4"

package struct Failure: Error, CustomStringConvertible {
  package let description: String
  package init(_ message: String) { description = message }
}

package struct Denied: Error, CustomStringConvertible {
  package let description: String
  package init(_ message: String) { description = message }
}

package func production(_ name: String) -> Bool {
  name.lowercased().split(separator: "/").contains { ["prod", "production"].contains($0) }
}

#if os(Windows)
  let pathSeparators = "/\\"
#else
  let pathSeparators = "/"
#endif

/// Whether a path means the same in every folder.
package func isFullPath(_ path: String) -> Bool {
  #if os(Windows)
    // On a drive or in a network folder. The other forms lead to devices.
    path.prefixMatch(of: #/[A-Za-z]:\\|\\\\[^\\?.]/#) != nil
  #else
    path.hasPrefix("/")
  #endif
}

package func validate(_ name: String) throws {
  guard name.wholeMatch(of: #/[a-zA-Z0-9_][a-zA-Z0-9_.-]*(/[a-zA-Z0-9_][a-zA-Z0-9_.-]*)*/#) != nil
  else { throw Failure("Expected a slash-separated name, e.g. github/token") }
}

/// What an entry's rule makes it.
package enum EntryKind: Equatable {
  /// The value may be released, with or without Touch ID.
  case password
  /// The value only goes to the address in the rule. Includes rules this version does not know.
  case brokerOnly
  /// An authenticator setup key. Only the codes made from it are released, and only by the service.
  case code

  package static let codeRule = "otp"

  package init(rule: String) {
    switch rule {
    case "", "touch": self = .password
    case Self.codeRule: self = .code
    default: self = .brokerOnly
    }
  }
}

package func checkRemovable(name: String, rule: String, native: Bool) throws {
  guard !native, !production(name), rule == "touch" else {
    throw Denied("Only explicit Touch ID protection on non-production login entries can be removed")
  }
}

extension String {
  /// `==` treats some different bytes, such as two forms of "é", as the same text.
  package func hasSameBytes(as other: String) -> Bool { utf8.elementsEqual(other.utf8) }
}

extension Failure {
  package static func differ(_ name: String) -> Failure {
    Failure(
      "The two copies of \(name) differ, so neither was changed. Look at both with "
        + "secret info \(name), then delete one: secret delete \(name) --yes --from keychain, or --from service"
    )
  }
}
