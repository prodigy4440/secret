import Foundation

/// A login is not stored as one thing. It is the isolated password `NAME/password`, which can have
/// a username, and the authenticator code `NAME/otp` if there is one. Each keeps its own approval.
package struct Login {
  /// `NAME/password` then fits the limit for isolated entries.
  package static let maximumName = Service.maximumName - "/password".utf8.count

  package let name: String
  package var password: String { name + "/password" }
  package var code: String { name + "/otp" }

  package init(name: String) { self.name = name }

  /// Fails to match anything but the name of a login's password.
  package init?(password entry: String) {
    guard entry.hasSuffix("/password") else { return nil }
    name = String(entry.dropLast("/password".count))
  }

  package static let needsService = Failure(
    "Logins need the isolated service. Run secret service install first")

  package static func check(name: String) throws {
    try validate(name)
    guard !["add", "delete", "edit", "list", "rename"].contains(name) else {
      throw Failure("Choose another name, because secret login \(name) is a command")
    }
    guard name.utf8.count <= maximumName else {
      throw Failure("Use up to \(maximumName) characters for the name of a login")
    }
  }

  package func parts(code hasCode: Bool) -> [String] { hasCode ? [password, code] : [password] }

  static func removing(_ entry: String) -> String {
    guard let login = Login(password: entry) else {
      return "To do that, first rename it to a name that ends in /password"
    }
    return "Use secret login edit \(login.name) --username \"\""
  }

  static func leaving(_ entry: String) -> String {
    "\(entry) has a username, which the login Keychain cannot hold. Remove it first. " + removing(entry)
  }

  static func removingSites(_ entry: String) -> String {
    guard let login = Login(password: entry) else {
      return "To do that, first rename it to a name that ends in /password"
    }
    return "Use secret login edit \(login.name) --start \"\""
  }

  static func leavingSites(_ entry: String) -> String {
    "\(entry) has addresses, which the login Keychain cannot hold. Remove them first. " + removingSites(entry)
  }
}
