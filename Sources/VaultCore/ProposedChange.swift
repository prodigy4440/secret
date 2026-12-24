import Foundation

/// What an administrator is about to confirm, as the service knows it. Whatever runs as the user could
/// have proposed something else than the user wanted, so the administrator's half shows `text` first.
package struct ProposedChange: Codable, Equatable {
  package enum Action: Codable, Equatable {
    /// Nil is Touch ID.
    case newKey(SecurityKey.Kind?)
    case newPassphrase, newVault, removeKey, removePassphrase, downgrade
    /// Whether the fingerprint reader can approve.
    case newFinger, removeFinger
  }
  package let action: Action
  /// Confirms exactly this change, and no other. It covers the action, and for a new key also its kind,
  /// the key and the credential's ID.
  package let code: String
  /// The kind of security key that will stop working, and left out if there is none. Never on a Mac.
  package var replaced: SecurityKey.Kind?

  /// Short enough to compare, and too long to find another key with the same one. Setup shows it to the
  /// user for the code that it got.
  package static func fingerprint(of code: String) -> String {
    let digits = Array(code.prefix(20))
    return stride(from: 0, to: digits.count, by: 4).map { String(digits[$0..<min($0 + 4, digits.count)]) }
      .joined(separator: " ")
  }

  /// What the administrator's half shows before it asks whether to go on.
  package var text: String {
    """
    \(summary)
    Fingerprint: \(Self.fingerprint(of: code))
    Continue only if setup showed you the same fingerprint.
    """
  }

  /// The same where one half does everything, so there is nothing to compare.
  package var summary: String {
    let what: String
    switch action {
    case .newKey(nil): what = "a new Touch ID key will approve requests"
    case .newKey(.securityKey?): what = "a new security key will approve requests"
    case .newKey(.windowsHello?): what = "Windows Hello will approve requests"
    case .newPassphrase: what = "a new passphrase will approve requests"
    case .newVault: what = "a new vault will be locked with a new passphrase"
    case .removeKey: what = "only the passphrase will approve requests"
    case .newFinger:
      what =
        "a finger on this computer's reader will approve requests. Whoever knows the login password can "
        + "add another finger"
    case .removeFinger: what = "the fingerprint reader will no longer approve requests"
    case .removePassphrase: what = "the passphrase will no longer approve requests"
    case .downgrade: what = "the credentials will be prepared for v0.7.0"
    }
    let ending = replaced.map { " \($0.earlier) from before will no longer work." } ?? ""
    return "After this, \(what).\(ending)"
  }
}
