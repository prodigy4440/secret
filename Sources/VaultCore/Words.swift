/// What the commands and the service say differently on each system. Everything else reads the same.
package enum Words {
  #if os(macOS)
    package static let computer = "Mac"
    /// The best way to approve, inside a sentence.
    package static let approver = "Touch ID"
    /// What proves such an approval to the service.
    package static let approvalKey = "Touch ID key"
    /// In the preview of a backup, for an entry that asks every time.
    package static let asksFirst = "Touch ID"
    /// What `service downgrade` returns to.
    package static let olderVersion = "v0.7.0"
  #else
    package static let computer = "computer"
    package static let asksFirst = "asks every time"
    package static let olderVersion = "the previous version"
    #if os(Windows)
      package static let approver = "Windows Hello"
      package static let approvalKey = "Windows Hello key"
    #else
      package static let approver = "a security key"
      package static let approvalKey = "security key"
    #endif
  #endif

  /// The same at the start of a sentence.
  package static var approverAtStart: String { approver.prefix(1).uppercased() + approver.dropFirst() }
}
