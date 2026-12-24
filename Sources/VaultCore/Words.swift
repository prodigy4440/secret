/// What the commands say differently on each system. Everything else reads the same. Words about a certain
/// way to approve are not here, because they depend on what the user has set up.
package enum Words {
  #if os(macOS)
    package static let computer = "Mac"
    /// At the start of a sentence about whether it works.
    package static let approving = "Touch ID"
    /// In the preview of a backup, for an entry that asks every time.
    package static let asksFirst = "Touch ID"
    /// What `service downgrade` returns to.
    package static let olderVersion = "v0.7.0"
  #else
    package static let computer = "computer"
    package static let approving = "Approving"
    package static let asksFirst = "asks every time"
    package static let olderVersion = "the previous version"
  #endif
}
