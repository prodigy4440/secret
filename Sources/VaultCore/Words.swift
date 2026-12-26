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
    /// What sets up a user, and changes how they approve.
    package static let enroll = "secret service enroll"
    /// What `service check` asks for.
    package static let check = "check that Touch ID works with isolated credentials"
    /// In prompts. The signature of its maker tells which agent asks, so the prompt marks it verified.
    package static func agent(_ client: Client) -> String { client.rawValue + " (verified)" }
    package static let agentVerified: Bool? = nil
    /// Before an entry opens without approval.
    package static let withoutChip = "This Mac has no security chip, so the key of your vault then stays"
  #else
    package static let computer = "computer"
    package static let approving = "Approving"
    package static let asksFirst = "asks every time"
    package static let olderVersion = "the previous version"
    #if os(Windows)
      package static let enroll = "secret service enroll USER as an administrator"
    #else
      package static let enroll = "sudo secret service enroll USER"
    #endif
    package static let check = "check that approving works with isolated credentials"
    /// Nothing proves which agent asks, so the prompt marks it unverified.
    package static func agent(_ client: Client) -> String { client.rawValue + " (unverified)" }
    package static let agentVerified: Bool? = false
    package static let withoutChip = "Without a security chip, the key of your vault then stays"
  #endif
}
