import VaultCore

/// A computer whose user can come and go. A Mac, unless a test says otherwise.
package final class PretendComputer: Computer, @unchecked Sendable {
  package var terminals: [Int32: Terminal] = [:]
  /// Who sits in front of an unlocked screen, or nil if nobody can tell.
  package var present: Set<UserID>? = [501, 502]
  package var slept = 0.0
  package var hasChip = true
  package var staysOpenIfUnknown = false
  package var takesLongToAsk = false
  /// Runs before each answer about a user.
  package var whenAsked: (UserID) -> Void = { _ in }
  package var usesTouchID = true
  package var usesTerminal = false
  package var securityKeys: Set<SecurityKey.Kind> = []
  package var fingerReader: (any FingerReader)?

  package init() {}

  package func terminal(of process: Int32) -> Terminal? { terminals[process] }
  package func isPresent(_ uid: UserID) -> Bool? {
    whenAsked(uid)
    return present.map { $0.contains(uid) }
  }
  package func secondsAsleep() -> Double { slept }
}
