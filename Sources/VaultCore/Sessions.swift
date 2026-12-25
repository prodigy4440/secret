import Foundation

/// A terminal session, as the operating system reports it. Process numbers are used again, so the time
/// when its first process started belongs to it.
package struct Terminal: Hashable, Sendable {
  package let leader: Int32
  package let started: String
  package let device: Int32

  package init(leader: Int32, started: String, device: Int32) {
    self.leader = leader
    self.started = started
    self.device = device
  }
}

/// What the service has to know about the computer and its user.
package protocol Computer: Sendable {
  /// Nil for a process without a terminal, or that is gone.
  func terminal(of process: Int32) -> Terminal?
  /// Whether this user is logged in at the computer itself and the screen is not locked. Nil if that
  /// cannot be told.
  func isPresent(_ uid: UserID) -> Bool?
  /// Whether another program has to answer that. The service then asks before it takes its lock.
  var takesLongToAsk: Bool { get }
  /// How long the computer has slept since it started.
  func secondsAsleep() -> Double
  /// Whether a security chip can keep the keys.
  var hasChip: Bool { get }
  /// Whether a vault that a passphrase opened stays open for a while if nobody can tell whether its user is
  /// still there. Otherwise that locks it, like leaving.
  var staysOpenIfUnknown: Bool { get }
  /// Whether this system has Touch ID. Only a Mac does.
  var usesTouchID: Bool { get }
  /// Whether the requests of agents wait until the user decides about them on another connection. A terminal
  /// of an agent belongs to the agent, so on Linux that is `secret approve` in one of the user's own. On
  /// Windows, it is the service's separate screen.
  var usesTerminal: Bool { get }
  /// What can approve here in place of Touch ID. Empty on a Mac.
  var securityKeys: Set<SecurityKey.Kind> { get }
  /// Nil if there is none, and always on a Mac, where Touch ID signs instead.
  var fingerReader: (any FingerReader)? { get }
}

/// The fingerprint reader of a computer that signs nothing. So the service has to ask it, and no program of
/// the user can answer in its place.
package protocol FingerReader: Sendable {
  /// Whether this user, who is at the computer itself, touched it with one of their own fingers. Asks once,
  /// and ends early when `isWanted` says no.
  func recognises(_ uid: UserID, isWanted: @escaping @Sendable () -> Bool) async throws -> Bool
}

extension Computer {
  package var staysOpenIfUnknown: Bool { false }
  package var takesLongToAsk: Bool { false }
  // A system has to say so itself, because a key that only claims to be one would otherwise count.
  package var usesTouchID: Bool { false }
  package var usesTerminal: Bool { false }
  package var securityKeys: Set<SecurityKey.Kind> { [] }
  package var fingerReader: (any FingerReader)? { nil }

  var reader: (any FingerReader)? { usesTouchID ? nil : fingerReader }

  /// Whether a key of this kind can approve here. Nil is Touch ID.
  func signs(with kind: SecurityKey.Kind?) -> Bool {
    kind.map(securityKeys.contains) ?? usesTouchID
  }
}

/// Knows nothing, so nothing is ever covered by an earlier approval.
package struct UnknownComputer: Computer {
  package init() {}
  package func terminal(of process: Int32) -> Terminal? { nil }
  package func isPresent(_ uid: UserID) -> Bool? { nil }
  package func secondsAsleep() -> Double { 0 }
  package var hasChip: Bool { true }
}

/// Asks a computer that takes long, with one question about each user at a time, however many need it.
final class Presences: @unchecked Sendable {
  private final class User {
    let lock = NSLock()
    var asked = -TimeInterval.infinity
    var isPresent: Bool?
  }
  private let lock = NSLock()
  private var users: [UserID: User] = [:]

  /// The answer to a question that was asked after `time`.
  func isPresent(_ uid: UserID, after time: TimeInterval, _ computer: any Computer, now: () -> TimeInterval)
    -> Bool?
  {
    let user = lock.withLock { () -> User in
      let user = users[uid] ?? User()
      users[uid] = user
      return user
    }
    return user.lock.withLock {
      if user.asked <= time {
        user.asked = now()
        user.isPresent = computer.isPresent(uid)
      }
      return user.isPresent
    }
  }
}

/// Approvals that cover one credential in one terminal for a while. Kept in memory only.
struct Sessions {
  private struct Key: Hashable {
    let uid: UserID
    /// The entry's own number, so that another one with its name is not covered.
    let entry: String
    let terminal: Terminal
  }
  private struct Session {
    let revision: UUID
    let limits: Limits
    let deadline: TimeInterval
  }
  private var sessions: [Key: Session] = [:]

  var users: Set<UserID> { Set(sessions.keys.map(\.uid)) }

  mutating func allow(_ entry: Vault.Entry, in terminal: Terminal, uid: UserID, now: TimeInterval) {
    guard entry.limits.mode == .session, let minutes = entry.limits.minutes,
      Limits.minutes.contains(minutes), !production(entry.details.name)
    else { return }
    sessions[Key(uid: uid, entry: entry.id, terminal: terminal)] = Session(
      revision: entry.details.revision, limits: entry.limits, deadline: now + Double(minutes * 60))
  }

  func covers(_ entry: Vault.Entry, in terminal: Terminal, uid: UserID, now: TimeInterval) -> Bool {
    guard entry.limits.mode == .session,
      let session = sessions[Key(uid: uid, entry: entry.id, terminal: terminal)]
    else { return false }
    return session.revision == entry.details.revision && session.limits == entry.limits
      && now < session.deadline
  }

  mutating func end(uid: UserID) { sessions = sessions.filter { $0.key.uid != uid } }

  /// Drops those whose time is up or whose terminal is closed.
  mutating func clean(now: TimeInterval, _ computer: any Computer) {
    sessions = sessions.filter {
      now < $0.value.deadline && computer.terminal(of: $0.key.terminal.leader) == $0.key.terminal
    }
  }
}
