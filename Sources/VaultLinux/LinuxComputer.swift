import Foundation
import VaultCore

/// Asks Linux each time, also from the service's own account.
package struct LinuxComputer: Computer {
  /// Whether this service got its key from the computer's security chip.
  package let hasChip: Bool
  /// Few systems say whether the screen is locked, and none does over SSH.
  package let staysOpenIfUnknown = true
  /// Another service has to answer.
  package let takesLongToAsk = true
  package let usesTerminal = true
  package let securityKeys: Set = [SecurityKey.Kind.securityKey]
  /// Nil if the tools for it are not installed. They can come at any time.
  package var fingerReader: (any FingerReader)? {
    FingerprintReader.installed { isAtComputer($0) }
  }

  /// Only tests change how long the system may take to say who is there.
  package init(hasChip: Bool, seconds: TimeInterval = 0.5) {
    self.hasChip = hasChip
    bus = { try SystemBus(seconds: seconds) }
  }

  // Only tests replace these two.
  var bus: @Sendable () throws -> SystemBus
  var clock: @Sendable (clockid_t) -> Double = Service.seconds

  /// The first process of the caller's session decides, because every program in the terminal has it.
  package func terminal(of process: Int32) -> Terminal? {
    guard let own = Self.facts(process), let first = Self.facts(own.leader), own.device != 0,
      first.device == own.device, first.leader == own.leader
    else { return nil }
    return Terminal(leader: own.leader, started: first.started, device: own.device)
  }

  private static func facts(_ process: Int32) -> (leader: Int32, device: Int32, started: String)? {
    guard process > 0, let line = try? String(contentsOfFile: "/proc/\(process)/stat", encoding: .utf8) else {
      return nil
    }
    return facts(in: line)
  }

  /// See proc_pid_stat(5). The program's name comes first and can contain anything.
  static func facts(in line: String) -> (leader: Int32, device: Int32, started: String)? {
    guard let end = line.lastIndex(of: ")") else { return nil }
    // Starts with the third field.
    let fields = line[line.index(after: end)...].split(separator: " ")
    guard fields.count > 19, let leader = Int32(fields[3]), leader > 0, let device = Int32(fields[4]) else {
      return nil
    }
    return (leader, device, String(fields[19]))
  }

  /// The users who were away when that could last be asked.
  private final class Away: @unchecked Sendable {
    private let lock = NSLock()
    private var users: Set<UserID> = []
    func contains(_ uid: UserID) -> Bool { lock.withLock { users.contains(uid) } }
    func set(_ uid: UserID, _ isAway: Bool) {
      lock.withLock { _ = isAway ? users.insert(uid).inserted : users.remove(uid) != nil }
    }
  }
  private let away = Away()

  /// Another user can fill the bus with messages, so that no answer comes in time. Then somebody who was
  /// away still is, even if they have come back. Only the next answer that comes in time changes that, because
  /// otherwise a flood could undo the lock of a screen. For everybody else nobody can tell, which ends sessions and limits the time that a vault
  /// without a chip stays open.
  package func isPresent(_ uid: UserID) -> Bool? {
    guard let sessions = try? Presence.sessions(of: uid, bus()) else {
      return away.contains(uid) ? false : nil
    }
    let isPresent = Presence.isPresent(sessions, showsDesktop: { Presence.showsDesktop(uid) })
    away.set(uid, isPresent == false)
    return isPresent
  }

  /// Whether this user can reach what is built into the computer. Not knowing counts as no here, because the
  /// fingerprint reader approves whatever waits when it is touched.
  package func isAtComputer(_ uid: UserID) -> Bool { isPresent(uid) == true }

  package func secondsAsleep() -> Double {
    // The clock that stops during sleep comes first. Otherwise it can be ahead on a computer that never
    // slept.
    let awake = clock(CLOCK_MONOTONIC)
    return max(0, clock(CLOCK_BOOTTIME) - awake)
  }
}

extension Service {
  /// Keeps counting during sleep, and cannot be moved by changing the date.
  package static func clock() -> Double { seconds(CLOCK_BOOTTIME) }

  @Sendable static func seconds(_ clock: clockid_t) -> Double {
    var time = timespec()
    clock_gettime(clock, &time)
    return Double(time.tv_sec) + Double(time.tv_nsec) / 1e9
  }
}
