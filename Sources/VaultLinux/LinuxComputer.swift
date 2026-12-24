import Foundation
import VaultCore

/// Asks Linux each time, also from the service's own account.
package struct LinuxComputer: Computer {
  /// Whether this service got its key from the computer's security chip.
  package let hasChip: Bool
  /// Few systems say whether the screen is locked, and none does over SSH.
  package let staysOpenIfUnknown = true

  package init(hasChip: Bool) { self.hasChip = hasChip }

  // Only tests replace these two.
  var bus: @Sendable () throws -> SystemBus = { try SystemBus(seconds: 0.5) }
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

  package func isPresent(_ uid: UserID) -> Bool? {
    guard let sessions = try? Presence.sessions(of: uid, bus()) else { return nil }
    return Presence.isPresent(sessions)
  }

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
