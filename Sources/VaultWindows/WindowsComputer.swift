import Foundation
import VaultCore
import WindowsCalls

extension Service {
  /// Keeps counting during sleep, and cannot be moved by changing the date.
  package static func clock() -> TimeInterval { TimeInterval(win_uptime()) / 1000 }
}

/// Asks Windows each time.
package final class WindowsComputer: Computer, @unchecked Sendable {
  private let keys: ChipKeys
  package let securityKeys: Set<SecurityKey.Kind>
  private let presence: @Sendable (UserID) -> Bool?
  private let lock = NSLock()
  /// Shells that were already the start of a session. Asked about one of these, the answer is itself and
  /// not the program that started it.
  private var shells: [Int32: Terminal] = [:]

  /// `presence` asks the small service that shows the screen, because this one may not look at sessions.
  /// Only the checks of the separate screen offer security keys.
  package init(
    keys: ChipKeys, securityKeys: Set<SecurityKey.Kind> = OfferedKeys.all,
    presence: @escaping @Sendable (UserID) -> Bool?
  ) {
    self.keys = keys
    self.securityKeys = securityKeys
    self.presence = presence
  }

  package var hasChip: Bool { keys.isAvailable }
  /// The host shows what an agent waits for on the separate screen. See `Questions.decide`.
  package let usesTerminal = true

  /// The shell that started this process. The service may not open other users' processes, so it cannot
  /// hold on to the shell. A number and a start time together are never used again, which is as good.
  package func terminal(of process: Int32) -> Terminal? {
    let all = Self.processes()
    return lock.withLock {
      shells = shells.filter { all[$0.key].map(Self.started) == $0.value.started }
      if let shell = shells[process] { return shell }
      guard let found = Self.shell(of: process, among: all) else { return nil }
      shells[found.leader] = found
      return found
    }
  }

  static func shell(of process: Int32, among all: [Int32: win_process]) -> Terminal? {
    guard process > 0, let own = all[process], let parent = Int32(exactly: own.parent),
      // Windows keeps the number of a parent that is gone, and may have given it to a newer process.
      parent > 0, let shell = all[parent], shell.started <= own.started, shell.session == own.session
    else { return nil }
    return Terminal(leader: parent, started: started(shell), device: Int32(bitPattern: shell.session))
  }

  private static func started(_ process: win_process) -> String { String(process.started) }

  static func processes() -> [Int32: win_process] {
    final class Found { var all: [Int32: win_process] = [:] }
    let found = Found()
    let error = win_processes(Unmanaged.passUnretained(found).toOpaque()) { context, process in
      guard let process = process?.pointee, let number = Int32(exactly: process.number) else { return }
      Unmanaged<Found>.fromOpaque(context!).takeUnretainedValue().all[number] = process
    }
    return error == 0 ? found.all : [:]
  }

  package func isPresent(_ uid: UserID) -> Bool? { presence(uid) }
  package var takesLongToAsk: Bool { true }

  package func secondsAsleep() -> Double {
    // The clock that stops during sleep comes first. Otherwise it could be ahead.
    let awake = win_time_awake(), all = win_uptime()
    return all > awake ? Double(all - awake) / 1000 : 0
  }
}
