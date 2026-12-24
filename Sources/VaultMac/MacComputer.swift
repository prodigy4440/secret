import Foundation
import IOKit
import VaultCore

/// Asks macOS each time, also from the service's own account.
package struct MacComputer: Computer {
  package init() {}

  package var hasChip: Bool { Platform.hasChip }
  package var usesTouchID: Bool { true }

  /// The first process of the caller's session decides, because every program in the terminal has it.
  package func terminal(of process: Int32) -> Terminal? {
    let leader = getsid(process)
    guard leader > 0, let first = Self.facts(leader), let own = Self.facts(process),
      first.device != -1, own.device == first.device
    else { return nil }
    return Terminal(leader: leader, started: first.started, device: first.device)
  }

  private static func facts(_ process: pid_t) -> (started: String, device: Int32)? {
    var name = [CTL_KERN, KERN_PROC, KERN_PROC_PID, process]
    var info = kinfo_proc()
    var size = MemoryLayout<kinfo_proc>.stride
    guard sysctl(&name, 4, &info, &size, nil, 0) == 0, size > 0, info.kp_proc.p_pid == process else {
      return nil
    }
    let time = info.kp_proc.p_un.__p_starttime
    return ("\(time.tv_sec).\(time.tv_usec)", info.kp_eproc.e_tdev)
  }

  package func isPresent(_ uid: UserID) -> Bool? {
    let root = IORegistryGetRootEntry(kIOMainPortDefault)
    defer { IOObjectRelease(root) }
    func property(_ name: String) -> Any? {
      IORegistryEntryCreateCFProperty(root, name as CFString, nil, 0)?.takeRetainedValue()
    }
    guard let isLocked = property("IOConsoleLocked") as? Bool,
      let users = property("IOConsoleUsers") as? [[String: Any]]
    else { return nil }
    return !isLocked
      && users.contains {
        $0["kCGSSessionOnConsoleKey"] as? Bool == true
          && ($0["kCGSSessionUserIDKey"] as? NSNumber)?.uint32Value == uid
      }
  }

  package func secondsAsleep() -> Double {
    // The clock that stops during sleep comes first. Otherwise it can be ahead on a Mac that never slept.
    let awake = clock_gettime_nsec_np(CLOCK_UPTIME_RAW)
    let all = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)
    return all > awake ? Double(all - awake) / 1e9 : 0
  }
}
