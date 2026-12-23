import Foundation
import VaultCore

extension Service {
  package convenience init(
    vault: Vault, web: Web = Platform.web, uptime: @escaping () -> TimeInterval = Service.clock,
    date: @escaping () -> Date = Date.init, maximumEntries: Int = 2000,
    computer: any Computer = Platform.computer
  ) {
    self.init(
      vault: vault, web: web, clock: uptime, date: date, maximumEntries: maximumEntries, computer: computer)
  }

  /// Keeps counting during sleep, and cannot be moved by changing the date.
  package static func clock() -> TimeInterval {
    TimeInterval(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) / 1e9
  }
}
