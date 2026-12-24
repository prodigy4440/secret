import Foundation
import VaultCore

extension Service {
  /// Keeps counting during sleep, and cannot be moved by changing the date.
  package static func clock() -> Double { seconds(CLOCK_BOOTTIME) }

  static func seconds(_ clock: clockid_t) -> Double {
    var time = timespec()
    clock_gettime(clock, &time)
    return Double(time.tv_sec) + Double(time.tv_nsec) / 1e9
  }
}
