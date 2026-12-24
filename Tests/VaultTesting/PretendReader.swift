import Foundation
import VaultCore

/// Stands in for a fingerprint reader. Exists only in tests.
package final class PretendReader: FingerReader, @unchecked Sendable {
  private let lock = NSLock()
  private var users: [UserID] = []
  /// Who was asked to touch it.
  package var asked: [UserID] { lock.withLock { users } }
  package var answer: Result<Bool, any Error> = .success(true)
  /// What happens while it waits for the finger.
  package var during: () -> Void = {}
  /// Nobody touches it, so it waits until the service gives up.
  package var isIgnored = false

  package init() {}

  package func recognises(_ uid: UserID, isWanted: @escaping @Sendable () -> Bool) async throws -> Bool {
    lock.withLock { users.append(uid) }
    during()
    while isIgnored {
      guard isWanted() else { return false }
      try await Task.sleep(nanoseconds: 5_000_000)
    }
    return try answer.get()
  }
}
