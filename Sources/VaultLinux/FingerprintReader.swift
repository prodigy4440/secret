import Foundation
import VaultCore

/// The fingerprint reader, as fprintd offers it. The service asks through fprintd's own tool, from its own
/// account, so no program of the user can answer. fprintd allows that only with Linux/secret-fingerprint.rules.
/// While the service holds the reader, fprintd refuses everybody else.
package struct FingerprintReader: FingerReader {
  static let seconds: TimeInterval = 20

  private let verify: SystemTool
  private let names: SystemTool
  /// Whether this user has an active session at the computer itself, with an unlocked screen.
  private let isAtComputer: @Sendable (UserID) -> Bool

  init(verify: SystemTool, names: SystemTool, isAtComputer: @escaping @Sendable (UserID) -> Bool) {
    self.verify = verify
    self.names = names
    self.isAtComputer = isAtComputer
  }

  /// Nil if fprintd is not installed.
  package static func installed(isAtComputer: @escaping @Sendable (UserID) -> Bool) -> FingerprintReader? {
    guard let verify = try? SystemTool("/usr/bin/fprintd-verify"), let names = try? SystemTool("/usr/bin/id")
    else { return nil }
    return FingerprintReader(verify: verify, names: names, isAtComputer: isAtComputer)
  }

  package func recognises(_ uid: UserID, isWanted: @escaping @Sendable () -> Bool) async throws -> Bool {
    // Not on one of the few threads for asynchronous work, because it waits for a person.
    try await withCheckedThrowingContinuation { answer in
      Thread { answer.resume(with: Result { try ask(uid, isWanted) }) }.start()
    }
  }

  private func ask(_ uid: UserID, _ isWanted: () -> Bool) throws -> Bool {
    let elsewhere = Denied(
      "The fingerprint reader works only at the computer itself, while its screen is unlocked")
    guard isAtComputer(uid) else { throw elsewhere }
    let name = try self.name(of: uid)
    let result: SystemTool.Result
    do {
      result = try verify.run(["-f", "any", "--", name], seconds: Self.seconds) {
        guard isWanted() else { throw Denied("The approval ended") }
      }
    } catch is SystemTool.TimedOut { throw Denied("Nobody touched the fingerprint reader in time") }
    let lines = String(decoding: result.output, as: UTF8.self).split(separator: "\n")
    if result.status == 0, lines.last == "Verify result: verify-match (done)" {
      // Whoever locked the screen meanwhile did not mean this.
      guard isAtComputer(uid) else { throw elsewhere }
      return true
    }
    if lines.last == "Verify result: verify-no-match (done)" { return false }
    throw Self.problem(String(lines.last ?? ""))
  }

  /// fprintd knows users by name.
  private func name(of uid: UserID) throws -> String {
    let result = try names.run(["-nu", "\(uid)"], seconds: 5)
    let name = String(decoding: result.output, as: UTF8.self).trimmingCharacters(in: .newlines)
    // Without a name, fprintd would ask about the service's own account.
    guard result.status == 0, uid != 0, !name.isEmpty, !name.hasPrefix("-"), !hasHiddenText(name) else {
      throw Failure("Your account has no name that the fingerprint reader could use")
    }
    return name
  }

  /// Not the text of fprintd itself, which can be in any language.
  static func problem(_ line: String) -> any Error {
    let texts = [
      (
        "Error.NoEnrolledPrints",
        "You have no finger on this computer yet. Add one in the settings of your system"
      ),
      ("Error.NoSuchDevice", "This computer has no fingerprint reader"),
      ("Error.AlreadyInUse", "Another program is using the fingerprint reader"),
      ("Error.PermissionDenied", "The service may not use the fingerprint reader. Install secret again"),
    ]
    return Failure(texts.first { line.contains($0.0) }?.1 ?? "The fingerprint reader could not be used")
  }
}
