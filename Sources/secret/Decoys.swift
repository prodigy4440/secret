import Foundation
import VaultCore
import VaultMac

/// Made-up credentials that tell the user about programs looking for some.
extension Places {
  func decoy(_ args: [String]) throws {
    switch (args.first, args.count) {
    case ("add", 2),
      ("add", 4...6) where args.count == 2 || args[2] == "--mode":
      try addDecoy(args[1], args.count == 2 ? nil : Self.limits(Array(args.dropFirst(3))))
    case ("list", 1):
      guard case .names(let names) = try request(.decoys) else {
        throw Failure("Unexpected answer from the secret service")
      }
      print(names.isEmpty ? "No decoys" : names.joined(separator: "\n"))
    case ("clear", 1):
      try change(.clearAlerts)
      print("Cleared")
    default: throw Failure("secret decoy add NAME [--mode MODE] | list | clear")
    }
  }

  private func addDecoy(_ name: String, _ limits: Limits?) throws {
    try validate(name)
    try Self.checkLength(name)
    if let limits, limits.mode != .ask, production(name) {
      throw Denied("\(name) has a production name, so it always asks")
    }
    guard try !store.names().contains(name) else {
      throw Failure("\(name) already exists in the login Keychain")
    }
    try change(.addDecoy(name: name))
    print("Saved \(name) as a decoy. If a program asks for it, secret tells you")
    guard let limits else { return }
    // The same steps as for any other credential, because the history shows them.
    do { try change(.limit(name: name, to: limits)) } catch {
      let text = "The decoy was saved, but its mode was not changed. \(error)"
      throw error is Denied ? Denied(text) as Error : Failure(text)
    }
    print("\(name): \(limits.text)")
  }

  // MARK: Alerts

  /// After every command in a terminal, also one that failed. Showing them clears nothing, because another
  /// program could start `secret` only to use them up.
  func mentionAlerts() {
    guard Platform.sealing, !hasMentioned, isatty(STDERR_FILENO) == 1, geteuid() != 0 else { return }
    hasMentioned = true
    // Many commands do not need the service, and must not wait for it or ask for a passphrase.
    let places = hasLooked && !store.native ? self : Places(Store(), seconds: 2)
    guard let client = try? places.client() else { return }
    client.asks = false
    client.seconds = min(client.seconds, 5)
    guard case .alerts(let all, let lost)? = try? client.send(.request(.alerts)), lost || !all.isEmpty
    else { return }
    for alert in all {
      let date = Date(timeIntervalSince1970: Double(alert.last) / 1000)
      // The name of the program is what the caller said.
      let program = alert.program.map { " for a program that was called \"\($0)\", which can be false" } ?? ""
      note(
        "ALERT: \(alert.count) request\(alert.count == 1 ? "" : "s") for the decoy \(alert.name), "
          + "last \(date) by \(alert.use)\(program)")
    }
    if lost { note("ALERT: earlier alerts about decoys were damaged") }
    note("A program may be looking for credentials. To clear this, run secret decoy clear")
  }
}
