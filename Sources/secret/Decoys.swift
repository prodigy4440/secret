import Foundation
import VaultCore
import VaultMac

/// Made-up credentials that tell the user about programs looking for some.
extension Places {
  private static let decoyUsage = """
    secret decoy add [NAME] [--mode MODE]   Without NAME it asks, so that no shell history has it
    secret decoy list                       Needs an approval, and also shows every alert
    secret decoy clear                      Clears the alerts
    A real value that is stored in a decoy stays a decoy, which a downgrade leaves out.
    """

  func decoy(_ args: [String]) throws {
    switch args.first {
    case "add":
      var rest = Array(args.dropFirst())
      let name = rest.first.map { $0 != "--mode" } == true ? rest.removeFirst() : nil
      guard rest.isEmpty || (rest[0] == "--mode" && (2...4).contains(rest.count)) else {
        throw Failure(Self.decoyUsage)
      }
      let limits = rest.isEmpty ? nil : try Self.limits(Array(rest.dropFirst()))
      try addDecoy(name ?? Self.askForName(), limits)
    case "list" where args.count == 1:
      guard case .names(let names) = try request(.decoys) else {
        throw Failure("Unexpected answer from the secret service")
      }
      print(names.isEmpty ? "No decoys" : names.joined(separator: "\n"))
      mentionAlerts(all: true)
    case "clear" where args.count == 1:
      try change(.clearAlerts)
      print("Cleared")
    default: throw Failure(Self.decoyUsage)
    }
  }

  private static func askForName() throws -> String {
    guard isatty(STDIN_FILENO) == 1 else { throw Failure("Use an interactive terminal") }
    print("Name (e.g. aws/prod/root-key): ", terminator: "")
    fflush(stdout)
    guard let name = readLine() else { throw Failure("Cancelled") }
    return name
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

  /// The newest ones first, and not many, because they come after every command.
  static func lines(
    _ alerts: [Notice], dropped: Int, lost: Bool, unreadable: Bool, all: Bool
  ) -> [String] {
    let shown = alerts.sorted { $0.last > $1.last }.prefix(all ? alerts.count : 5)
    var lines = shown.map { alert -> String in
      let date = Date(timeIntervalSince1970: Double(alert.last) / 1000)
      guard !alert.name.isEmpty else {
        let times = alert.count == 1 ? "" : " \(alert.count) times"
        return "ALERT: a backup was requested\(times), last \(date)"
      }
      // The name of the program is what the caller said.
      let program = alert.program.map { " for a program that was called \"\($0)\", which can be false" } ?? ""
      return "ALERT: \(alert.count) request\(alert.count == 1 ? "" : "s") for the decoy \(alert.name), "
        + "last \(date) by \(alert.use)\(program)"
    }
    if shown.count < alerts.count {
      lines.append("and \(alerts.count - shown.count) more. See secret decoy list")
    }
    if dropped > 0 {
      lines.append(
        "ALERT: \(dropped) older request\(dropped == 1 ? "" : "s") for decoys, which are no longer listed")
    }
    if lost { lines.append("ALERT: earlier alerts about decoys were damaged") }
    if !lines.isEmpty {
      lines.append("A program may be looking for credentials. To clear this, run secret decoy clear")
    }
    if unreadable { lines.append(Service.unreadableAlerts + ". To stop this, run secret decoy clear") }
    return lines
  }

  /// After every command in a terminal, also one that failed. Showing them clears nothing, because another
  /// program could start `secret` only to use them up.
  /// `all` is for a user who has just approved seeing them.
  func mentionAlerts(all: Bool = false) {
    guard Platform.sealing, !hasMentioned, all || isatty(STDERR_FILENO) == 1, geteuid() != 0 else { return }
    hasMentioned = true
    // Many commands do not need the service, and must not wait for it or ask for a passphrase.
    let places = hasLooked && !store.native ? self : Places(Store(), seconds: 2)
    guard let client = try? places.client() else { return }
    client.asks = false
    client.seconds = min(client.seconds, 5)
    switch try? client.send(.request(.alerts)) {
    case .alerts(let alerts, let dropped, let lost, let unreadable):
      for line in Self.lines(alerts, dropped: dropped, lost: lost, unreadable: unreadable, all: all) {
        note(line)
      }
    case .failed: note(Service.unreadableAlerts)
    default: break
    }
  }
}
