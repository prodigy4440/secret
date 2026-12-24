import Foundation
import VaultCore
import VaultUnix

/// Asks the user in the terminal to approve one request, in whichever way they have set up.
package struct Approver {
  enum Way: CaseIterable {
    // The strongest one comes first.
    case key, finger, passphrase

    var letter: Character { self == .key ? "k" : self == .finger ? "f" : "p" }
    var name: String {
      switch self {
      case .key: return "the security key"
      case .finger: return "the fingerprint reader"
      case .passphrase: return "the passphrase"
      }
    }
  }
  /// The user chose another way, or nil if they still have to say which.
  private struct Other: Error { let way: Way? }

  var terminal: () throws -> ControllingTerminal = { try ControllingTerminal() }
  var tools: () throws -> SecurityKeyTools = SecurityKeyTools.installed
  /// Whether the user sits at this computer, so that they can reach its fingerprint reader. The service
  /// checks this again itself.
  var isAtComputer: () -> Bool
  /// The approval is for this user, as the service sees them.
  var uid = getuid()

  package init(isAtComputer: @escaping () -> Bool) { self.isAtComputer = isAtComputer }

  /// Where the user is asked, for a program that was started like this.
  static func terminal(for arguments: [String]) -> () throws -> ControllingTerminal {
    guard arguments.first != "mcp" else { return { throw Denied(ServiceClient.lockedForAgent) } }
    return { try ControllingTerminal() }
  }

  /// Shows what the service sent, and nothing that the request itself contains. `isShown` if the user has just
  /// read that.
  package func prove(
    _ challenge: Challenge, request: Data, seconds: TimeInterval = 60, cancellation: Cancellation? = nil,
    isShown: Bool = false
  ) throws -> Proof {
    let terminal = try terminal()
    let end = min(Service.clock() + seconds, challenge.expires)
    let check = {
      if cancellation?.isCancelled == true { throw Denied("Cancelled") }
      guard Service.clock() < end else { throw Denied("Nobody approved this in time") }
    }
    if !isShown {
      terminal.show("\nsecret asks for your approval:\n  " + ControllingTerminal.safe(challenge.text))
    }
    if let note = challenge.note { terminal.show(ControllingTerminal.safe(note)) }

    var ways: [Way] = []
    if challenge.signingKind == .securityKey, !challenge.signingHandle.isEmpty { ways.append(.key) }
    if challenge.takesFinger == true, isAtComputer() { ways.append(.finger) }
    if challenge.takesPassphrase { ways.append(.passphrase) }
    var tools: SecurityKeyTools?
    if ways.contains(.key) {
      do { tools = try self.tools() } catch {
        guard ways.count > 1 else { throw error }
        ways.removeFirst()
        terminal.show("\(error)")
      }
    }
    guard var way = ways.first else {
      throw Failure(
        challenge.takesFinger == true
          ? "The fingerprint reader works only at the computer itself, while its screen is not locked"
          : "There is no way to approve this here. Run \(Words.enroll)")
    }
    if challenge.note != nil, challenge.takesPassphrase {
      way = .passphrase
    } else if way == .key, ways.count > 1, let tools, try tools.devices(meanwhile: check).isEmpty {
      way = ways[1]
    }
    // The service opens entries itself, so it needs no keys for them.
    let keys = challenge.locks.map { _ in Data() }
    while true {
      let others = ways.filter { $0 != way }
      do {
        switch way {
        case .key:
          let hash = SecurityKey.hash(of: try Approval.statement(challenge, request: request, uid: uid))
          let answer = try touch(
            tools!, hash, challenge.signingHandle, terminal, others, seconds: { end - Service.clock() }, check
          )
          return Proof(
            id: challenge.id, signature: answer.signature, authenticatorData: answer.authenticatorData,
            keys: keys)
        case .finger:
          if !others.isEmpty {
            terminal.show("Press Return for the fingerprint reader.\(Self.hint(others))")
            try terminal.withKeys { typed in
              while true {
                try check()
                let key = try typed()
                if case .enter? = key { return }
                try Self.change(to: others, key)
                usleep(20_000)
              }
            }
          }
          terminal.show("Touch the fingerprint reader.")
          return Proof(id: challenge.id, finger: true, keys: keys)
        case .passphrase:
          if !others.isEmpty { terminal.show("Leave it empty for another way.") }
          let typed = try terminal.hidden("Passphrase: ", optional: !others.isEmpty, check: check)
          guard !typed.isEmpty else { throw Other(way: others.count == 1 ? others[0] : nil) }
          return Proof(id: challenge.id, passphrase: Data(try Passphrase.bytes(typed)), keys: keys)
        }
      } catch let other as Other {
        way = try other.way ?? choose(others, terminal, check)
      }
    }
  }

  /// Without a security chip, the passphrase opens the vault. `note` says what was wrong before.
  package func askPassphrase(_ note: String?) throws -> Data {
    let terminal = try terminal()
    let end = Service.clock() + 180
    terminal.show(note.map(ControllingTerminal.safe) ?? "Your vault is locked.")
    let typed = try terminal.hidden("Passphrase: ") {
      guard Service.clock() < end else { throw Denied("Nobody typed the passphrase in time") }
    }
    return Data(try Passphrase.bytes(typed))
  }

  /// Shows what an agent will be able to change, before the approval of it.
  package func review(_ text: String) throws {
    let terminal = try terminal()
    terminal.show("\nThis allows an agent to make changes. Read all of it:\n")
    for line in text.split(separator: "\n", omittingEmptySubsequences: false) {
      terminal.show("  " + ControllingTerminal.safe(String(line)))
    }
    terminal.show("\nThe agent can use any of the listed choices, and you approve each run.")
    guard try terminal.line("Type yes to continue: ") == "yes" else { throw Denied("Action not approved") }
  }

  // MARK: Other ways

  private static func hint(_ others: [Way]) -> String {
    others.map { " Press \($0.letter) for \($0.name)." }.joined()
  }

  private static func change(to others: [Way], _ key: Console.Key?) throws {
    guard case .text(let letter)? = key, let way = others.first(where: { $0.letter == letter }) else {
      return
    }
    throw Other(way: way)
  }

  private func choose(_ ways: [Way], _ terminal: ControllingTerminal, _ check: () throws -> Void) throws
    -> Way
  {
    terminal.show(Self.hint(ways).trimmingCharacters(in: .whitespaces))
    return try terminal.withKeys { typed in
      while true {
        try check()
        do { try Self.change(to: ways, typed()) } catch let other as Other { return other.way! }
        usleep(20_000)
      }
    }
  }

  // MARK: Security key

  /// Waits until the right key is plugged in and touched. While it waits, the user can choose another way.
  private func touch(
    _ tools: SecurityKeyTools, _ hash: Data, _ credential: Data, _ terminal: ControllingTerminal,
    _ others: [Way], seconds: () -> TimeInterval, _ check: () throws -> Void
  ) throws -> (authenticatorData: Data, signature: Data) {
    var shown = "", problems = 0
    /// Not the same line again and again while nothing changes.
    func show(_ text: String) {
      if text != shown { terminal.show(text + Self.hint(others)) }
      shown = text
    }
    while true {
      do {
        return try terminal.withKeys { typed in
          let step = {
            try check()
            try Self.change(to: others, typed())
          }
          let device = try Self.device(tools, credential, show, step)
          show("Touch your security key.")
          return try tools.signature(
            of: hash, with: credential, on: device, seconds: seconds(), meanwhile: step)
        }
      } catch SecurityKeyTools.Problem.needsPIN {
        // Not while keys are read here, because the tool reads the PIN itself.
        terminal.show("Your security key wants its PIN, and then a touch.")
        return try terminal.restoring {
          let device = try Self.device(tools, credential, show, check)
          return try tools.signature(
            of: hash, with: credential, on: device, withPIN: true, seconds: seconds(), meanwhile: check)
        }
      } catch SecurityKeyTools.Problem.notTouched {
        // The key gives up earlier than the service.
        shown = ""
      } catch let problem as SecurityKeyTools.Problem {
        problems += 1
        guard problems < 3 else { throw Failure("The security key does not work. Unplug it and try again") }
        terminal.show(problem == .removed ? "The security key was removed." : "The security key has changed.")
        shown = ""
      }
    }
  }

  /// The key with the credential, as soon as it is plugged in.
  private static func device(
    _ tools: SecurityKeyTools, _ credential: Data, _ show: (String) -> Void, _ step: () throws -> Void
  ) throws -> String {
    while true {
      var maybe: [String] = []
      let devices = try tools.devices(meanwhile: step)
      for device in devices {
        switch try tools.has(credential, on: device, meanwhile: step) {
        case true?: return device
        case nil: maybe.append(device)
        case false?: break
        }
      }
      if maybe.count == 1 { return maybe[0] }
      show(
        devices.isEmpty
          ? "Plug in your security key."
          : maybe.isEmpty
            ? "This is not the security key that you set up. Plug in the right one."
            : "Unplug the other security keys, so that only yours is left.")
      let next = Service.clock() + 0.7
      while Service.clock() < next {
        try step()
        usleep(20_000)
      }
    }
  }
}
