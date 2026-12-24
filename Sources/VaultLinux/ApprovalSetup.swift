import Foundation
import VaultCore
import VaultUnix

/// Setting up, replacing and removing ways to approve. The user's half proposes a change, and an
/// administrator's half shows and confirms it. Both show the same fingerprint, so that nobody else can put
/// their own key in the place of the user's.
package struct ApprovalSetup {
  package enum Change: Equatable, Sendable {
    case securityKey, fingerprint, passphrase
    /// The first passphrase on a computer without a security chip. It also locks the new vault.
    case newVault
    case removeSecurityKey, removeFingerprint, removePassphrase

    package var text: String {
      switch self {
      case .securityKey: return "use a security key"
      case .fingerprint: return "use the fingerprint reader"
      case .passphrase, .newVault: return "use a passphrase"
      case .removeSecurityKey: return "stop using the security key"
      case .removeFingerprint: return "stop using the fingerprint reader"
      case .removePassphrase: return "stop using the passphrase"
      }
    }
  }

  let client: ServiceClient
  let approver: Approver

  package init(client: ServiceClient, approver: Approver) {
    self.client = client
    self.approver = approver
  }

  // MARK: The user's half

  /// What the user can do now, the recommended first. The service refuses to remove the last way.
  package func choices(hasReader: Bool) throws -> [Change] {
    let ways = try self.ways()
    let count = [ways.key, ways.finger, ways.passphrase].filter { $0 }.count
    var choices: [Change] = [.securityKey]
    if hasReader, !ways.finger { choices.append(.fingerprint) }
    choices.append(.passphrase)
    guard count > 1 else { return choices }
    if ways.key { choices.append(.removeSecurityKey) }
    if ways.finger { choices.append(.removeFingerprint) }
    if ways.passphrase { choices.append(.removePassphrase) }
    return choices
  }

  private func ways() throws -> (key: Bool, finger: Bool, passphrase: Bool) {
    switch try client.send(.request(.ways)) {
    // Any other key cannot approve on this system.
    case .ways(_, let passphrase): return (false, false, passphrase)
    case .waysWithKey(let kind, let passphrase): return (kind == .securityKey, false, passphrase)
    case .waysWithFinger(let kind, let passphrase): return (kind == .securityKey, true, passphrase)
    case .failed(let text, _): throw Failure(text)
    default: throw Self.unexpected
    }
  }

  package func choose(_ choices: [Change]) throws -> Change {
    let terminal = try approver.terminal()
    terminal.show("How do you want to approve?")
    for (index, choice) in choices.enumerated() {
      terminal.show("  \(index + 1)  \(choice.text)\(choice == .securityKey ? " (recommended)" : "")")
    }
    guard let number = Int(try terminal.line("Type a number: ")), choices.indices.contains(number - 1) else {
      throw Denied("Cancelled")
    }
    return choices[number - 1]
  }

  /// Returns the code for the administrator's half, after it has shown the user the fingerprint of the change.
  package func propose(_ change: Change) throws -> String {
    let terminal = try approver.terminal()
    let proposal = try self.proposal(for: change, terminal)
    let reply = try client.perform(
      .propose(proposal),
      prove: { try approver.prove($0, request: $1, seconds: max(1, $0.expires - Service.clock())) },
      unlock: { _, _ in Data() })
    guard case .proposed(let code) = reply else { throw Self.unexpected }
    terminal.show(
      """

      The fingerprint of this change is
        \(ProposedChange.fingerprint(of: code))
      An administrator has to confirm it. Continue there only if the same fingerprint is shown.
      """)
    return code
  }

  private func proposal(for change: Change, _ terminal: ControllingTerminal) throws -> Proposal {
    switch change {
    case .securityKey: return try newKey(terminal)
    case .fingerprint:
      terminal.show(
        """
        Every finger that your account has on this computer will approve requests. Whoever knows your login
        password can add another one. It works only at the computer itself.
        """)
      return .finger
    case .passphrase, .newVault:
      let isNew = change == .newVault
      terminal.show(
        """
        Another program of yours can show a false question in a terminal and learn the passphrase. With it, that
        program can approve everything. A security key prevents this. Each way that you set up is enough, so your
        credentials are only as safe as the weakest one.
        """)
      if isNew {
        terminal.show("The passphrase also locks your vault. If you forget it, only a backup helps.")
      }
      let passphrase = try newPassphrase(terminal)
      return isNew ? .create(passphrase) : .passphrase(passphrase)
    case .removeSecurityKey: return .removeSigning
    case .removeFingerprint: return .removeFinger
    case .removePassphrase: return .removePassphrase
    }
  }

  private func newPassphrase(_ terminal: ControllingTerminal) throws -> Data {
    while true {
      let first = try terminal.hidden("New passphrase: ") {}
      do {
        let bytes = Data(try Passphrase.bytes(first))
        guard try terminal.hidden("Repeat it: ", check: {}) == first else {
          terminal.show("They were different. Type both again.")
          continue
        }
        return bytes
      } catch let error as Failure where error.description.hasPrefix("Use a passphrase") {
        terminal.show(error.description + ".")
      }
    }
  }

  /// The user touches the key twice: once to make the credential, and once to show the service that it works.
  private func newKey(_ terminal: ControllingTerminal) throws -> Proposal {
    let tools = try approver.tools(), end = Service.clock() + 120
    let check = { guard Service.clock() < end else { throw Denied("No security key was set up in time") } }
    var shown = ""
    while true {
      let devices = try tools.devices(meanwhile: check)
      if devices.count == 1 {
        terminal.show("Touch your security key. If it has a PIN, it may ask for that first.")
        return try terminal.restoring {
          do {
            let new = try tools.newCredential(
              on: devices[0], seconds: end - Service.clock(), meanwhile: check)
            return .signing(key: new.key, handle: new.credential, kind: .securityKey)
          } catch SecurityKeyTools.Problem.notTouched {
            throw Denied("Nobody touched the security key in time")
          } catch SecurityKeyTools.Problem.removed {
            throw Failure("The security key was removed")
          } catch is SecurityKeyTools.Problem { throw Failure("The security key could not be used") }
        }
      }
      // Two keys could belong to two people, so nobody guesses.
      let text = devices.isEmpty ? "Plug in your security key." : "Unplug the other security keys first."
      if text != shown { terminal.show(text) }
      shown = text
      let next = Service.clock() + 0.7
      while Service.clock() < next {
        try check()
        usleep(50_000)
      }
    }
  }

  // MARK: The administrator's half

  /// Shows what the service knows about the change, and confirms exactly that. `client` belongs to root.
  package func confirm(_ code: String, for uid: UserID) throws {
    guard code.utf8.count == 64, code.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) })
    else { throw Failure("Nothing was changed") }
    let terminal = try approver.terminal()
    let reply = try client.send(.proposal(uid: uid, code: code))
    if case .failed(let text, _) = reply { throw Failure(text) }
    guard case .change(let change) = reply, change.code == code else { throw Self.unexpected }
    terminal.show("")
    change.text.split(separator: "\n").forEach { terminal.show(ControllingTerminal.safe(String($0))) }
    guard try terminal.line("Type yes to continue: ") == "yes" else { throw Denied("Nothing was changed") }
    var answer = try client.send(.confirm(uid: uid, code: code))
    if case .warning(let text, let rest) = answer {
      client.warn(text)
      answer = rest
    }
    if case .failed(let text, _) = answer { throw Failure(text) }
    guard answer == .done else { throw Self.unexpected }
  }

  private static let unexpected = Failure("Unexpected answer from the service")
}
