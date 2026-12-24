import Foundation
import VaultCore
import VaultUnix

/// Setting up, replacing and removing ways to approve. The whole thing runs in the administrator's half, as
/// root: it makes the key and its first signature, asks for a passphrase, shows what will change, and
/// confirms it on one connection. The user only touches the key or the reader when asked. Another program of
/// the user cannot take part, because it cannot control a program that runs as root, and the service accepts
/// all this only from an administrator who names the user. Whoever controls the user's terminal could still
/// choose another change, such as a removal, type a passphrase of their own, and type `yes`. But they cannot
/// put another key in the place of the one that was touched.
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

  private let client: ServiceClient
  private let approver: Approver
  private let user: UserID
  private let name: String

  /// `exchange` is a connection of root. The caller has made sure of the user, and not by asking something
  /// that a program of the user can change, such as a variable.
  package init(
    for user: UserID, name: String, approver: Approver, exchange: @escaping ServiceClient.Exchange
  ) {
    var approver = approver
    approver.uid = user
    self.user = user
    self.name = name
    self.approver = approver
    client = ServiceClient(
      clock: Service.clock, openVault: { _ in throw Failure("The service opens the vault itself") },
      askPassphrase: { try approver.askPassphrase($0) },
      exchange: { message, seconds in
        // Also what opens a locked vault, because it is the user's.
        let inner = try Wire.decode(ClientMessage.self, from: message)
        return try exchange(try Wire.encode(ClientMessage.asUser(user, inner)), seconds)
      })
  }

  // MARK: Choosing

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

  // MARK: Setting it up as the administrator

  /// Asks what to do, and does it. A user without a vault gets one, which the first passphrase locks.
  package func setUp(hasReader: Bool) throws {
    guard case .status(_, let isEnrolled, _) = try client.send(.status) else { throw Self.unexpected }
    try enroll(isEnrolled ? choose(choices(hasReader: hasReader)) : .newVault)
    try approver.terminal().show(
      isEnrolled ? "Done." : "Done. To add another way, such as a security key, run this again.")
  }

  /// Does the whole change, as root. The user touches the key or the reader when asked.
  package func enroll(_ change: Change) throws {
    let terminal = try approver.terminal()
    let proposal = try self.proposal(for: change, terminal)
    let code = try propose(proposal)
    try confirm(code, terminal)
  }

  /// Sends the change as the administrator, and signs the first challenge of a new key with the user's touch.
  /// The signed message is the same `request(propose)` as on a Mac, so the service checks it the same way.
  private func propose(_ proposal: Proposal) throws -> String {
    let message = ClientMessage.request(.propose(proposal))
    let signed = try Wire.encode(message)
    var reply = try client.send(message)
    while case .challenge(let asked) = reply {
      let proof: Proof
      do {
        proof = try approver.prove(asked, request: signed, seconds: max(1, asked.expires - Service.clock()))
      } catch {
        _ = try? client.send(.cancel)
        throw error
      }
      reply = try client.send(.proof(proof))
    }
    if case .warning(let text, let rest) = reply {
      client.warn(text)
      reply = rest
    }
    if case .failed(let text, _) = reply { throw Failure(text) }
    guard case .proposed(let code) = reply else { throw Self.unexpected }
    return code
  }

  /// Shows what the service will change, and confirms exactly that on the same connection.
  private func confirm(_ code: String, _ terminal: ControllingTerminal) throws {
    let reply = try client.send(.proposal(uid: user, code: code))
    if case .failed(let text, _) = reply { throw Failure(text) }
    guard case .change(let change) = reply, change.code == code else { throw Self.unexpected }
    terminal.show("\nFor \(ControllingTerminal.safe(name)) (user \(user)):")
    // A finger can stay too, which the text for a Mac does not know.
    terminal.show(
      change.action == .removeKey
        ? "After this, the security key will no longer approve requests."
        : ControllingTerminal.safe(change.summary))
    guard try terminal.line("Type yes to continue: ") == "yes" else { throw Denied("Nothing was changed") }
    var answer = try client.send(.confirm(uid: user, code: code))
    if case .warning(let text, let rest) = answer {
      client.warn(text)
      answer = rest
    }
    if case .failed(let text, _) = answer { throw Failure(text) }
    guard answer == .done else { throw Self.unexpected }
  }

  private func proposal(for change: Change, _ terminal: ControllingTerminal) throws -> Proposal {
    switch change {
    case .securityKey:
      terminal.show(
        """
        Plug in only your own security key. Setup accepts whichever one is there and gets touched.
        A touch shows that you are there, not what you have read. Another program of yours can ask for
        something else at the same moment and get the touch, so touch the key only when you expect it. Such a
        program can also read a PIN that you type in a terminal. Then only the touch is left to stop it.
        """)
      return try newKey(terminal)
    case .fingerprint:
      terminal.show(
        """
        Every finger that your account has on this computer will approve requests. Whoever knows your login
        password can add another one. It works only at the computer itself. A finger shows that you are there,
        not what you have read: another program of yours can ask for something else and get the touch, so touch
        the reader only when you expect it.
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

  private static let unexpected = Failure("Unexpected answer from the service")
}
