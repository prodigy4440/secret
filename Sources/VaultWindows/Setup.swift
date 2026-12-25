import Foundation
import VaultCore
import WindowsCalls

/// What an administrator asks for on the pipe that only administrators can open: one message, one answer.
/// It carries no key and no passphrase, because those are made and typed only on the separate screen.
package struct SetupRequest: Codable, Equatable {
  package enum Change: String, Codable, CaseIterable {
    case securityKey = "security-key"
    case windowsHello = "windows-hello"
    case passphrase
    case removeKey = "remove-key"
    case removePassphrase = "remove-passphrase"
    /// Only says what is set up.
    case show
  }
  /// The user whose vault it is, as Windows numbers accounts.
  package let user: String
  package let change: Change

  package init(user: String, change: Change) {
    self.user = user
    self.change = change
  }
}

package enum AdministratorWarning {
  /// Windows can let such a user's programs become administrator without asking anybody.
  package static let text = """
    This account is an administrator of this computer. A harmful program in such an account can sometimes \
    become administrator without asking, and then get around secret. A standard account is safer for daily \
    work, with another account for administration.
    """

  /// For setup and `doctor`: nil if the user of this program is not an administrator.
  package static func forThisAccount() -> String? {
    var isAdministrator: Int32 = 0
    // If Windows does not say, the warning does no harm.
    let error = win_own_account_is_administrator(&isAdministrator)
    return error == 0 && isAdministrator == 0 ? nil : text
  }
}

/// What setup says before it makes a key, because Windows shows its own window for that in the user's account.
/// Integration/windows-screen.ps1 checks that this is still how Windows does it.
package enum KeyWindowWarning {
  package static let text = """
    This is weaker than on a Mac. Windows shows its window for Windows Hello and security keys in your own \
    account, so a program running as you can read what is being signed there. Nobody has verified that such \
    a program cannot change it to forge an approval. On a Mac, that window is isolated.

    Windows Hello, real security keys and security chips have not been tested with secret on Windows.
    """
}

/// Sets up, replaces and removes how a user approves. The user's own programs can neither ask for this nor
/// take part. The service proposes and confirms the change by itself, after the person at the computer has
/// seen and confirmed it on the separate screen.
final class Setup: @unchecked Sendable {
  private let service: Service
  private let vault: Vault
  private let accounts: Accounts
  private let keys: ChipKeys
  private let questions: Questions
  private let lock = NSLock()
  private var isBusy = false

  init(service: Service, vault: Vault, accounts: Accounts, keys: ChipKeys, questions: Questions) {
    self.service = service
    self.vault = vault
    self.accounts = accounts
    self.keys = keys
    self.questions = questions
  }

  /// `caller` is an administrator, and `peer` has the number 0.
  func carryOut(_ request: SetupRequest, caller: String, peer: Peer) -> ServiceMessage {
    // Two at once could replace each other's change, and only the last one would be seen.
    guard
      lock.withLock({ () -> Bool in
        defer { isBusy = true }
        return !isBusy
      })
    else { return .failed("Another setup is still open. Finish it first", denied: false) }
    defer { lock.withLock { isBusy = false } }
    let shown = Shown(questions, peer, request.user)
    defer { shown.close() }
    var uid: UserID = 0
    return questions.answer(shown) { [service] message, _ in
      let inner = try Wire.decode(ClientMessage.self, from: message)
      // The chip belongs to the service, so it opens the vault as the user, and not as the administrator.
      if case .open = inner {
        return service.handle(message, from: Peer(uid: uid, connection: peer.connection))
      }
      return service.handle(try Wire.encode(ClientMessage.asUser(uid, inner)), from: peer)
    } work: { client in
      let (error, name) = readText(600) { win_account_name(wide(request.user), &$0, UInt32($0.count)) }
      guard error == 0 else { throw Failure("This computer has no such user") }
      uid = try accounts.number(for: request.user)
      return try carryOut(request, name: name, isOwn: caller == request.user, uid, client, shown)
    }
  }

  private func carryOut(
    _ request: SetupRequest, name: String, isOwn: Bool, _ uid: UserID, _ client: ServiceClient, _ shown: Shown
  ) throws -> ServiceMessage {
    let hasVault = vault.isEnrolled(uid: uid)
    /// What the person at the computer reads first. Another account did the setup, unless it is their own.
    let start = "Setup of secret for \(name)\n\n" + (isOwn ? AdministratorWarning.text + "\n\n" : "")
    let proposal: Proposal
    switch request.change {
    case .show: return hasVault ? try client.send(.request(.ways)) : .ways(touchID: false, passphrase: false)
    case .windowsHello:
      try check(.windowsHello)
      // It would belong to the administrator's account and to that person's face, finger or PIN.
      guard isOwn else {
        throw Denied(
          "Another account does this setup, so Windows Hello is not possible. Use a security key or a "
            + "passphrase")
      }
      proposal = try newKey(.windowsHello, start, name, shown)
    case .securityKey:
      try check(.securityKey)
      proposal = try newKey(.securityKey, start, name, shown)
    case .passphrase:
      let typed = try shown.passphrase(
        start + """
          Choose a passphrase. It approves what programs ask for. Type it only on a screen that looks like this \
          one and appears because you asked for something.
          """
          + (keys.isAvailable
            ? ""
            : """


            This computer has no security chip that secret can use, so the passphrase also locks your \
            vault. If you forget it, only a backup helps.
            """),
        isNew: true, seconds: 180)
      proposal = hasVault || keys.isAvailable ? .passphrase(typed) : .create(typed)
    case .removeKey, .removePassphrase:
      guard hasVault else { throw Failure("Nothing is set up for this user") }
      proposal = request.change == .removeKey ? .removeSigning : .removePassphrase
    }
    if !hasVault { try makeVault(uid, for: proposal) }
    return try confirm(proposal, start, uid, client, shown)
  }

  private func check(_ kind: SecurityKey.Kind) throws {
    guard questions.canUse(kind) else {
      throw Failure("On Windows, only a passphrase can approve requests")
    }
  }

  private func newKey(_ kind: SecurityKey.Kind, _ start: String, _ name: String, _ shown: Shown) throws
    -> Proposal
  {
    let isHello = kind == .windowsHello
    _ = try shown.ask(
      Question(
        text: start + KeyWindowWarning.text + "\n\n"
          + (isHello
            ? "Windows Hello will approve what programs ask for."
            : "A security key will approve what programs ask for. Plug it in, or have it ready.")
          + " Windows asks for it twice on the normal screen: once to make a new key, and once to try it.",
        ways: isHello ? .hello : .key, seconds: 120))
    let made = try shown.make(name)
    // Such a key exists on several devices, so its signature does not show that this one was touched.
    guard made.count > 32, made[made.startIndex + 32] & 0x08 == 0 else {
      throw Failure(
        "Windows says that this key can be copied to other devices. Use one that stays where it is, such as "
          + "a security key")
    }
    guard let new = SecurityKey.created(made) else {
      throw Failure("Windows made a key of a kind that secret cannot check. Use a passphrase")
    }
    return .signing(key: new.key, handle: new.credential, kind: kind)
  }

  /// With a chip, the vault comes before the first way to approve.
  private func makeVault(_ uid: UserID, for proposal: Proposal) throws {
    if case .create = proposal { return }
    guard keys.isAvailable else {
      throw Failure(
        "This computer has no security chip that secret can use, so set up a passphrase first. It locks "
          + "the vault")
    }
    let chip = try keys.create()
    try vault.enroll(
      UserKeys(
        signing: Data(), signingHandle: Data(), unlocking: chip.unlocking, unlockingHandle: chip.handle),
      uid: uid)
  }

  /// A new key signs once, and then the person confirms what the service will really change.
  private func confirm(
    _ proposal: Proposal, _ start: String, _ uid: UserID, _ client: ServiceClient, _ shown: Shown
  ) throws -> ServiceMessage {
    let reply = try client.perform(
      .propose(proposal), prove: { try shown.prove($0, request: $1, uid: uid, start: start) },
      unlock: { _, _ in throw Failure("Unexpected answer from the service") })
    guard case .proposed(let code) = reply,
      case .change(let change) = try client.send(.proposal(uid: uid, code: code)), change.code == code
    else { throw Failure("The service did not prepare this change") }
    let answer = try shown.ask(Question(text: start + change.summary, ways: .confirm, seconds: 120))
    guard answer == .confirmed else { throw Denied("Nothing was changed") }
    return try client.send(.confirm(uid: uid, code: code))
  }
}

extension ServiceClient {
  /// The part of setup that runs as an administrator. It only names the user and the change. Everything else
  /// happens on the separate screen, so it waits long.
  package static func setUp(
    _ request: SetupRequest, name: String? = nil, owner: String = ServiceAccount.sid
  ) throws -> ServiceMessage {
    try administrate(Wire.encode(request), seconds: 900, name, owner)
  }

  /// How the service is, for all users. Needs an administrator too.
  package static func health(name: String? = nil, owner: String = ServiceAccount.sid) throws -> ServiceMessage
  {
    try administrate(Wire.encode(ClientMessage.status), seconds: 30, name, owner)
  }

  private static func administrate(_ message: Data, seconds: TimeInterval, _ name: String?, _ owner: String)
    throws -> ServiceMessage
  {
    let pipe: Pipe
    do { pipe = try Pipe.connect(name ?? Pipe.setupName, owner: owner, seconds: 10) } catch let error
      as Pipe.Broken
    {
      throw Int(error.code) == win_denied
        ? Failure("Only an administrator can set up approvals") : Failure("The secret service is not running")
    }
    do {
      try pipe.send(message, seconds: 10)
      return try Wire.decode(ServiceMessage.self, from: pipe.receive(limit: 4 * Wire.limit, seconds: seconds))
    } catch { throw Unanswered() }
  }
}
