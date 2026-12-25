#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
import Foundation

/// What a client may ask the service to do. The user ID is never part of a message.
package enum ServiceRequest: Codable, Equatable {
  /// In the place of a path for `export`. The user reads it before approving.
  package static let desktopKeyring = "the keyring of the desktop, where other programs can usually read them"

  package enum Purpose: Codable, Equatable {
    case show, copy
    /// Like `show`, when the output does not go to a terminal.
    case output
    /// To the login Keychain. Afterwards `finishMove` may delete these entries.
    case move
    /// `identity` is what the client found just before, for a credential that only some programs may use.
    case run(program: String, identity: String? = nil)
  }
  /// Where a code goes. The setup key behind it never leaves the service.
  package enum CodePurpose: String, Codable { case show, copy, output }
  /// One page, starting after this name. Empty for the first page.
  case list(after: String)
  case add(
    name: String, value: String, description: String, rule: String, username: String? = nil,
    limits: Limits? = nil, expires: String? = nil,
    /// Only for one that comes back from a backup. Nil for every other one, so that nothing older changes.
    isDecoy: Bool? = nil,
    /// The same.
    sites: Sites? = nil)
  case read(names: [String], purpose: Purpose)
  /// The current code of one authenticator entry. The time is the service's own.
  case code(name: String, purpose: CodePurpose)
  case delete(name: String)
  case deleteDamaged(id: String)
  case rename(name: String, to: String)
  case describe(name: String, text: String)
  case rotate(name: String, value: String)
  /// Empty removes it.
  case setUsername(name: String, username: String)
  /// Nil removes them. Needs an approval, because they decide where the password may be filled in.
  case setSites(name: String, sites: Sites?)
  /// A login is the password `NAME/password`, and the code `NAME/otp` if there is one. `code` says
  /// whether the caller knows about one, so that the approval covers exactly what will happen.
  case renameLogin(from: String, to: String, code: Bool)
  case deleteLogin(name: String, code: Bool)
  case protect(name: String, rule: String)
  /// Before the client moves these from the login Keychain. It then adds each one, and may compare
  /// each copy that an interrupted move left, once. None of them may open more freely than `limits`,
  /// which has one for each name.
  case moveIn(names: [String], limits: [Limits])
  /// Removes one entry that an approved move has just released on this connection.
  case finishMove(name: String)
  /// The next two let the client prove that an entry it has just added can be opened again.
  case reopen(name: String)
  case verify(name: String, value: String, key: Data)
  /// Whether an entry holds this value. Never says what it holds.
  case compare(name: String, value: String)
  /// Asks to back up everything. `login` credentials come from the login Keychain. Afterwards this
  /// connection may open each isolated entry once, with `reopen` and `exportValue`.
  case export(login: Int, production: Bool, path: String)
  case exportValue(name: String, key: Data)
  /// History as text, starting after this many bytes.
  case history(skip: Int)
  /// One page, starting after this grant ID. Empty for the first page.
  case grants(after: String)
  case allow(AccessRule)
  /// Needs no approval, because it only removes access.
  case revoke(GrantFilter)
  /// The service sends the request to the registered address and returns only the reply.
  case broker(name: String)
  case use(GrantUse)
  /// The agent now knows how this change ended, so repeating it needs no warning.
  case settle(UUID)
  /// Something that an administrator has to confirm. Changes nothing yet.
  case propose(Proposal)
  /// Deletes the files that v0.7.0 left, which are kept for a while after an update.
  case forgetOld
  /// What going back to v0.7.0 would leave out.
  case downgradePlan
  case cancelDowngrade
  /// Names that only the vault from before a return to v0.7.0 has.
  case leftBehind
  /// How a credential is opened. Needs an approval if that allows more than before.
  case limit(name: String, to: Limits)
  /// Lets one more program use a credential, or every program if it is nil. The first one is a limit, and
  /// needs no approval.
  case allowPrograms(name: String, programs: [Program]?, only: Bool)
  /// The same as `limit`, for credentials that are added later.
  case setDefault(Limits)
  case defaultLimits
  /// Which ways to approve are set up.
  case ways
  /// The last day a credential works, or empty. Blocks and allows nothing.
  case expire(name: String, date: String)
  /// Uses of open credentials.
  case notices
  case clearNotices
  /// Saves a made-up credential, to notice programs that look for some.
  case addDecoy(name: String)
  /// The names of all decoys. Always needs an approval.
  case decoys
  /// Requests for decoys.
  case alerts
  case clearAlerts
  /// Ends every session and every approval that agents still have. Needs no approval.
  case lock
  /// Changes nothing. Setup uses it to prove that approvals work.
  case check
  /// The connected profiles of browsers, and the key of one that the user wants to connect.
  case browsers
  case pairBrowser(name: String, key: Data)
  /// Nil removes all. Needs no approval, because it only removes access.
  case removeBrowser(name: String?)
  /// Opens the start page of a login in a tab of its own, and says what is there. Fills in nothing.
  case openInBrowser(login: String, browser: String)
}

/// A change that needs the user's session and an administrator's password.
package enum Proposal: Codable, Equatable {
  /// A new Touch ID key. With `kind`, a security key or Windows Hello, whose `handle` is the credential's
  /// ID. The answer is then a challenge that the new key has to sign first.
  case signing(key: Data, handle: Data, kind: SecurityKey.Kind? = nil)
  /// A new passphrase, as UTF-8.
  case passphrase(Data)
  /// A new vault on a computer without a security chip, locked with this passphrase.
  case create(Data)
  /// One way to approve always stays.
  case removeSigning, removePassphrase
  /// Whether the fingerprint reader can approve, where the service asks it itself. The answer to the first
  /// one is a challenge that a finger has to approve.
  case finger, removeFinger
  /// Files that v0.7.0 can use, made from the vault.
  case downgrade
}

/// Lets the user's chip open the vault. The answer is the key that it makes from `lock`.
package struct VaultLock: Codable, Equatable {
  package let lock: Data
  /// Empty without a chip. The passphrase then opens the vault.
  package let unlockingHandle: Data
}

/// What an agent asks for. The verified client says which agent and workspace it is serving.
package struct GrantUse: Codable, Equatable {
  package enum How: Codable, Equatable {
    case check, fetch
    case act(choices: [String: Action.Value])
    /// The current code of an authenticator. The agent sees it.
    case code
    /// Fills in a username and password in a tab that the agent does not control. Then, if the site asks for
    /// it, the code, on the same connection.
    case signIn, signInCode

    var isSignIn: Bool { self == .signIn || self == .signInCode }
  }
  package let grant: UUID
  package let agent: Client
  package let workspace: Workspace
  package let how: How

  package init(grant: UUID, agent: Client, workspace: Workspace, how: How) {
    self.grant = grant
    self.agent = agent
    self.workspace = workspace
    self.how = how
  }
}

package enum GrantFilter: Codable, Equatable {
  case all
  case one(UUID)
  case agent(Client)
  case workspace(Workspace)

  package func matches(_ rule: AccessRule) -> Bool {
    switch self {
    case .all: return true
    case .one(let id): return rule.id == id
    case .agent(let agent): return rule.agent == agent
    // The folder may since have been moved, or replaced by another one.
    case .workspace(let folder):
      return rule.workspace.path == folder.path
        || (folder.inode != 0 && rule.workspace.label == folder.label)
    }
  }
}

package enum ClientMessage: Codable, Equatable {
  case request(ServiceRequest)
  case proof(Proof)
  /// The answer to `unlock`.
  case unlocked(id: UUID, keys: [Data])
  /// Whether this connection's approval can still succeed. Lets the client close its prompt.
  case waiting
  case cancel
  case status
  /// The answer to `locked`: what the chip made from each lock.
  case open(keys: [Data])
  /// Whether the user can be asked for the passphrase now, and that they closed the window.
  case askingForPassphrase, notTyped
  /// The answer to `locked` without a chip: the passphrase, as UTF-8.
  case unlock(Data)
  /// What this user has proposed and this code would confirm. Only for an administrator.
  case proposal(uid: UserID, code: String)
  /// Only from an administrator, for what this user has proposed. Except on a Mac, the same connection
  /// must have asked for `proposal` before.
  case confirm(uid: UserID, code: String)
  /// From an administrator who sets up how this user approves. Never on a Mac, and only for the few messages
  /// that this takes. The user's own programs cannot send it, so none of them can offer its own key.
  indirect case asUser(UserID, ClientMessage)
  /// The rest is only for a system that asks in a terminal. What agents wait for, with this user.
  case agentRequests
  /// What the user says about the request of an agent with this challenge: `waiting`, `proof` or `cancel`.
  indirect case forAgent(UUID, ClientMessage)
  /// From the agent's side, after `waiting` has said that the user approved. Does it, once.
  case carryOut
  /// Only from the helper that a browser has started.
  case browser(BrowserMessage)
}

package indirect enum ServiceMessage: Codable, Equatable {
  /// The vault was not opened since the service started. Open it, then ask again.
  case locked([VaultLock])
  /// The answer to `unlock`.
  case wrongPassphrase
  case proposed(code: String)
  /// The answer to `proposal`. Show its `text`, and confirm its `code`.
  case change(ProposedChange)
  case downgrade(DowngradePlan)
  case names([String])
  case challenge(Challenge)
  case entries([IsolatedEntry], damaged: [DamagedEntry], more: Bool)
  /// This needs no approval now, so only the key for each entry is needed.
  case unlock(id: UUID, locks: [Data], unlockingHandle: Data)
  case limits(Limits)
  case ways(touchID: Bool, passphrase: Bool)
  /// The same if a security key or Windows Hello is set up in place of Touch ID.
  case waysWithKey(SecurityKey.Kind, passphrase: Bool)
  /// The same if the fingerprint reader can approve too, with or without a security key.
  case waysWithFinger(SecurityKey.Kind?, passphrase: Bool)
  case notices([Notice])
  /// `lost` if earlier ones were damaged, `unreadable` if there are others that cannot be read now. One
  /// without a name is about backups, which ask for every decoy.
  /// `dropped` counts older requests that are no longer listed.
  case alerts([Notice], dropped: Int, lost: Bool, unreadable: Bool)
  /// The request was carried out, but the user should know this.
  case warning(String, ServiceMessage)
  case values([String])
  /// The same for `exportValue`, if it is a decoy. Only after the approval of a backup.
  case decoy(String)
  /// `seconds` says how much longer the code is current.
  case code(digits: String, seconds: Int)
  case history(Data, more: Bool)
  case grants([AccessRule], damaged: [String], more: Bool)
  /// Damaged grants that were kept, and changes that were already on their way.
  case revoked(Int, damaged: Int = 0, sending: Int = 0)
  /// A reply from a website, already reduced to what may be shown, and how history records it.
  case result(text: String, audit: String, receipt: UUID?)
  case lock(Data, unlockingHandle: Data)
  case status(version: String, enrolled: Bool, entries: Int)
  case agentRequests([AgentRequest])
  /// The user has not decided about the agent's request, or a browser has nothing to do.
  case notYet
  /// The answer to `hello` of a browser, which has to sign it.
  case nonce(Data)
  case browserTask(BrowserTask)
  case browsers([BrowserStatus], offer: Data?)
  case page(PageFound)
  case signIn(SignInResult)
  case done
  case failed(String, denied: Bool)
}

/// What an agent asks for, and what has to be signed to approve it.
package struct AgentRequest: Codable, Equatable {
  package let challenge: Challenge
  package let request: ServiceRequest
}

package struct IsolatedEntry: Codable, Equatable {
  package let name: String
  package let description: String
  package let rule: String
  /// Whole milliseconds since 1970.
  package let modified: Int
  package let username: String?
  /// The rest is only known in the encrypted vault.
  package var sites: Sites?
  package var mode: Mode?
  package var minutes: Int?
  /// Nil means every program.
  package var programs: [Program]?
  /// The last day it works.
  package var expires: String?
  /// When it came into the vault, and when and how it was last used. Without `since`, all this is
  /// damaged, and the entry asks every time.
  package var since: Int?
  package var used: Int?
  package var use: String?

  package init(name: String, description: String, rule: String, modified: Int, username: String?) {
    self.name = name
    self.description = description
    self.rule = rule
    self.modified = modified
    self.username = username
  }

  package var kind: EntryKind { EntryKind(rule: rule) }
}

/// Uses of one open credential, or requests for one decoy.
package struct Notice: Codable, Equatable {
  package let name: String
  package let count: Int
  /// Whole milliseconds since 1970.
  package let first: Int
  package let last: Int
  package let use: String
  /// As the caller gave it, so it can be false.
  package let program: String?

  init(name: String, uses: Uses) {
    self.name = name
    (count, first, last) = (uses.count, uses.first, uses.last)
    (use, program) = (uses.use, uses.program)
  }
}

/// An entry that cannot be used. Its name is known only if that part of the file survived.
package struct DamagedEntry: Codable, Equatable {
  package enum Reason: String, Codable {
    case newer, unreadable, repeated
    /// Only its settings cannot be read.
    case settings
    /// It could not be read, and the user put it aside. It could still be good.
    case setAside
  }
  package let id: String
  package let name: String?
  /// Nil if it is damaged.
  package let reason: Reason?

  package init(id: String, name: String?, reason: Reason? = nil) {
    self.id = id
    self.name = name
    self.reason = reason
  }
}

/// Asks the client to show `text`, sign it, and recover the key for each listed entry.
package struct Challenge: Codable, Equatable {
  package let id: UUID
  package let text: String
  let nonce: Data
  /// Seconds on this Mac's continuous clock.
  package let expires: TimeInterval
  /// Empty if the user has no key that signs.
  package let signingHandle: Data
  /// Nil for Touch ID.
  package let signingKind: SecurityKey.Kind?
  /// Whether a passphrase can approve this too.
  package let takesPassphrase: Bool
  /// True if the service can ask the fingerprint reader, and left out otherwise.
  package let takesFinger: Bool?
  /// What went wrong with the last try.
  package private(set) var note: String?
  package let unlockingHandle: Data
  /// One public key for each entry to unlock.
  package let locks: [Data]

  package init(
    id: UUID, text: String, nonce: Data, expires: TimeInterval, signingHandle: Data,
    signingKind: SecurityKey.Kind? = nil, takesPassphrase: Bool = false, takesFinger: Bool? = nil,
    unlockingHandle: Data, locks: [Data]
  ) {
    self.takesPassphrase = takesPassphrase
    self.takesFinger = takesFinger
    self.id = id
    self.text = text
    self.nonce = nonce
    self.expires = expires
    self.signingHandle = signingHandle
    self.signingKind = signingKind
    self.unlockingHandle = unlockingHandle
    self.locks = locks
  }

  func asked(again note: String) -> Challenge {
    var copy = self
    copy.note = note
    return copy
  }
}

/// Either a signature, a passphrase, or the wish to use the fingerprint reader.
package struct Proof: Codable, Equatable {
  package let id: UUID
  /// 64 bytes from Touch ID. From a security key or Windows Hello in DER, as they return it.
  var signature: Data?
  /// What a security key or Windows Hello signed together with the hash of the client data.
  var authenticatorData: Data?
  /// As UTF-8.
  var passphrase: Data?
  /// True if the service should ask the fingerprint reader now. This proves nothing itself.
  var finger: Bool?
  /// The key for each entry, in the order of `locks`.
  package let keys: [Data]

  package init(id: UUID, signature: Data, authenticatorData: Data? = nil, keys: [Data]) {
    self.id = id
    self.authenticatorData = authenticatorData
    self.signature = signature
    self.keys = keys
  }

  package init(id: UUID, passphrase: Data, keys: [Data]) {
    self.id = id
    self.passphrase = passphrase
    self.keys = keys
  }

  package init(id: UUID, finger: Bool, keys: [Data]) {
    self.id = id
    self.finger = finger
    self.keys = keys
  }
}

/// Versioned JSON with exactly one accepted spelling. Anything that would not be written the same
/// way again is refused, which covers unknown fields, repeated fields and newer versions.
package enum Wire {
  package static let limit = 1_048_576
  /// A website's reply can have 1 MiB before it is wrapped in a message.
  private static func limit<Body>(_ type: Body.Type) -> Int {
    type == ServiceMessage.self ? 4 * limit : limit
  }
  private struct Envelope<Body: Codable>: Codable {
    let version: Int
    let body: Body
  }

  package static func encode<Body: Codable>(_ body: Body) throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    let data = try encoder.encode(Envelope(version: 1, body: body))
    guard data.count <= limit(Body.self) else { throw Failure("Message is too large") }
    return data
  }

  package static func decode<Body: Codable>(_ type: Body.Type, from data: Data) throws -> Body {
    guard data.count <= limit(type),
      let envelope = try? JSONDecoder().decode(Envelope<Body>.self, from: data),
      envelope.version == 1, let again = try? encode(envelope.body), again == data
    else { throw Failure("Unsupported message") }
    return envelope.body
  }
}

/// The service may or may not have acted on the message.
package struct Unanswered: Error, CustomStringConvertible {
  package init() {}
  package let description = "The secret service did not answer. Run secret service status"
}
