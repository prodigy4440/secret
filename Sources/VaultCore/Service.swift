#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
import Foundation

/// The caller, as reported by the system. Never taken from a message.
package struct Peer: Hashable {
  package let uid: UserID
  package let connection: UUID
  /// The process at the other end, if known. It only leads to its terminal.
  package let process: Int32?

  package init(uid: UserID, connection: UUID, process: Int32? = nil) {
    self.uid = uid
    self.connection = connection
    self.process = process
  }

  package static func == (a: Peer, b: Peer) -> Bool { a.uid == b.uid && a.connection == b.connection }
  package func hash(into hasher: inout Hasher) {
    hasher.combine(uid)
    hasher.combine(connection)
  }
}

/// Decides every request for isolated entries. Knows nothing about how messages arrive.
package final class Service: @unchecked Sendable {
  package struct Pending {
    let request: ServiceRequest
    private(set) var challenge: Challenge
    private(set) var statement: Data
    let keys: UserKeys
    /// The entries as the user approved them, in request order. Empty for a damaged entry.
    let entries: [Vault.Entry]
    let fingerprints: [Data]
    /// For an agent's request.
    let grant: AccessRule?
    /// Covered by an earlier approval, so it needs no fingerprint.
    let leased: Bool
    /// The user was told that an earlier identical change may have happened.
    let warned: Bool
    /// Names of entries that need no approval, because the user opened them.
    let open: Set<String>
    /// Names of entries that an earlier approval in this terminal covers.
    let inSession: Set<String>
    let terminal: Terminal?
    /// Names of entries that this approval also covers from now on, as the prompt says.
    let opening: Set<String>
    let ended: Ended
    /// What the prompt said about each entry, or about the default.
    let limits: [Limits]
    let notices: [Notice]
    /// Credentials that only the older files have, if those will be deleted, and whether that is all.
    let leftBehind: [String]
    let knowsOldFiles: Bool
    /// What clearing them would clear.
    let alerts: AlertReport
    /// What is wrong with the entry that will be deleted or set aside.
    let problem: DamagedEntry?
    /// Where the user is asked in a terminal, an agent's request waits for `secret approve`.
    var isForAgent = false
    /// After the user approved such a request: what opens its entry, until the agent's side goes on.
    var approved: [Data]?
    /// The connection of the user who is deciding about it.
    var reader: Peer?
    var isUndecided: Bool { isForAgent && approved == nil }
    var setsAside: Bool { problem?.reason == .unreadable || problem?.reason == .settings }
    /// Whether its approval would also cover later uses.
    var isLasting: Bool {
      approved != nil || !opening.isEmpty || (!leased && (grant?.minutes ?? 0) > 0 && request.usesWeb)
    }
    var isFree: Bool { !entries.isEmpty && open.count + inSession.count == entries.count }
    var needsNoApproval: Bool { leased || isFree }

    /// The same prompt, which now also says what went wrong.
    func asked(again note: String, uid: UserID) throws -> Pending {
      var copy = self
      copy.challenge = challenge.asked(again: note)
      copy.statement = try Approval.statement(
        copy.challenge, request: Wire.encode(ClientMessage.request(request)), uid: uid)
      return copy
    }
  }
  package enum Reply {
    case now(ServiceMessage)
    /// Runs without the lock, so a slow website cannot hold up other requests.
    case later(() async -> ServiceMessage)
  }

  /// Every prompt about one entry fits with names up to this length, so none can get stuck.
  package static let maximumName = 80
  private static let maximumWaiting = 4
  private static let pageSize = 262_144
  private static let maximumRead = 131_072
  private static let moveSeconds: TimeInterval = 120
  private static let exportSeconds: TimeInterval = 300
  private static let nextValueSeconds: TimeInterval = 60
  /// However slowly the values are read.
  private static let longestExportSeconds: TimeInterval = 1800
  private static let proposalSeconds: TimeInterval = 300
  /// After the passphrase, on a computer that cannot tell whether the user is still there.
  private static let unknownSeconds: TimeInterval = 900

  let vault: Vault
  let web: Web
  /// Seconds that keep counting during sleep, and that changing the date cannot move.
  let uptime: () -> TimeInterval
  /// The calendar date, which grants use because they last for days.
  let date: () -> Date
  private let maximumEntries: Int
  let lock = NSLock()
  var leases = Leases()
  private var sessions = Sessions()
  let computer: any Computer
  private let presences = Presences()
  /// If the computer takes long to say who is there: what it said, for the work that has the lock now.
  private var answers: [UserID: Bool?] = [:]
  /// The users that `checkPresence` has asked about without an answer so far.
  private var unanswered: Set<UserID> = []
  /// How long the computer had slept when that was last checked.
  private var slept: Double
  /// How often approvals were ended. An approval that was asked for before that opens nothing.
  struct Ended: Equatable {
    var sleeps = 0
    var locks = 0
  }
  private var sleeps = 0
  private var locks: [UserID: Int] = [:]
  /// Called when there is something that has to end when the user leaves. Then `checkPresence` has to be
  /// called every few seconds, until it returns false.
  package var watch: (() -> Void)?
  /// The browsers that are connected now.
  var links: [Peer: BrowserLink] = [:]
  /// Web requests under way for each user.
  var running: [UserID: Int] = [:]
  /// Changes that are on their way to a website, by attempt.
  var sending: [String: (uid: UserID, grant: AccessRule)] = [:]
  /// Changes sent on a connection that is still open.
  var changes: [Peer: [UUID: Change]] = [:]
  private struct Quiet {
    struct Line: Hashable {
      let kind: String
      let name: String
      let result: String
      var isUse: Bool { result == "success" && (kind.hasSuffix(" open") || kind.hasSuffix(" session")) }
    }
    static let maximumLines = 1000
    var day: Int
    var lines = 0
    /// Not written yet. If the service stops, they are lost. Notices are always saved.
    var counts: [Line: Int] = [:]
    var since: TimeInterval = 0

    /// A use without an approval always keeps its name. Of the rest, only the most frequent do.
    func lines(of counts: [Line: Int]) -> [(action: String, name: String, result: String, counted: [Line])] {
      let sorted = counts.sorted {
        ($0.key.isUse ? 0 : 1, -$0.value, $0.key.name, $0.key.kind, $0.key.result)
          < ($1.key.isUse ? 0 : 1, -$1.value, $1.key.name, $1.key.kind, $1.key.result)
      }
      let kept = sorted.prefix(max(20, sorted.filter(\.key.isUse).count)), rest = sorted.dropFirst(kept.count)
      let lines = kept.map { ("times/\($0.value) \($0.key.kind)", $0.key.name, $0.key.result, [$0.key]) }
      guard !rest.isEmpty else { return lines }
      let total = rest.reduce(0) { $0 + $1.value }
      return lines + [("times/\(total) other", "\(rest.count)-more", "counted", rest.map(\.key))]
    }
  }
  /// The history that a user is reading, until the last page.
  var shown: [Peer: Data] = [:]
  private var shownOrder: [Peer] = []
  private var quiet: [UserID: Quiet] = [:]
  var pending: [Peer: Pending] = [:] {
    didSet {
      var expiry = pending.mapValues(\.challenge.expires)
      for waiting in pending.values {
        if let reader = waiting.reader { expiry[reader] = waiting.challenge.expires }
      }
      waitingLock.withLock { waiting = expiry }
    }
  }
  /// A copy that can be read while the service is busy.
  private let waitingLock = NSLock()
  private var waiting: [Peer: TimeInterval] = [:]
  /// Those of agents count apart, or an agent could keep the user from approving anything.
  private var refusals = Refusals(), agentRefusals = Refusals()
  /// Entries added on a connection that is still open, as they were saved.
  private var added: [Peer: [String: Data]] = [:]
  /// Copies from an interrupted move that an approved one may still compare, as they were then.
  private var leftover: [Peer: [String: Data]] = [:]
  /// How freely each credential of an approved move may open.
  private var arriving: [Peer: [String: Limits]] = [:]
  /// Entries released by an approved move, as they were then.
  private var moving: [Peer: (entries: [String: Data], deadline: TimeInterval)] = [:]
  /// Alerts about backups that the user has not approved yet.
  var backups: [Peer: (old: Uses?, new: Uses)] = [:]
  /// Entries that an approved backup may still open, as they were then.
  private var exporting: [Peer: (entries: [String: Data], deadline: TimeInterval, end: TimeInterval)] = [:]
  /// Changes that wait for an administrator, with the only code that confirms each one.
  /// `shown` is the administrator's connection that asked what it is.
  private var proposals: [UserID: Proposed] = [:]
  private struct Proposed {
    let change: Prepared
    let code: String
    let deadline: TimeInterval
    /// Found out when the user proposed it, because the vault may be locked later.
    let replaced: SecurityKey.Kind?
    /// The connection that prepared it.
    let connection: UUID
    var shown: Peer?
  }
  private enum Prepared {
    case change(Proposal)
    /// Only what will be saved, never the passphrase itself.
    case passphrase(SavedPassphrase)
    /// Without a chip: a new vault, or a new passphrase for it.
    case create(PassphraseLock), lock(PassphraseLock)

    var action: ProposedChange.Action {
      switch self {
      case .change(.signing(_, _, let kind)): return .newKey(kind)
      case .change(.removeSigning): return .removeKey
      case .change(.removePassphrase): return .removePassphrase
      case .change(.finger): return .newFinger
      case .change(.removeFinger): return .removeFinger
      case .change(.downgrade): return .downgrade
      case .create, .change(.create): return .newVault
      case .passphrase, .lock, .change(.passphrase): return .newPassphrase
      }
    }
  }
  /// When a passphrase last opened each vault.
  private var opened: [UserID: TimeInterval] = [:]
  /// Users whose passphrase is being checked or prepared, one at a time for each.
  private var deriving: Set<UserID> = []
  /// Wrong passphrases in a row, and when the next one can be tried.
  private var tries: [UserID: (wrong: Int, next: TimeInterval)] = [:]
  /// Whether the fingerprint reader is being asked. There is one for all users.
  private var isReading = false
  /// Whose reading was the last, and who found the reader busy and may still come back. Of these, everybody
  /// else goes first, so that nobody can keep the reader from the others.
  private var lastReader: UserID?
  private var missedReader: [UserID: TimeInterval] = [:]
  private let started: TimeInterval
  /// Tests use the lowest cost, and look around during a check.
  var costs: ((SavedPassphrase.Cost) -> TimeInterval) -> SavedPassphrase.Cost = SavedPassphrase.Cost.chosen
  var checking: () -> Void = {}
  /// Rejected requests logged in the current minute, so they cannot flood the history.
  private var rejected: [UserID: (minute: Int, count: Int, day: Int, total: Int)] = [:]

  package init(
    vault: Vault, web: Web, clock: @escaping () -> TimeInterval, date: @escaping () -> Date,
    maximumEntries: Int, computer: any Computer
  ) {
    self.computer = computer
    slept = computer.secondsAsleep()
    self.vault = vault
    self.web = web
    self.date = date
    uptime = clock
    started = clock()
    self.maximumEntries = maximumEntries
  }

  package func handle(_ data: Data, from peer: Peer, reply: @escaping (Data) -> Void) {
    let message = Result { try Wire.decode(ClientMessage.self, from: data) }
    let isKeptEnough = (try? message.get()).map(Self.isKeptEnough) ?? true
    let next = locked(asking: [peer.uid], after: uptime() - (isKeptEnough ? 2 : 0)) { () -> Reply in
      writeCounts(uid: peer.uid)
      do { return try answer(to: message.get(), from: peer) } catch { return .now(Self.failure(error)) }
    }
    switch next {
    case .now(let message): reply(Self.encode(message))
    case .later(let work): Task { reply(Self.encode(await work())) }
    }
  }

  /// Waits for the answer.
  package func handle(_ data: Data, from peer: Peer) -> Data {
    let done = DispatchSemaphore(value: 0)
    var answer = Data()
    handle(data, from: peer) {
      answer = $0
      done.signal()
    }
    done.wait()
    return answer
  }

  static func failure(_ error: Error) -> ServiceMessage {
    switch error {
    case let error as Denied: return .failed(error.description, denied: true)
    case let error as Failure: return .failed(error.description, denied: false)
    // Unexpected errors can carry paths or other details, so do not pass them on.
    default: return .failed("The service could not finish this request", denied: false)
    }
  }

  private static func encode(_ message: ServiceMessage) -> Data {
    let tooLarge = ServiceMessage.failed("The reply is too large", denied: false)
    return (try? Wire.encode(message)) ?? (try? Wire.encode(tooLarge)) ?? Data()
  }

  package func disconnected(_ peer: Peer) {
    lock.lock()
    defer { lock.unlock() }
    dropExpired()
    refuse(peer)
    // Whatever approves it now, such as a finger on the reader, the user no longer sees what it is for.
    for (agent, waiting) in pending where waiting.reader == peer && waiting.isUndecided { refuse(agent) }
    added[peer] = nil
    leftover[peer] = nil
    arriving[peer] = nil
    moving[peer] = nil
    exporting[peer] = nil
    backups[peer] = nil
    changes[peer] = nil
    shown[peer] = nil
    drop(browser: peer)
    // What an administrator did for a user on this connection has that user's number.
    if peer.uid == 0 {
      for other in pending.keys where other.connection == peer.connection { refuse(other) }
    }
    leases.end(connection: peer.connection)
  }

  /// Whether the user is being asked something on this connection.
  package func isWaiting(_ peer: Peer) -> Bool {
    waitingLock.withLock {
      waiting.contains { other, end in
        // An administrator is asked about a user.
        (other == peer || peer.uid == 0 && other.connection == peer.connection) && uptime() < end
      }
    }
  }

  // MARK: When the user leaves

  /// Returns whether there is still something to watch.
  package func checkPresence() -> Bool {
    guard computer.takesLongToAsk else { return locked(knowing: [:]) { !watched.isEmpty } }
    let start = uptime(), all = DispatchGroup()
    let users = locked(knowing: [:]) { () -> Set<UserID> in
      let users = watched.subtracting(unanswered)
      unanswered.formUnion(users)
      return users
    }
    // Each answer counts as soon as it is there, whatever happens to the others.
    for uid in users {
      all.enter()
      Thread.detachNewThread { [self] in
        locked(asking: [uid], after: start) { _ = unanswered.remove(uid) }
        all.leave()
      }
    }
    // An answer never takes that long. If one does, nobody can tell whether that user is there.
    _ = all.wait(timeout: .now() + 2)
    let late = lock.withLock { unanswered }
    return locked(knowing: Dictionary(uniqueKeysWithValues: late.map { ($0, nil) })) { !watched.isEmpty }
  }

  /// Takes the lock, and first of all ends what has to end. Where asking takes long, it is about these users
  /// only, and comes before the lock. `checkPresence` looks after everybody else.
  private func locked<Answer>(
    asking users: Set<UserID>, after time: TimeInterval, _ work: () -> Answer
  ) -> Answer {
    var found: [UserID: Bool?] = [:]
    if computer.takesLongToAsk {
      for uid in users {
        found.updateValue(presences.isPresent(uid, after: time, computer, now: uptime), forKey: uid)
      }
    }
    return locked(knowing: found, work)
  }

  private func locked<Answer>(knowing found: [UserID: Bool?], _ work: () -> Answer) -> Answer {
    lock.withLock {
      answers = found
      defer {
        answers = [:]
        endForgottenVisits()
      }
      dropExpired()
      endIfAway()
      return work()
    }
  }

  private func isPresent(_ uid: UserID) -> Bool? {
    computer.takesLongToAsk ? answers[uid] ?? nil : computer.isPresent(uid)
  }

  /// Whether it is enough to know who was there two seconds ago: for pages, and for messages that come in
  /// large numbers after one approval. Everything else needs a new answer.
  private static func isKeptEnough(_ message: ClientMessage) -> Bool {
    switch message {
    case .status, .waiting, .cancel, .agentRequests, .forAgent(_, .waiting), .browser, .request(.list),
      .request(.grants), .request(.history), .request(.add),
      .request(.reopen), .request(.verify):
      return true
    default: return false
    }
  }

  /// Releases keep what v0.7.0 does with the approvals of agents.
  private var watched: Set<UserID> {
    let asked = pending.filter { $0.value.isLasting }.map(\.key.uid)
    return sessions.users.union(vault.sealing ? leases.users.union(asked) : [])
      .union(vault.openWithoutChip.filter { !vault.hasOpenCredentials(uid: $0) })
  }

  /// Ends what the user approved for a while, if they may have left since the last check.
  private func endIfAway() {
    let now = computer.secondsAsleep()
    let hasSlept = now - slept > 1
    if hasSlept { sleeps += 1 }
    slept = now
    // Finding them reads the state of many files.
    let watched = watched
    guard !watched.isEmpty else { return }
    sessions.clean(now: uptime(), computer)
    leases.clean(now: uptime())
    for uid in watched where hasSlept || !computer.takesLongToAsk || answers.keys.contains(uid) {
      let isPresent = isPresent(uid)
      guard hasSlept || isPresent != true else { continue }
      endApprovals(uid: uid)
      if !hasSlept, isPresent == nil, computer.staysOpenIfUnknown, let start = opened[uid],
        uptime() < start + Self.unknownSeconds
      {
        continue
      }
      if !vault.hasOpenCredentials(uid: uid) { lockWithoutChip(uid) }
    }
  }

  private func ended(_ uid: UserID) -> Ended { Ended(sleeps: sleeps, locks: locks[uid] ?? 0) }

  /// Whether an approval may also cover later uses.
  func canLast(_ waiting: Pending, uid: UserID) -> Bool {
    !vault.sealing || waiting.ended == ended(uid)
  }

  private func endApprovals(uid: UserID) {
    locks[uid, default: 0] += 1
    sessions.end(uid: uid)
    leases.end(uid: uid)
    for (peer, waiting) in pending where peer.uid == uid && waiting.approved != nil {
      refuse(peer, counting: false)
    }
  }

  /// Forgets the only key that opens the vault. With a chip there is nothing to forget.
  private func lockWithoutChip(_ uid: UserID) {
    guard vault.openWithoutChip.contains(uid) else { return }
    for peer in pending.keys where peer.uid == uid { refuse(peer, counting: false) }
    vault.lock(uid: uid)
  }

  /// After something was approved for a while.
  func startWatching() { if !watched.isEmpty { watch?() } }

  /// Whatever a message changed, an open vault without a chip must be locked when the user leaves.
  private func watchOpenVaults() { if !vault.openWithoutChip.isEmpty { startWatching() } }

  // MARK: Requests

  private func answer(to message: ClientMessage, from peer: Peer) throws -> Reply {
    defer { watchOpenVaults() }
    do {
      if case .asUser(let uid, let inner) = message { return try administer(uid, inner, from: peer) }
      return try respond(to: message, from: peer)
    } catch is Locked {
      var uid = peer.uid
      if case .asUser(let user, _) = message { uid = user }
      return .now(.locked(try vault.locks(uid: uid)))
    }
  }

  /// Off a Mac, setup runs completely as root. The user's `secret` is an ordinary process there, which another
  /// program of the user can control, so nothing it says may become a way to approve.
  private func administer(_ uid: UserID, _ message: ClientMessage, from peer: Peer) throws -> Reply {
    guard !computer.usesTouchID else { throw Failure("Unsupported message") }
    guard peer.uid == 0, uid != 0 else { throw Denied("Only an administrator can set up approvals") }
    let user = Peer(uid: uid, connection: peer.connection)
    switch message {
    case .request(.propose(let change)): return try propose(change, from: user)
    case .proof:
      guard pending[user]?.request.isProposal == true else {
        throw Denied("No approval is waiting, or it expired")
      }
      return try respond(to: message, from: user)
    case .status, .request(.ways), .cancel, .waiting, .askingForPassphrase, .notTyped, .unlock:
      return try respond(to: message, from: user)
    case .proposal(uid, _), .confirm(uid, _): return try respond(to: message, from: peer)
    default: throw Failure("Unsupported message")
    }
  }

  private func respond(to message: ClientMessage, from peer: Peer) throws -> Reply {
    switch message {
    case .cancel:
      refuse(peer)
      endVisits(askedBy: peer)
      return .now(.done)
    case .proof where pending[peer]?.isForAgent == true:
      refuse(peer)
      throw Denied("Only the user can approve this, with secret approve")
    case .proof(let proof): return try approve(proof, from: peer)
    case .unlocked where pending[peer]?.needsNoApproval == false:
      // Like `cancel`, or a program could end prompts without being slowed down.
      refuse(peer)
      throw Denied("This needs an approval first")
    case .unlocked(let id, let keys):
      return try finish(from: peer) { waiting in
        guard waiting.challenge.id == id,
          keys.count == waiting.challenge.locks.count
        else { throw Denied("This needs an approval first") }
        return try vault.entryKeys(keys, for: waiting.entries, uid: peer.uid)
      }
    case .waiting:
      guard let waiting = pending[peer], isAllowed(waiting, uid: peer.uid) else {
        throw Denied("No approval is waiting, or it expired")
      }
      return .now(waiting.isUndecided ? .notYet : .done)
    case .agentRequests: return .now(try agentRequests(uid: peer.uid))
    case .forAgent(let id, let message): return try decide(id, message, from: peer)
    case .carryOut:
      guard computer.usesTerminal else { throw Failure("Unsupported message") }
      guard let waiting = pending[peer], let keys = waiting.approved else {
        refuse(peer)
        throw Denied("This needs an approval first")
      }
      pending[peer] = nil
      return try carryOut(waiting, from: peer) { keys }
    case .status: return .now(try status(peer))
    case .open(let keys):
      guard keys.count <= 4, keys.allSatisfy({ $0.count == 32 }) else {
        throw Failure("Unsupported message")
      }
      try vault.unlock(with: keys, uid: peer.uid)
      return .now(.done)
    case .askingForPassphrase:
      guard try !vault.hasChip(uid: peer.uid) else { throw Failure("There is no passphrase to open") }
      try checkRefusals(peer.uid)
      let wait = try passphraseWait(peer.uid)
      guard wait == 0 else { throw Self.tooMany(wait) }
      return .now(.done)
    case .notTyped:
      if try !vault.hasChip(uid: peer.uid) { countRefusal(uid: peer.uid) }
      return .now(.done)
    case .unlock(let passphrase): return try unlock(passphrase, from: peer)
    case .proposal(let uid, let code):
      let proposed = try proposal(code, of: uid, for: peer)
      proposals[uid]?.shown = peer
      return .now(
        .change(ProposedChange(action: proposed.change.action, code: code, replaced: proposed.replaced)))
    case .confirm(let uid, let code): return .now(try confirm(code, for: uid, from: peer))
    case .asUser: throw Failure("Unsupported message")
    case .browser(let message):
      // Elsewhere, nothing shows yet that a browser has started the helper.
      guard computer.usesTouchID else { throw Failure("Browsers can only be connected on a Mac for now") }
      return try answer(message, from: peer)
    case .request(.propose(let change)):
      // On a Mac the verified `secret` proposes for itself. Elsewhere the user's half is not trusted to.
      guard computer.usesTouchID else {
        throw Denied("Only an administrator can set up approvals. Run \(Words.enroll)")
      }
      return try propose(change, from: peer)
    case .request(.lock):
      // First of all, because a problem with the files must not stop it.
      endApprovals(uid: peer.uid)
      // A screen that locks itself does not end a long backup, but the user can.
      for other in exporting.keys where other.uid == peer.uid { exporting[other] = nil }
      defer { lockWithoutChip(peer.uid) }
      guard (try? vault.isSealed(uid: peer.uid)) != nil, vault.isEnrolled(uid: peer.uid) else {
        return .now(.done)
      }
      do { try recordQuietly("lock", [], "success", uid: peer.uid) } catch is Locked {} catch {
        return .now(.warning("Everything has ended, but this could not be written to the history", .done))
      }
      return .now(.done)
    case .request(let request):
      _ = try vault.keys(uid: peer.uid)
      // First of all, so that no answer comes before it.
      try saveAlert(about: request, from: peer)
      try vault.checkReady(for: request, uid: peer.uid)
      if case .openInBrowser(let login, let browser) = request {
        try checkNames(request)
        return try openPage(request, login: login, in: browser, from: peer)
      }
      if case .use(let use) = request, use.how.isSignIn {
        return use.how == .signIn
          ? try signIn(request, use, from: peer) : .now(try askForCode(request, use, from: peer))
      }
      if let reply = try answer(request, from: peer) { return .now(reply) }
      return .now(try ask(request, from: peer))
    }
  }

  /// `peer` is the connection that asked, also if the user approves on another one.
  func approve(_ proof: Proof, from peer: Peer) throws -> Reply {
    if proof.finger != nil { return try askReader(proof, from: peer) }
    if proof.passphrase != nil { return try checkPassphrase(proof, from: peer) }
    if pending[peer]?.request.isProposal == true { return .now(try finishProposal(proof, from: peer)) }
    return try finish(from: peer) { try check(proof, for: $0, from: peer) }
  }

  private func status(_ peer: Peer) throws -> ServiceMessage {
    // Root cannot have credentials. It asks during an update, about all users.
    if peer.uid == 0 {
      return .status(version: version, enrolled: false, entries: try vault.readable())
    }
    guard vault.isEnrolled(uid: peer.uid) else {
      return .status(version: version, enrolled: false, entries: 0)
    }
    return .status(version: version, enrolled: true, entries: try vault.count(uid: peer.uid))
  }

  // MARK: Changes that an administrator confirms

  private func propose(_ change: Proposal, from peer: Peer) throws -> Reply {
    let uid = peer.uid
    if case .create(let data) = change {
      guard uid != 0, vault.sealing else { throw Failure("Unsupported message") }
      try checkCanCreate(uid)
      return try prepare(data, from: peer) { bytes, cost in
        .create(try PassphraseLock(P256.KeyAgreement.PrivateKey(), passphrase: bytes, cost: cost, number: 1))
      }
    }
    guard uid != 0, try vault.isSealed(uid: uid) else {
      throw Failure("The service is not set up for this user")
    }
    // Damaged settings must not stop the change that repairs them.
    do { _ = try vault.keys(uid: uid) } catch let error as Locked { throw error } catch {}
    try vault.checkReady(for: .propose(change), uid: uid)
    switch change {
    case .create: throw Failure("Unsupported message")
    case .signing(let key, let handle, let kind?):
      guard computer.securityKeys.contains(kind) else {
        throw Failure("This computer cannot use a security key or Windows Hello for approvals")
      }
      guard SecurityKey.isKey(key), (1...SecurityKey.maximumID).contains(handle.count) else {
        throw Failure("Unsupported message")
      }
      return .now(try askNewKey(change, key: key, credential: handle, kind: kind, from: peer))
    case .signing(let key, let handle, nil):
      guard computer.signs(with: nil) else { throw Failure("This computer has no Touch ID") }
      guard try vault.hasChip(uid: uid) else { throw Failure("Touch ID needs a security chip") }
      guard key.count == 65, (1...4096).contains(handle.count) else {
        throw Failure("Unsupported message")
      }
    case .passphrase(let data):
      // Damaged settings are repaired by this, so they are not read here.
      guard let old = try vault.passphraseLock(uid: uid) else {
        return try prepare(data, from: peer) { .passphrase(try SavedPassphrase($0, cost: $1)) }
      }
      guard let key = try vault.softwareKey(uid: uid) else { throw Locked() }
      return try prepare(data, from: peer) {
        .lock(try PassphraseLock(key, passphrase: $0, cost: $1, number: old.number + 1))
      }
    case .finger:
      guard computer.reader != nil else {
        throw Failure("This computer cannot use a fingerprint reader for approvals")
      }
      return .now(try askNewFinger(from: peer))
    case .removeSigning, .removePassphrase, .removeFinger:
      try vault.checkCanRemove(change, uid: uid, on: computer)
    case .downgrade: try vault.checkTouchID(uid)
    }
    return .now(try proposed(change, from: peer))
  }

  private func waysReply(uid: UserID) throws -> ServiceMessage {
    let ways = try vault.ways(uid: uid)
    if ways.finger { return .waysWithFinger(ways.kind, passphrase: ways.passphrase) }
    if let kind = ways.kind { return .waysWithKey(kind, passphrase: ways.passphrase) }
    return .ways(touchID: ways.signing, passphrase: ways.passphrase)
  }

  private func proposed(_ change: Proposal, from peer: Peer) throws -> ServiceMessage {
    proposed(.change(change), code: Vault.id(try Wire.encode(change).base64EncodedString()), from: peer)
  }

  /// A new key first signs a challenge like every later one. This shows that it works, that somebody
  /// touched it, and that the client did not send another key by mistake.
  private func askNewKey(
    _ change: Proposal, key: Data, credential: Data, kind: SecurityKey.Kind, from peer: Peer
  ) throws -> ServiceMessage {
    try askNew(
      change, "set up \(kind.name) for approvals",
      keys: UserKeys(
        signing: key, signingHandle: credential, signingKind: kind, unlocking: Data(),
        unlockingHandle: Data()),
      from: peer)
  }

  /// The same for the reader, which also shows that the user has a finger there.
  private func askNewFinger(from peer: Peer) throws -> ServiceMessage {
    try askNew(
      .finger, "set up the fingerprint reader for approvals",
      keys: UserKeys(
        signing: Data(), signingHandle: Data(), finger: true, unlocking: Data(), unlockingHandle: Data()),
      from: peer)
  }

  private func askNew(_ change: Proposal, _ text: String, keys: UserKeys, from peer: Peer) throws
    -> ServiceMessage
  {
    // Refusals do not count here, or a program of the user could keep an administrator from setting up.
    let uid = peer.uid
    guard pending[peer] == nil else { throw Failure("Another approval is still waiting") }
    let request = ServiceRequest.propose(change)
    let challenge = Challenge(
      id: UUID(), text: text, nonce: Self.nonce(), expires: uptime() + request.seconds,
      signingHandle: keys.signingHandle, signingKind: keys.signingKind, takesFinger: keys.finger,
      unlockingHandle: Data(), locks: [])
    let waiting = Pending(
      request: request, challenge: challenge,
      statement: try Approval.statement(
        challenge, request: Wire.encode(ClientMessage.request(request)), uid: uid),
      keys: keys, entries: [], fingerprints: [], grant: nil, leased: false, warned: false, open: [],
      inSession: [],
      terminal: nil, opening: [], ended: ended(uid), limits: [], notices: [], leftBehind: [],
      knowsOldFiles: true, alerts: AlertReport(), problem: nil)
    try record(waiting, "attempt", uid: uid)
    pending[peer] = waiting
    return .challenge(challenge)
  }

  /// The new key signed. An administrator still has to confirm it, as for every way to approve.
  private func finishProposal(_ proof: Proof, from peer: Peer) throws -> ServiceMessage {
    try finishProposal(from: peer) { _ = try check(proof, for: $0, from: peer) }
  }

  private func finishProposal(from peer: Peer, _ approve: (Pending) throws -> Void) throws -> ServiceMessage {
    // Removed first, so an approval can never be tried twice.
    guard let waiting = pending.removeValue(forKey: peer), case .propose(let change) = waiting.request else {
      throw Denied("No approval is waiting, or it expired")
    }
    let uid = peer.uid
    do {
      try approve(waiting)
      return try proposed(change, from: peer)
    } catch {
      try? record(waiting, error is Denied ? "denied" : "failed", uid: uid)
      throw error
    }
  }

  private func proposed(_ change: Prepared, code: String, from peer: Peer) -> ServiceMessage {
    let uid = peer.uid
    var replaced: SecurityKey.Kind?
    if case .newKey = change.action, !computer.usesTouchID { replaced = (try? vault.ways(uid: uid))?.kind }
    proposals[uid] = Proposed(
      change: change, code: code, deadline: uptime() + Self.proposalSeconds, replaced: replaced,
      connection: peer.connection)
    return .proposed(code: code)
  }

  private func checkCanCreate(_ uid: UserID) throws {
    // On a computer with a chip, a key outside it would only be weaker.
    guard !computer.hasChip else { throw Failure("This computer has a security chip, so use that") }
    try vault.checkCanCreate(uid: uid)
  }

  private func prepare(
    _ passphrase: Data, from peer: Peer, make: @escaping ([UInt8], SavedPassphrase.Cost) throws -> Prepared
  ) throws -> Reply {
    let uid = peer.uid
    guard let text = String(data: passphrase, encoding: .utf8) else { throw Failure("Unsupported message") }
    var bytes = try Passphrase.bytes(text)
    try startDeriving(uid)
    return .later { [self] in
      defer { Derivation.clear(&bytes) }
      let saved = Result {
        try make(bytes, costs(SavedPassphrase.Cost.seconds))
      }
      return lock.withLock {
        deriving.remove(uid)
        do {
          let change = try saved.get()
          let content: Data
          switch change {
          case .passphrase(let saved): content = try Wire.encode(saved)
          case .create(let lock), .lock(let lock): content = lock.file
          case .change: throw Failure("Unsupported message")
          }
          // The salt is part of it, so the code does not help to guess the passphrase.
          return proposed(change, code: Vault.id(content.base64EncodedString()), from: peer)
        } catch { return Self.failure(error) }
      }
    }
  }

  private func startDeriving(_ uid: UserID) throws {
    guard deriving.insert(uid).inserted else {
      throw Failure("Another passphrase is being checked. Try again in a moment")
    }
  }

  private func proposal(_ code: String, of uid: UserID, for peer: Peer) throws -> Proposed {
    guard peer.uid == 0 else { throw Denied("Only an administrator can confirm this") }
    guard let proposed = proposals[uid], uptime() < proposed.deadline, code == proposed.code,
      computer.usesTouchID || proposed.connection == peer.connection
    else { throw Denied("This change was not prepared, or it expired") }
    return proposed
  }

  private func confirm(_ code: String, for uid: UserID, from peer: Peer) throws -> ServiceMessage {
    let proposed = try proposal(code, of: uid, for: peer)
    // On a Mac, only the real `secret` can propose something, and it makes the key itself.
    guard computer.usesTouchID || proposed.shown == peer else {
      throw Denied("The administrator was not shown what this changes")
    }
    proposals[uid] = nil
    switch proposed.change {
    case .passphrase(let saved):
      try vault.checkReady(for: .propose(.removePassphrase), uid: uid)
      try vault.replacePassphrase(saved, uid: uid)
      tries[uid] = (0, 0)
      wayChanged(uid)
    case .create(let lock):
      try checkCanCreate(uid)
      try vault.create(lock, uid: uid)
      tries[uid] = nil
    case .lock(let lock):
      let isComplete = try vault.replace(lock, uid: uid)
      wasRight(uid)
      wayChanged(uid)
      guard isComplete else {
        return .warning(
          "The new passphrase works, but its second copy is missing. The next start tries again", .done)
      }
    case .change(.passphrase), .change(.create): throw Failure("Unsupported message")
    case .change(.finger):
      try vault.checkReady(for: .propose(.finger), uid: uid)
      try vault.useFinger(uid: uid)
      wayChanged(uid)
    case .change(let change) where [.removeSigning, .removePassphrase, .removeFinger].contains(change):
      try vault.checkReady(for: .propose(change), uid: uid)
      try vault.remove(change, uid: uid, on: computer)
      wayChanged(uid)
    case .change(let change) where change == .downgrade:
      try vault.checkReady(for: .propose(change), uid: uid)
      try vault.prepareDowngrade(uid: uid)
      for (peer, waiting) in pending where peer.uid == uid && waiting.request.changesVault {
        pending[peer] = nil
        try? record(waiting.request, grant: waiting.grant, "denied", uid: uid)
      }
      try? vault.record("downgrade", ["service"], "success", uid: uid)
    case .change(.signing(let key, let handle, let kind)):
      try vault.replaceSigning(key, handle: handle, kind: kind, uid: uid)
      wayChanged(uid)
    case .change: throw Failure("Unsupported message")
    }
    return .done
  }

  /// Prompts and approvals from before end, because they belong to the old way.
  private func wayChanged(_ uid: UserID) {
    endApprovals(uid: uid)
    for (peer, waiting) in pending where peer.uid == uid {
      pending[peer] = nil
      try? record(waiting, "denied", uid: uid)
    }
    try? vault.record("enroll", ["service"], "success", uid: uid)
  }

  // MARK: Entries

  /// Handles requests that need no approval. Returns nil for the others.
  private func answer(_ request: ServiceRequest, from peer: Peer) throws -> ServiceMessage? {
    switch request {
    case .list(let after): return try page(after: after, uid: peer.uid)
    case .history(let skip):
      return try history(skip: skip, for: peer)
    case .grants(let after): return try grantPage(after: after, uid: peer.uid)
    case .revoke(let filter): return try revoke(filter, uid: peer.uid)
    case .settle(let receipt):
      try settle(receipt, from: peer)
      return .done
    case .downgradePlan: return .downgrade(try vault.downgradePlan(uid: peer.uid))
    case .leftBehind: return .names(try vault.namesLeftBehind(uid: peer.uid))
    case .cancelDowngrade:
      try allowed(request, uid: peer.uid) {
        guard vault.isPrepared(uid: peer.uid) else { throw Failure("Nothing was prepared") }
      }
      return try logged(request, uid: peer.uid) {
        try vault.cancelDowngrade(uid: peer.uid)
        return .done
      }
    case .forgetOld:
      try allowed(request, uid: peer.uid) {
        guard let sealed = try vault.open(peer.uid) else { throw Failure("Nothing to delete") }
        // These files also show that v0.7.0 was started.
        try vault.checkNoticed(sealed, peer.uid)
      }
      // They could have the only copy of something, and any program can ask for this.
      guard try !vault.hasOldFiles(uid: peer.uid) else { return nil }
      return try logged(request, uid: peer.uid) {
        try vault.forgetOld(uid: peer.uid)
        return .done
      }
    case .defaultLimits: return .limits(try vault.defaultLimits(uid: peer.uid))
    case .ways: return try waysReply(uid: peer.uid)
    case .browsers: return try browsers(uid: peer.uid)
    case .removeBrowser(let name):
      return try logged(request, uid: peer.uid) {
        try removeBrowser(name, uid: peer.uid)
        return .done
      }
    case .notices: return .notices(try vault.notices(uid: peer.uid))
    case .alerts:
      let alerts = try vault.alerts(uid: peer.uid)
      return .alerts(
        alerts.notices, dropped: alerts.dropped, lost: alerts.lost, unreadable: !alerts.isComplete)
    case .setDefault(let limits):
      try vault.checkModern(uid: peer.uid)
      try check(limits)
      let old = try vault.defaultLimits(uid: peer.uid)
      guard limits.tightens(old) else { return nil }
      guard limits != old else { return .done }
      return try logged(request, uid: peer.uid) {
        try vault.setDefault(limits, uid: peer.uid)
        return .done
      }
    default: break
    }
    try checkNames(request)
    switch request {
    case .limit(let name, let limits):
      let entry = try allowed(request, uid: peer.uid) {
        try vault.checkModern(uid: peer.uid)
        let entry = try vault.entry(name, uid: peer.uid)
        try check(limits, for: entry)
        return entry
      }
      let new = Limits(mode: limits.mode, minutes: limits.minutes, programs: entry.limits.programs)
      guard entry.isComplete, new.tightens(entry.limits) else { return nil }
      guard new != entry.limits else { return .done }
      return try logged(request, uid: peer.uid) {
        try vault.tighten(name, to: new, uid: peer.uid)
        return .done
      }
    case .allowPrograms(let name, let programs, let only):
      let entry = try allowed(request, uid: peer.uid) {
        try vault.checkModern(uid: peer.uid)
        let entry = try vault.entry(name, uid: peer.uid)
        try check(programs, only: only, for: entry)
        return entry
      }
      let new = entry.allowing(programs, only: only)
      guard entry.isComplete, new.tightens(entry.limits) else { return nil }
      guard new != entry.limits else { return .done }
      return try logged(request, uid: peer.uid) {
        try vault.tighten(name, to: new, uid: peer.uid)
        return .done
      }
    case .expire(let name, let date):
      let old = try allowed(request, uid: peer.uid) {
        try vault.checkModern(uid: peer.uid)
        try Self.check(date: date)
        return try vault.expiry(name, uid: peer.uid)
      }
      guard date != old else { return .done }
      return try logged(request, uid: peer.uid) {
        try vault.expire(name, date: date, uid: peer.uid)
        return .done
      }
    case .add(
      let name, let value, let description, let rule, let username, let limits, let expires, let isDecoy,
      let sites):
      do {
        if let limits {
          try checkNew(limits)
          if limits.programs != nil { try vault.checkModern(uid: peer.uid) }
        }
        let approved = arriving[peer]?[name]
        if let approved, limits?.stricter(approved).programs?.isEmpty == true {
          throw Denied("You approved other programs for \(name)")
        }
        if EntryKind(rule: rule) == .code, (limits?.programs ?? approved?.programs) != nil {
          throw Self.codeHasNoPrograms(name)
        }
        if let expires {
          try vault.checkModern(uid: peer.uid)
          guard !expires.isEmpty else { throw Failure("Use a date such as 2027-03-01, or none") }
          try Self.check(date: expires)
        }
        if isDecoy == true {
          try vault.checkModern(uid: peer.uid)
          guard EntryKind(rule: rule) != .code else { throw Failure("A code cannot be a decoy") }
        }
        try check(name, value: value, description: description, rule: rule, username: username)
        if let sites {
          try vault.checkModern(uid: peer.uid)
          guard EntryKind(rule: rule) == .password else { throw Denied("Only a password can have addresses") }
          try sites.check()
        }
        try checkSpace(for: name, uid: peer.uid)
      } catch {
        logRejected(request, "failed", uid: peer.uid)
        throw error
      }
      let approved = arriving[peer]?[name]
      let limits = approved.map { limits?.stricter($0) ?? $0 } ?? limits
      return try logged(request, uid: peer.uid) {
        try add(
          name, value: value, description: description, rule: rule, username: username, sites: sites,
          limits: limits, expires: expires, kind: isDecoy == true ? .decoy : nil, uid: peer.uid)
        added[peer, default: [:]][name] = try vault.entry(name, uid: peer.uid).fingerprint
        return .done
      }
    case .addDecoy(let name):
      _ = try allowed(request, uid: peer.uid) {
        try vault.checkModern(uid: peer.uid)
        try checkSpace(for: name, uid: peer.uid)
      }
      return try logged(request, uid: peer.uid) {
        try add(
          name, value: Decoy.value(for: name), description: "", rule: "touch", username: nil, limits: nil,
          expires: nil, kind: .decoy, uid: peer.uid)
        added[peer, default: [:]][name] = try vault.entry(name, uid: peer.uid).fingerprint
        return .done
      }
    case .reopen(let name):
      let known = [exported(peer), leftover[peer]].first { $0?[name] != nil } ?? added[peer]
      let entry = try unchanged(name, in: known, uid: peer.uid)
      return .lock(
        entry.stored.lock, unlockingHandle: try vault.keys(uid: peer.uid).unlockingHandle)
    case .verify(let name, let value, let key) where leftover[peer]?[name] != nil:
      let known = leftover[peer]
      leftover[peer]?[name] = nil
      let entry = try unchanged(name, in: known, uid: peer.uid)
      guard let approved = arriving[peer]?[name], entry.limits.tightens(approved) else {
        throw Denied("\(name) opens more freely than you approved")
      }
      let key = try vault.entryKeys([key], for: [entry], uid: peer.uid)[0]
      guard try entry.open(with: key).hasSameBytes(as: value) else { throw Failure.differ(name) }
      return .done
    case .verify(let name, let value, let key):
      let entry = try unchanged(name, in: added[peer], uid: peer.uid)
      let key = try vault.entryKeys([key], for: [entry], uid: peer.uid)[0]
      guard try entry.open(with: key).hasSameBytes(as: value) else {
        throw Failure("\(name) was not saved correctly")
      }
      return .done
    case .exportValue(let name, let key):
      let entry = try allowed(request, uid: peer.uid) {
        try unchanged(name, in: exported(peer), uid: peer.uid)
      }
      return try logged(request, uid: peer.uid) {
        let value = try entry.open(with: vault.entryKeys([key], for: [entry], uid: peer.uid)[0])
        // Thousands of values take minutes. If nobody reads on, it ends as early as without this, or a
        // moment after the last value.
        if var export = exporting[peer] {
          export.entries[name] = nil
          export.deadline = max(export.deadline, min(export.end, uptime() + Self.nextValueSeconds))
          exporting[peer] = export
        }
        return entry.details.kind == .decoy ? .decoy(value) : .values([value])
      }
    case .finishMove(let name):
      let entries = moving[peer].flatMap { uptime() < $0.deadline ? $0.entries : nil }
      _ = try allowed(request, uid: peer.uid) { try unchanged(name, in: entries, uid: peer.uid) }
      return try logged(request, uid: peer.uid) {
        moving[peer]?.entries[name] = nil
        try remove(id: Vault.id(name), uid: peer.uid)
        return .done
      }
    default: return nil
    }
  }

  /// Belongs to something that this connection has just done, so it is not another request.
  func continues(_ request: ServiceRequest, from peer: Peer) -> Bool {
    let known: [String: Data]?
    switch request {
    case .limit, .allowPrograms: known = added[peer]
    case .verify(let name, _, _): known = leftover[peer]?[name] == nil ? added[peer] : leftover[peer]
    case .reopen(let name):
      known = [exported(peer), leftover[peer]].first { $0?[name] != nil } ?? added[peer]
    case .exportValue: known = exported(peer)
    case .finishMove: known = moving[peer].flatMap { uptime() < $0.deadline ? $0.entries : nil }
    default: return false
    }
    return request.names.allSatisfy { (try? unchanged($0, in: known, uid: peer.uid)) != nil }
  }

  private func exported(_ peer: Peer) -> [String: Data]? {
    exporting[peer].flatMap { uptime() < $0.deadline ? $0.entries : nil }
  }

  /// Checked before anything is stored, shown or logged.
  private func checkNames(_ request: ServiceRequest) throws {
    switch request {
    case .check, .use, .setDefault, .clearNotices, .decoys, .clearAlerts, .forgetOld, .pairBrowser: return
    case .export(let login, _, let path):
      guard (0...1_000_000).contains(login), !hasHiddenText(path),
        path.hasPrefix("/") || path == ServiceRequest.desktopKeyring
      else {
        throw Failure("Unsupported backup request")
      }
      return
    default: break
    }
    if case .deleteDamaged(let id) = request {
      guard id.wholeMatch(of: #/[0-9a-f]{64}|[0-9a-f]{32}/#) != nil else { throw Failure("Unknown entry") }
      return
    }
    if case .moveIn(let names, let limits) = request {
      guard names.count == limits.count else { throw Failure("Unsupported message") }
      try limits.forEach(checkNew)
    }
    let names = request.names
    guard (1...64).contains(names.count), Set(names).count == names.count else {
      throw Failure("Name each entry once, up to 64 entries")
    }
    for name in names {
      guard name.utf8.count <= Self.maximumName else {
        throw Failure("Isolated entry names can have up to \(Self.maximumName) characters")
      }
      try validate(name)
    }
    if case .read(_, .run(let program, _)) = request {
      // This text appears in the approval, so it must not be able to say anything else.
      guard program.wholeMatch(of: #/[A-Za-z0-9._+-]{1,64}/#) != nil else {
        throw Failure("Unsupported program name")
      }
    }
  }

  /// These requests need no fingerprint, so they work only on the exact entry this connection
  /// has just added or been allowed to move.
  private func unchanged(_ name: String, in known: [String: Data]?, uid: UserID) throws
    -> Vault.Entry
  {
    guard let fingerprint = known?[name] else { throw Denied("This needs an approval first") }
    let entry = try vault.entry(name, uid: uid)
    guard entry.fingerprint == fingerprint else { throw Denied("\(name) has changed") }
    return entry
  }

  private func page(after: String, uid: UserID) throws -> ServiceMessage {
    let all = try vault.listed(uid: uid)
    var page: [IsolatedEntry] = []
    var size = 0
    let rest = all.entries.filter { after.isEmpty || $0.name > after }
    for entry in rest {
      // Quotes and backslashes take twice the space.
      let programs = (entry.programs ?? []).flatMap { [$0.path, $0.identity, "programs"] }
      let sites = entry.sites.map { [$0.start] + $0.signIn } ?? []
      let texts = [entry.name, entry.description, entry.rule, entry.username ?? ""] + programs + sites
      size += 2 * texts.reduce(0) { $0 + $1.utf8.count } + 320
      if size > Self.pageSize && !page.isEmpty { break }
      page.append(entry)
    }
    return .entries(page, damaged: after.isEmpty ? all.damaged : [], more: page.count < rest.count)
  }

  private func checkSpace(for name: String, uid: UserID) throws {
    guard try !vault.contains(name, uid: uid) else { throw Failure("\(name) already exists") }
    let all = try vault.all(uid: uid)
    guard all.entries.count + all.damaged.count < maximumEntries else {
      throw Failure("The service is full")
    }
  }

  private func add(
    _ name: String, value: String, description: String, rule: String, username: String?,
    sites: Sites? = nil, limits: Limits?, expires: String?, kind: Kind? = nil, uid: UserID
  ) throws {
    let now = StoredEntry.Details.now()
    var details = StoredEntry.Details(
      uid: uid, name: name, description: description, rule: rule,
      username: username.flatMap { $0.isEmpty ? nil : $0 }, created: now, modified: now, revision: UUID())
    details.sites = sites
    // v0.7.0 and its files have no kinds.
    if try vault.isSealed(uid: uid) {
      details.kind = kind ?? Kind(rule: rule)
      details.limits = details.kind == .code ? .strictest : try newLimits(name, limits, uid: uid)
    }
    try vault.write(
      StoredEntry(value, details: details, for: vault.keys(uid: uid).unlocking),
      name: name, uid: uid, replacing: false, expires: expires)
  }

  private func newLimits(_ name: String, _ limits: Limits?, uid: UserID) throws -> Limits {
    let normal = try vault.defaultLimits(uid: uid)
    var new = limits?.stricter(normal) ?? normal
    if production(name) { (new.mode, new.minutes) = (.ask, nil) }
    return new
  }

  private func check(
    _ name: String, value: String, description: String, rule: String, username: String?
  ) throws {
    guard !rule.isEmpty else { throw Failure("Isolated entries always need approval") }
    try Self.check(description: description)
    if let username, !username.isEmpty {
      try Self.check(username: username)
      guard EntryKind(rule: rule) == .password else {
        throw Denied("Only a password can have a username")
      }
    }
    if EntryKind(rule: rule) == .code {
      try validate(name)
      _ = try OTP(stored: value)
    } else {
      try BackupEntry(name: name, value: value, description: description, rule: rule).check()
    }
  }

  /// Programs have their own request.
  private func check(_ limits: Limits) throws {
    guard limits.programs == nil else { throw Failure("Unsupported message") }
    try limits.check()
  }

  /// Nothing may be left out without a word.
  private func checkBackup(_ entries: [Vault.Entry]) throws {
    // A backup has no way to say that no program is allowed.
    try checkPrograms(entries.filter { $0.limits.programs?.isEmpty == true })
  }

  private func check(_ limits: Limits, for entry: Vault.Entry) throws {
    try check(limits)
    // Saved as it is, it would be damaged.
    if entry.limits.programs?.isEmpty == true { try checkPrograms([entry]) }
    guard limits.mode != .ask else { return }
    let name = entry.details.name
    if EntryKind(rule: entry.details.rule) == .code {
      throw Denied("\(name) is an authenticator code, which always asks")
    }
    guard !production(name) else {
      throw Denied("\(name) has a production name, so it always asks")
    }
  }

  static func check(date: String) throws {
    guard !date.isEmpty else { return }
    let error = Failure("Use a date such as 2027-03-01, or none")
    guard date.utf8.count == 10, date.wholeMatch(of: #/[0-9]{4}-[0-9]{2}-[0-9]{2}/#) != nil else {
      throw error
    }
    let parts = date.split(separator: "-").compactMap { Int($0) }
    let calendar = Calendar(identifier: .gregorian)
    guard parts.count == 3, parts[0] >= 2000,
      DateComponents(calendar: calendar, year: parts[0], month: parts[1], day: parts[2]).isValidDate
    else { throw error }
  }

  package static func check(description: String) throws {
    guard description.utf8.count <= 1024, !hasHiddenText(description) else {
      throw Failure("Use one line of up to 1,024 bytes for the description")
    }
  }

  package static func check(username: String) throws {
    guard username.utf8.count <= 1024, !hasHiddenText(username) else {
      throw Failure("Use one line of up to 1,024 bytes for the username")
    }
  }

  func checkRefusals(_ uid: UserID, ofAgents: Bool = false) throws {
    guard !(ofAgents ? agentRefusals : refusals).isPaused(uid: uid, now: uptime()) else {
      throw Denied("Too many refused approvals. Try again in a minute")
    }
  }

  func checkPrompts(_ uid: UserID, ofAgents: Bool = false) throws {
    try checkRefusals(uid, ofAgents: ofAgents)
    let waiting = pending.filter { $0.key.uid == uid && !$0.value.isFree && $0.value.isForAgent == ofAgents }
    guard waiting.count < Self.maximumWaiting else {
      throw Failure("Another approval is still waiting")
    }
  }

  static func nonce() -> Data {
    var generator = SystemRandomNumberGenerator()
    return Data((0..<32).map { _ in UInt8.random(in: 0...255, using: &generator) })
  }

  /// Checks a request and prepares its prompt. Changes no entry.
  func ask(_ request: ServiceRequest, from peer: Peer) throws -> ServiceMessage {
    let now = uptime()
    let canBeFree = try request.use?.followsMode == true && vault.isSealed(uid: peer.uid)
    var isForAgent = false
    if case .use = request { isForAgent = computer.usesTerminal }
    // Without a question, it does not have to wait for prompts.
    if !canBeFree { try checkPrompts(peer.uid, ofAgents: isForAgent) }
    guard pending[peer] == nil else { throw Failure("Another approval is still waiting") }
    var entries: [Vault.Entry] = []
    var damaged = false
    var warned = false
    var grant: AccessRule?
    let fingerprints: [Data]
    do {
      if let id = request.deletedID {
        // A damaged entry can still be deleted. The approval applies to that exact file.
        let found = try vault.fingerprint(id: id, uid: peer.uid, settingAside: request.setsAside)
        damaged = found.damaged
        if case .deleteDamaged = request, !damaged { throw Failure("That entry is not damaged") }
        fingerprints = [found.hash]
      } else {
        if case .use(let use) = request { grant = try self.grant(for: use, uid: peer.uid) }
        var names = grant.map { [$0.entry(for: request)] } ?? request.names(existing: true)
        if case .export(let login, _, _) = request {
          let all = try vault.all(uid: peer.uid)
          // What was set aside would otherwise hold up every backup.
          guard all.damaged.allSatisfy({ $0.reason == .setAside }) else {
            throw Failure("An isolated credential is damaged")
          }
          // With only a passphrase, nothing else can approve a backup of the login Keychain.
          let isEnough = try login > 0 && vault.isSealed(uid: peer.uid)
          guard !all.entries.isEmpty || isEnough else { throw Failure("No isolated credentials to back up") }
          names = all.entries.map(\.name)
        }
        if case .moveIn(let all, _) = request {
          try vault.checkModern(uid: peer.uid)
          names = try all.filter { try vault.contains($0, uid: peer.uid) }
        }
        entries = try vault.entries(names, uid: peer.uid)
        fingerprints = entries.map(\.fingerprint)
      }
      try checkRules(request, entries: entries, uid: peer.uid)
      if case .use(let use) = request, let grant {
        try checkUse(use, grant: grant, rule: entries[0].details.rule)
        warned = try isUnresolved(use, grant: grant, uid: peer.uid)
      }
    } catch {
      logRejected(request, grant: grant, error is Denied ? "denied" : "failed", uid: peer.uid)
      throw error
    }
    let leased = grant.map { covers($0, entry: entries[0], request: request, from: peer) } ?? false
    let terminal = canBeFree ? peer.process.flatMap { computer.terminal(of: $0) } : nil
    let open = canBeFree ? Set(entries.filter { $0.limits.mode == .open }.map(\.details.name)) : []
    let inSession = Set(
      entries.filter { isCovered($0, in: terminal, uid: peer.uid) }.map(\.details.name))
    let free = open.union(inSession)
    let isFree = !entries.isEmpty && free.count == entries.count
    if canBeFree && !isFree { try checkPrompts(peer.uid) }
    let canOpen = terminal != nil && isPresent(peer.uid) == true
    var opening =
      canOpen ? entries.filter { $0.limits.mode == .session && !inSession.contains($0.details.name) } : []
    let limits = try self.limits(request, entries: entries, uid: peer.uid)
    let notices = request == .clearNotices ? try vault.notices(uid: peer.uid) : []
    let leftBehind = request == .forgetOld ? try vault.namesLeftBehind(uid: peer.uid) : []
    let knowsOldFiles = try request != .forgetOld || vault.areOldFilesKnown(uid: peer.uid)
    let alerts = request == .clearAlerts ? try vault.alerts(uid: peer.uid) : AlertReport()
    // Only where the limits matter, because other prompts can already be as long as allowed.
    var problem: DamagedEntry?
    if case .deleteDamaged(let id) = request { problem = try vault.problem(id: id, uid: peer.uid) }
    let isIncomplete = request.dependsOnLimits && entries.contains { !$0.isComplete }
    let signIn = try grant.flatMap { try signInPrompt(request, $0, entries, from: peer) }
    var text =
      (warned ? "REPEAT: earlier result unknown. " : "")
      + (isIncomplete ? "LIMITS AND PROGRAMS UNKNOWN: " : "")
      + (problem.flatMap(Self.prompt) ?? signIn
        ?? request.prompt(
          damaged: damaged, grant: grant, entries: entries.map(\.details), free: isFree ? [] : free,
          limits: limits, isIncomplete: isIncomplete, notices: notices, alerts: alerts,
          leftBehind: leftBehind, knowsOldFiles: knowsOldFiles))
    if request == .check, vault.sealing { text = "check that approving works with isolated credentials" }
    let addition = Self.sessionText(opening, isAll: opening.count == entries.count - free.count)
    if text.utf8.count + addition.utf8.count <= request.maximumPrompt {
      text += addition
    } else {
      // Nothing is covered that the prompt does not say.
      opening = []
    }
    guard !hasHiddenText(text), text.utf8.count <= request.maximumPrompt else {
      throw Failure("The approval text is too long. Use fewer entries, or a shorter address")
    }
    // Not part of the limit, or a refusal or a missing session would tell which ones are decoys.
    text = try mentionDecoys(text, about: request, from: peer)
    let keys = try vault.keys(uid: peer.uid)
    let canSign = !keys.signing.isEmpty && computer.signs(with: keys.signingKind)
    let takesFinger = keys.finger == true && computer.reader != nil
    var takesPassphrase = try vault.checker(uid: peer.uid) != nil
    if !isFree, !leased {
      if !canSign, !takesFinger {
        guard takesPassphrase else {
          throw Failure("There is no way to approve this yet. Run \(Words.enroll)")
        }
        // The try that is being checked right now may be the right one.
        let wait = deriving.contains(peer.uid) ? 0 : try passphraseWait(peer.uid)
        guard wait == 0 else { throw Self.tooMany(wait) }
      } else {
        // A problem with the count must not stop the other ways.
        takesPassphrase = takesPassphrase && (try? passphraseWait(peer.uid)) == 0
      }
    }
    let challenge = Challenge(
      id: UUID(), text: text, nonce: Self.nonce(),
      // Typing takes longer than a fingerprint, and so does opening a terminal.
      expires: now + (takesPassphrase || isForAgent ? max(180, request.seconds) : request.seconds),
      signingHandle: canSign ? keys.signingHandle : Data(), signingKind: canSign ? keys.signingKind : nil,
      takesPassphrase: takesPassphrase, takesFinger: takesFinger ? true : nil,
      unlockingHandle: keys.unlockingHandle,
      // A backup can have thousands of entries, so it opens them one by one afterwards.
      locks: request.isExport ? [] : entries.map(\.stored.lock))
    var waiting = Pending(
      request: request, challenge: challenge,
      statement: try Approval.statement(
        challenge, request: Wire.encode(ClientMessage.request(request)), uid: peer.uid),
      keys: keys, entries: entries, fingerprints: fingerprints, grant: grant, leased: leased,
      warned: warned, open: open, inSession: inSession, terminal: terminal,
      opening: Set(opening.map(\.details.name)), ended: ended(peer.uid), limits: limits, notices: notices,
      leftBehind: leftBehind, knowsOldFiles: knowsOldFiles, alerts: alerts, problem: problem)
    waiting.isForAgent = isForAgent
    try record(waiting, "attempt", uid: peer.uid)
    pending[peer] = waiting
    startWatching()
    if isForAgent { return .notYet }
    guard waiting.needsNoApproval else { return .challenge(challenge) }
    return .unlock(
      id: challenge.id, locks: challenge.locks, unlockingHandle: challenge.unlockingHandle)
  }

  private func isCovered(_ entry: Vault.Entry, in terminal: Terminal?, uid: UserID) -> Bool {
    terminal.map { sessions.covers(entry, in: $0, uid: uid, now: uptime()) } ?? false
  }

  /// Ends the prompt of an approval that also opens sessions.
  private static func sessionText(_ entries: [Vault.Entry], isAll: Bool) -> String {
    guard let minutes = entries.first?.limits.minutes else { return "" }
    if isAll, entries.allSatisfy({ $0.limits.minutes == minutes }) {
      return ", and allow any use in this terminal for \(minutes) minutes"
    }
    let each = entries.map { "\($0.details.name) for \($0.limits.minutes ?? 0) minutes" }
    return ", and allow any use of \(each.joined(separator: ", ")) in this terminal"
  }

  /// The user may have left, or the process may be another one, since the approval was asked for.
  private func openSessions(_ waiting: Pending, from peer: Peer) {
    guard !waiting.opening.isEmpty, canLast(waiting, uid: peer.uid), let terminal = waiting.terminal,
      peer.process.flatMap({ computer.terminal(of: $0) }) == terminal,
      isPresent(peer.uid) == true
    else { return }
    for entry in waiting.entries where waiting.opening.contains(entry.details.name) {
      sessions.allow(entry, in: terminal, uid: peer.uid, now: uptime())
    }
    startWatching()
  }

  /// What deleting an entry with a problem does. Nil if it is only damaged.
  private static func prompt(_ entry: DamagedEntry) -> String? {
    let file = "\(entry.id.prefix(12))" + (entry.name.map { " (\($0))" } ?? "")
    switch entry.reason {
    case .unreadable: return "set aside \(file), which cannot be read now and could be a good credential"
    case .settings:
      return "set aside the settings of \(entry.name ?? file), which cannot be read now. "
        + "It then asks every time"
    case .setAside:
      return "delete for good \(file), which was set aside and could be a good credential"
    case .repeated:
      return "delete \(entry.id.prefix(12)), one of two credentials with the name \(entry.name ?? "?")"
    case .newer, nil: return nil
    }
  }

  /// What an approval, or using an entry without one, depends on.
  private func limits(_ request: ServiceRequest, entries: [Vault.Entry], uid: UserID) throws -> [Limits] {
    if case .setDefault = request { return [try vault.defaultLimits(uid: uid)] }
    if case .moveIn(let names, let limits) = request {
      let copies = Set(entries.map(\.details.name))
      return try zip(names, limits).map { name, limits in
        try copies.contains(name) ? limits : newLimits(name, limits, uid: uid)
      }
    }
    return request.dependsOnLimits ? entries.map(\.limits) : []
  }

  /// Lists every request, so that a new one cannot be used before someone decides about it here.
  private func checkRules(_ request: ServiceRequest, entries: [Vault.Entry], uid: UserID) throws {
    guard request.isExport || entries.reduce(0, { $0 + $1.stored.box.count }) <= Self.maximumRead
    else {
      throw Failure("These values are too large to send together. Use fewer entries")
    }
    let code = entries.first { EntryKind(rule: $0.details.rule) == .code }?.details.name
    let named = entries.first { $0.details.username != nil }?.details.name
    let placed = entries.first { $0.details.sites != nil }?.details.name
    func refuseCodes() throws {
      if let code { throw Denied("\(code) is an authenticator code. Use secret otp \(code)") }
    }
    func allowOnlyPasswords() throws {
      try refuseCodes()
      guard entries.allSatisfy({ EntryKind(rule: $0.details.rule) == .password }) else {
        throw Denied("Broker-only entry")
      }
    }
    switch request {
    case .read(_, .move):
      // Afterwards, every program could use it.
      try checkPrograms(entries)
      if let code { throw Denied("\(code) is an authenticator code, which cannot leave the service") }
      // The login Keychain has no place for it.
      if let named { throw Denied(Login.leaving(named)) }
      if let placed { throw Denied(Login.leavingSites(placed)) }
    case .read(_, .show), .read(_, .copy), .read(_, .output):
      try allowOnlyPasswords()
      try checkPrograms(entries)
    case .read(_, .run(let program, let identity)):
      try allowOnlyPasswords()
      try checkPrograms(entries, running: program, identity)
    case .code(let name, _):
      guard code == name else { throw Denied("\(name) is not an authenticator code") }
      try checkPrograms(entries)
    case .compare, .moveIn: try refuseCodes()
    // The only request that lets setup keys leave the service. The prompt says how many.
    case .export: try checkBackup(entries)
    case .rename(_, let to):
      guard try !vault.contains(to, uid: uid) else { throw Failure("\(to) already exists") }
    case .rotate(let name, let value):
      let details = entries[0].details
      try check(
        name, value: value, description: details.description, rule: details.rule,
        username: details.username)
    case .describe(let name, let text):
      try check(name, value: "unchanged", description: text, rule: "touch", username: nil)
    case .setUsername(_, let username):
      try allowOnlyPasswords()
      try Self.check(username: username)
    case .setSites(let name, let sites):
      try allowOnlyPasswords()
      try vault.checkModern(uid: uid)
      guard Login(password: name) != nil else {
        throw Denied("Only the password of a login, such as github/password, can have addresses")
      }
      try sites?.check()
    case .renameLogin, .deleteLogin:
      try checkLogin(request, entries: entries, uid: uid)
    case .protect(_, let rule):
      try allowOnlyPasswords()
      if rule != "touch" {
        _ = try endpoint(rule)
        if let named { throw Denied("Remove the username of \(named) first. " + Login.removing(named)) }
        if let placed {
          throw Denied("Remove the addresses of \(placed) first. " + Login.removingSites(placed))
        }
      }
    case .broker:
      try refuseCodes()
      _ = try endpoint(entries[0].details.rule)
    case .allow(let rule):
      if rule.kind != .metadata && rule.kind != .otp { try refuseCodes() }
      try checkGrant(rule, entry: entries[0].details, uid: uid)
    // `checkUse` compares the grant with the entry.
    case .use: break
    // These release nothing, whatever the entry holds.
    case .delete, .deleteDamaged, .check: break
    case .limit(_, let limits):
      try vault.checkModern(uid: uid)
      try check(limits, for: entries[0])
    case .allowPrograms(_, let programs, let only):
      try vault.checkModern(uid: uid)
      try check(programs, only: only, for: entries[0])
    case .setDefault: break
    case .clearNotices:
      try vault.checkModern(uid: uid)
      guard try !vault.notices(uid: uid).isEmpty else { throw Failure("No notices to clear") }
    case .decoys: try vault.checkModern(uid: uid)
    case .forgetOld: break
    case .clearAlerts:
      try vault.checkModern(uid: uid)
      guard try !vault.alerts(uid: uid).isEmpty else { throw Failure("No alerts to clear") }
    case .pairBrowser(let name, let key): try checkPairing(name, key: key, uid: uid)
    case .list, .add, .finishMove, .reopen, .verify, .exportValue, .history, .grants, .revoke, .settle,
      .propose, .downgradePlan, .leftBehind, .cancelDowngrade, .defaultLimits, .ways, .expire,
      .notices, .addDecoy, .alerts, .lock, .browsers, .removeBrowser, .openInBrowser:
      throw Failure("Unexpected approval")
    }
  }

  /// Checked again after the approval, because another connection may have added something.
  private func checkLogin(_ request: ServiceRequest, entries: [Vault.Entry], uid: UserID) throws {
    let login: Login
    let expected: Bool
    switch request {
    case .renameLogin(let from, let to, let code):
      (login, expected) = (Login(name: from), code)
      // A code already under the new name would silently become part of this login.
      for name in [Login(name: to).password, Login(name: to).code] {
        guard try !vault.contains(name, uid: uid) else { throw Failure("\(name) already exists") }
      }
    case .deleteLogin(let name, let code): (login, expected) = (Login(name: name), code)
    default: return
    }
    guard entries.first.map({ EntryKind(rule: $0.details.rule) }) == .password else {
      throw Failure("\(login.name) is not a login")
    }
    let hasCode =
      try vault.contains(login.code, uid: uid)
      && EntryKind(rule: vault.entry(login.code, uid: uid).details.rule) == .code
    guard hasCode == expected else {
      throw Failure("The code of \(login.name) was added or removed. Run the command again")
    }
  }

  // MARK: Approvals

  /// Returns the entry keys if the user approved exactly this request.
  private func check(_ proof: Proof, for waiting: Pending, from peer: Peer) throws -> [Data] {
    guard !waiting.needsNoApproval, proof.id == waiting.challenge.id,
      proof.keys.count == waiting.challenge.locks.count, computer.signs(with: waiting.keys.signingKind),
      Approval.isSigned(proof, statement: waiting.statement, by: waiting.keys)
    else {
      if !waiting.request.isProposal { countRefusal(uid: peer.uid, ofAgents: waiting.isForAgent) }
      throw Denied("Approval could not be verified")
    }
    return try vault.entryKeys(proof.keys, for: waiting.entries, uid: peer.uid)
  }

  /// Asks the fingerprint reader about the request that waits on this connection, and about no other. The
  /// client only says when, so that it can show the text first.
  private func askReader(_ proof: Proof, from peer: Peer) throws -> Reply {
    guard let waiting = pending[peer], !waiting.needsNoApproval, waiting.challenge.id == proof.id,
      proof.finger == true, proof.signature == nil, proof.authenticatorData == nil, proof.passphrase == nil,
      proof.keys.count == waiting.challenge.locks.count, waiting.challenge.takesFinger == true,
      let reader = computer.reader
    else {
      refuse(peer)
      throw Denied("Approval could not be verified")
    }
    let uid = peer.uid, now = uptime()
    // Approvals that were already open when the pause began end with it, so this is only a second check.
    if !waiting.request.isProposal { try checkRefusals(uid, ofAgents: waiting.isForAgent) }
    missedReader = missedReader.filter { now < $0.value + 10 }
    let isOthersTurn = lastReader == uid && missedReader.keys.contains { $0 != uid }
    guard !isReading, !isOthersTurn else {
      if isReading { missedReader[uid] = now }
      throw Failure("The fingerprint reader is in use. Try again in a moment")
    }
    isReading = true
    lastReader = uid
    missedReader[uid] = nil
    let isWanted: @Sendable () -> Bool = { [weak self] in self?.isWaiting(for: proof.id, peer) == true }
    return .later { [self] in
      let answer: Result<Bool, any Error>
      do { answer = .success(try await reader.recognises(uid, isWanted: isWanted)) } catch {
        answer = .failure(error)
      }
      let next = lock.withLock { () -> Reply in
        isReading = false
        dropExpired()
        endIfAway()
        do { return try finishReading(answer, proof, from: peer) } catch { return .now(Self.failure(error)) }
      }
      switch next {
      case .now(let message): return message
      case .later(let work): return await work()
      }
    }
  }

  private func isWaiting(for id: UUID, _ peer: Peer) -> Bool {
    lock.withLock {
      dropExpired()
      return question(id, of: peer) != nil
    }
  }

  /// The request that waits on this connection, if it is this one and nobody has approved it meanwhile.
  private func question(_ id: UUID, of peer: Peer) -> Pending? {
    pending[peer].flatMap { $0.challenge.id == id && $0.approved == nil ? $0 : nil }
  }

  private func finishReading(_ answer: Result<Bool, any Error>, _ proof: Proof, from peer: Peer) throws
    -> Reply
  {
    // The connection may be asking about something else by now, which nobody has approved.
    guard let waiting = question(proof.id, of: peer) else {
      throw Denied("No approval is waiting, or it expired")
    }
    let isRight: Bool
    do { isRight = try answer.get() } catch {
      refuse(peer)
      throw error
    }
    guard isRight else {
      refuse(peer)
      throw Denied("The fingerprint was not recognised")
    }
    if waiting.request.isProposal { return .now(try finishProposal(from: peer) { _ in }) }
    return try finish(from: peer) { try vault.entryKeys(proof.keys, for: $0.entries, uid: peer.uid) }
  }

  /// Seconds until a passphrase can be tried again.
  private func passphraseWait(_ uid: UserID) throws -> TimeInterval {
    if tries[uid] == nil {
      // After a restart, the full wait starts again, from then on.
      let wrong = try vault.wrongTries(uid: uid)
      tries[uid] = (wrong, started + Passphrase.wait(after: wrong))
    }
    return max(0, tries[uid]!.next - uptime())
  }

  private static func tooMany(_ seconds: TimeInterval) -> Denied {
    let minutes = Int((seconds / 60).rounded(.up))
    return Denied("Too many wrong passphrases. Try again in \(minutes) minute\(minutes == 1 ? "" : "s")")
  }

  /// Checks a passphrase and calls `finish` with the answer. The slow part runs without the lock, so
  /// that a guess holds up nobody else.
  private func tryPassphrase<Answer>(
    _ passphrase: Data, uid: UserID, check: @escaping ([UInt8]) throws -> Answer,
    finish: @escaping (Answer, _ wrong: Int) throws -> Reply
  ) throws -> Reply {
    let wait = try passphraseWait(uid)
    guard wait == 0 else { throw Self.tooMany(wait) }
    try startDeriving(uid)
    // Counted first, so that stopping the service during the check does not give another try.
    let wrong = tries[uid]!.wrong + 1
    do { try vault.save(wrongTries: wrong, uid: uid) } catch {
      deriving.remove(uid)
      throw Failure("The passphrase cannot be checked now")
    }
    tries[uid] = (wrong, uptime() + Passphrase.wait(after: wrong))
    var bytes = [UInt8](passphrase)
    return .later { [self] in
      checking()
      let answer = Result { try check(bytes) }
      Derivation.clear(&bytes)
      let next = locked(asking: [uid], after: uptime()) { () -> Reply in
        deriving.remove(uid)
        defer { watchOpenVaults() }
        do {
          return try finish(answer.get(), wrong)
        } catch is Locked {
          return .now((try? .locked(vault.locks(uid: uid))) ?? Self.failure(Failure("The vault is locked")))
        } catch { return .now(Self.failure(error)) }
      }
      switch next {
      case .now(let message): return message
      case .later(let work): return await work()
      }
    }
  }

  private func wasRight(_ uid: UserID) {
    tries[uid] = (0, 0)
    try? vault.save(wrongTries: 0, uid: uid)
  }

  /// Seconds until the next try.
  private func wasWrong(_ wrong: Int, _ uid: UserID) -> TimeInterval {
    vault.recordAnyway("passphrase", ["service"], "wrong", uid: uid)
    let wait = Passphrase.wait(after: wrong)
    tries[uid] = (wrong, uptime() + wait)
    return wait
  }

  /// Without a chip, after a start of the service or `secret lock`.
  private func unlock(_ passphrase: Data, from peer: Peer) throws -> Reply {
    let uid = peer.uid
    guard case .lock(let saved)? = try vault.checker(uid: uid) else {
      throw Failure("There is no passphrase to open")
    }
    let before = ended(uid)
    return try tryPassphrase(passphrase, uid: uid, check: { try saved.open($0) }) { [self] key, wrong in
      guard let key else {
        let wait = wasWrong(wrong, uid)
        return .now(wait == 0 ? .wrongPassphrase : Self.failure(Self.tooMany(wait)))
      }
      guard try vault.checker(uid: uid) == .lock(saved) else {
        throw Denied("The passphrase was changed. Try again")
      }
      wasRight(uid)
      // Whatever ended approvals during the check would also have locked the vault.
      guard ended(uid) == before, isPresent(uid) ?? computer.staysOpenIfUnknown else {
        throw Denied("The vault was locked again. Try again")
      }
      try vault.unlock(saved, with: key, uid: uid)
      opened[uid] = uptime()
      startWatching()
      return .now(.done)
    }
  }

  private func checkPassphrase(_ proof: Proof, from peer: Peer) throws -> Reply {
    let uid = peer.uid
    guard let waiting = pending[peer], !waiting.needsNoApproval, waiting.challenge.id == proof.id,
      proof.signature == nil, proof.authenticatorData == nil, waiting.challenge.takesPassphrase,
      let saved = try vault.checker(uid: uid),
      proof.keys.count == waiting.challenge.locks.count, let passphrase = proof.passphrase
    else {
      refuse(peer)
      throw Denied("Approval could not be verified")
    }
    if try passphraseWait(uid) > 0 { refuse(peer) }
    return try tryPassphrase(passphrase, uid: uid, check: { try saved.accepts($0) }) { [self] in
      try checked($0, proof, saved, wrong: $1, from: peer)
    }
  }

  private func checked(
    _ isRight: Bool, _ proof: Proof, _ saved: Vault.Checker, wrong: Int, from peer: Peer
  ) throws -> Reply {
    // It may have been replaced during the check.
    guard try vault.checker(uid: peer.uid) == saved else {
      refuse(peer)
      throw Denied("The passphrase was changed. Try again")
    }
    if isRight {
      wasRight(peer.uid)
      return try finish(from: peer) { waiting in
        guard waiting.challenge.id == proof.id else { throw Denied("Approval could not be verified") }
        return try vault.entryKeys(proof.keys, for: waiting.entries, uid: peer.uid)
      }
    }
    let wait = wasWrong(wrong, peer.uid)
    // Another terminal approved the agent's request meanwhile, and that still counts.
    if pending[peer]?.approved != nil { throw wait == 0 ? Denied("Wrong passphrase") : Self.tooMany(wait) }
    guard wait == 0, let waiting = pending[peer], waiting.challenge.id == proof.id else {
      refuse(peer)
      throw wait == 0 ? Denied("Wrong passphrase") : Self.tooMany(wait)
    }
    let again = try waiting.asked(again: "That was not the right passphrase.", uid: peer.uid)
    pending[peer] = again
    return .now(.challenge(again.challenge))
  }

  private func finish(from peer: Peer, _ approve: (Pending) throws -> [Data]) throws -> Reply {
    // Removed first, so an approval can never be tried twice.
    guard var waiting = pending.removeValue(forKey: peer) else {
      throw Denied("No approval is waiting, or it expired")
    }
    guard waiting.isForAgent else {
      return try carryOut(waiting, from: peer) { try approve(waiting) }
    }
    // Only the agent's own connection may get the answer. So this waits there, for a moment.
    guard waiting.approved == nil else {
      pending[peer] = waiting
      throw Denied("This was approved already")
    }
    do { waiting.approved = try approve(waiting) } catch {
      try? record(waiting, "denied", uid: peer.uid)
      throw error
    }
    pending[peer] = waiting
    startWatching()
    return .now(.done)
  }

  /// `approve` gives what opens the entries, if the user approved exactly this.
  private func carryOut(_ waiting: Pending, from peer: Peer, _ approve: () throws -> [Data]) throws -> Reply {
    let request = waiting.request
    let grant = waiting.grant
    do {
      let keys = try approve()
      // An update or a downgrade may have begun since.
      try vault.checkReady(for: request, uid: peer.uid)
      // The prompt may have been open for a while.
      let names = waiting.entries.map(\.details.name)
      guard try vault.keys(uid: peer.uid) == waiting.keys,
        let entries = try? vault.entries(names, uid: peer.uid),
        fingerprints(waiting, entries, uid: peer.uid) == waiting.fingerprints
      else { throw Denied("The entry changed while the approval was open") }
      guard isAllowed(waiting, uid: peer.uid) else { throw Denied("Access changed") }
      guard try limits(request, entries: entries, uid: peer.uid) == waiting.limits,
        !request.dependsOnLimits || entries.map(\.isComplete) == waiting.entries.map(\.isComplete)
      else {
        throw Denied("The way this is opened was changed. Try again")
      }
      if waiting.leased {
        guard covers(grant!, entry: entries[0], request: request, from: peer) else {
          throw Denied("The earlier approval ended")
        }
      }
      if !waiting.inSession.isEmpty {
        let terminal = peer.process.flatMap { computer.terminal(of: $0) }
        guard terminal == waiting.terminal,
          waiting.entries.allSatisfy({
            !waiting.inSession.contains($0.details.name) || isCovered($0, in: terminal, uid: peer.uid)
          })
        else { throw Denied("The session of this terminal ended. Try again") }
      }
      if request.usesWeb {
        let work = try start(waiting, key: keys[0], from: peer)
        openSessions(waiting, from: peer)
        return .later(work)
      }
      if case .use(let use) = request, use.how.isSignIn {
        return .later(try startFilling(waiting, key: keys[0], from: peer))
      }
      let reply = try perform(waiting, keys: keys, uid: peer.uid)
      _ = try Wire.encode(reply)
      openSessions(waiting, from: peer)
      if case .read(let names, .move) = request {
        moving[peer] = (
          Dictionary(uniqueKeysWithValues: zip(names, waiting.fingerprints)),
          uptime() + Self.moveSeconds
        )
      }
      if case .moveIn(let names, _) = request {
        arriving[peer, default: [:]].merge(zip(names, waiting.limits)) { $1 }
        leftover[peer] = Dictionary(
          uniqueKeysWithValues: zip(waiting.entries.map(\.details.name), waiting.fingerprints))
      }
      if request.isExport {
        forgetBackup(peer)
        let names = waiting.entries.map(\.details.name)
        exporting[peer] = (
          Dictionary(uniqueKeysWithValues: zip(names, waiting.fingerprints)),
          uptime() + Self.exportSeconds, uptime() + Self.longestExportSeconds
        )
      }
      try? record(waiting, "success", uid: peer.uid)
      return .now(noted(waiting, reply, uid: peer.uid))
    } catch {
      if request.usesWeb { leases.end(connection: peer.connection) }
      try? record(waiting, error is Denied ? "denied" : "failed", uid: peer.uid)
      throw error
    }
  }

  /// Remembers when each entry was last used. That can fail, but the use has happened.
  func noted(_ waiting: Pending, _ reply: ServiceMessage, uid: UserID) -> ServiceMessage {
    guard let use = waiting.request.use else { return reply }
    let failed = waiting.entries.map(\.details.name).filter { name in
      (try? vault.used(
        name, use: use.kind, program: use.program, isNotice: waiting.open.contains(name), uid: uid)) == nil
    }
    guard !failed.isEmpty else { return reply }
    return .warning("The last use of \(failed.joined(separator: ", ")) could not be saved", reply)
  }

  /// `entries` are those of the request, as they are now.
  private func fingerprints(_ waiting: Pending, _ entries: [Vault.Entry], uid: UserID) -> [Data] {
    if let id = waiting.request.deletedID {
      let found = try? vault.fingerprint(id: id, uid: uid, settingAside: waiting.request.setsAside)
      return [found?.hash ?? Data()]
    }
    return entries.map(\.fingerprint)
  }

  private func perform(_ waiting: Pending, keys: [Data], uid: UserID) throws -> ServiceMessage {
    let values = try zip(waiting.entries, keys).map { try $0.open(with: $1) }
    var saved: [StoredEntry.Details] = []
    func save(
      _ value: String, of index: Int = 0, replacing: Bool = true, renaming: Bool = false,
      limits: Limits? = nil, _ change: (inout StoredEntry.Details) -> Void = { _ in }
    ) throws {
      var details = waiting.entries[index].details
      change(&details)
      details.modified = StoredEntry.Details.now()
      details.revision = UUID()
      details.followRule()
      let old = waiting.entries[index]
      if try vault.isSealed(uid: uid) {
        if let limits {
          details.limits = limits
        } else if production(old.details.name) || production(details.name) {
          // What always asked must not start to do less because it has another name. The stricter mode
          // counts, so the note can stay as it is, and both lists of programs too.
          details.limits = Limits(mode: .ask, programs: old.details.programs)
        }
      }
      try check(
        details.name, value: value, description: details.description, rule: details.rule,
        username: details.username)
      try vault.write(
        StoredEntry(value, details: details, for: waiting.keys.unlocking), name: details.name,
        uid: uid, replacing: replacing, old: renaming ? old.details.name : nil, limits: limits)
      saved.append(details)
    }
    switch waiting.request {
    case .list, .add, .finishMove, .reopen, .verify, .history, .grants, .revoke, .settle, .broker,
      .exportValue, .propose, .downgradePlan, .leftBehind, .cancelDowngrade,
      .defaultLimits, .ways, .expire, .notices, .addDecoy, .alerts, .lock, .browsers, .removeBrowser,
      .openInBrowser:
      throw Failure("Unexpected approval")
    case .pairBrowser(let name, let key): try pair(name, key: key, uid: uid)
    case .limit(_, let limits):
      let programs = waiting.entries[0].limits.programs
      try save(values[0], limits: Limits(mode: limits.mode, minutes: limits.minutes, programs: programs))
    case .allowPrograms(_, let programs, let only):
      try save(values[0], limits: waiting.entries[0].allowing(programs, only: only))
    case .setDefault(let limits): try vault.setDefault(limits, uid: uid)
    case .clearNotices: try vault.clear(waiting.notices, uid: uid)
    case .forgetOld:
      guard try Set(vault.namesLeftBehind(uid: uid)).isSubset(of: waiting.leftBehind),
        try !waiting.knowsOldFiles || vault.areOldFilesKnown(uid: uid)
      else {
        throw Failure("The older files have changed. Try again")
      }
      try vault.forgetOld(uid: uid)
    case .decoys: return .names(try vault.decoys(uid: uid).map(\.name))
    case .clearAlerts: try vault.clearAlerts(waiting.alerts, uid: uid)
    case .allow(let rule): try self.save(grant: rule, uid: uid)
    case .compare(let name, let value):
      guard values[0].hasSameBytes(as: value) else { throw Failure.differ(name) }
    case .read(_, let purpose):
      if case .run(let program, let identity) = purpose {
        try checkPrograms(waiting.entries, running: program, identity, isOpened: true)
      } else {
        try checkPrograms(waiting.entries, isOpened: true)
      }
      return .values(values)
    case .code, .use:
      if case .use(let use) = waiting.request, use.how != .code { throw Failure("Unexpected approval") }
      // Worked out now, because the prompt may have been open for a while.
      if case .code = waiting.request { try checkPrograms(waiting.entries, isOpened: true) }
      let code = try OTP(stored: values[0]).code(at: date())
      return .code(digits: code.digits, seconds: code.seconds)
    case .check, .export, .moveIn: break
    case .deleteDamaged where waiting.setsAside:
      // As the prompt said, even if the file can be read again by now.
      try vault.setAside(waiting.problem!, uid: uid)
    case .delete, .deleteDamaged: try remove(id: waiting.request.deletedID!, uid: uid)
    // Opening the old value first proves that nobody changed the entry's rule on disk.
    case .rotate(_, let value): try save(value)
    case .describe(_, let text): try save(values[0]) { $0.description = text }
    case .protect(_, let rule): try save(values[0]) { $0.rule = rule }
    case .setUsername(_, let username):
      try save(values[0]) { $0.username = username.isEmpty ? nil : username }
    case .setSites(_, let sites): try save(values[0]) { $0.sites = sites }
    case .deleteLogin:
      try checkLogin(waiting.request, entries: waiting.entries, uid: uid)
      // The code goes first. If this stops halfway, a login is left that can be deleted again.
      do {
        for entry in waiting.entries.reversed() { try remove(id: Vault.id(entry.details.name), uid: uid) }
      } catch {
        throw Failure("The login may be only partly deleted. Run the command again")
      }
    case .renameLogin(let from, let to, _):
      try checkLogin(waiting.request, entries: waiting.entries, uid: uid)
      let old = waiting.entries.map(\.details.name)
      let new = [Login(name: to).password, Login(name: to).code]
      let warnings = try zip(old, new).map { try vault.carryUnresolved(from: $0, to: $1, uid: uid) }
      // Everything is saved under the new name before anything is removed.
      do {
        for (index, value) in values.enumerated() {
          try save(value, of: index, replacing: false, renaming: true) { $0.name = new[index] }
        }
      } catch {
        // `checkLogin` found neither name, so whatever is there now was saved a moment ago.
        for name in new where (try? vault.contains(name, uid: uid)) == true {
          do { try vault.delete(id: Vault.id(name), uid: uid) } catch {
            throw Failure("Nothing was renamed, but a copy called \(name) was left. Delete it")
          }
        }
        throw error
      }
      do {
        for name in old.reversed() { try remove(id: Vault.id(name), uid: uid) }
      } catch {
        throw Failure(
          "The login was copied to \(to), but the old one was not completely removed. "
            + "Run secret login delete \(from) --yes")
      }
      for warning in warnings { try? vault.forget(warning, uid: uid) }
      for (entry, name) in zip(waiting.entries, new) {
        try? vault.carryAlert(from: entry.id, to: name, uid: uid)
      }
    case .rename(let name, let to):
      // Save the new name before removing the old one. A crash can leave both, never neither.
      let warnings = try vault.carryUnresolved(from: name, to: to, uid: uid)
      if try vault.isSealed(uid: uid) {
        try endGrants(id: Vault.id(name), uid: uid)
        try save(values[0], renaming: true) { $0.name = to }
      } else {
        try save(values[0], replacing: false) { $0.name = to }
        try remove(id: Vault.id(name), uid: uid)
      }
      try? vault.forget(warnings, uid: uid)
    }
    let lost = zip(waiting.entries, saved).filter { !$0.0.isComplete }.map(\.1)
    if waiting.request.keepsSettings, !lost.isEmpty {
      return .warning(
        lost.map {
          "The settings of \($0.name) were damaged, and still are. It asks every time until you choose "
            + "again, with secret edit \($0.name) \(Vault.repair(EntryKind(rule: $0.rule)))"
        }.joined(separator: ". "), .done)
    }
    return .done
  }

  func refuse(_ peer: Peer, counting: Bool = true) {
    guard let waiting = pending.removeValue(forKey: peer) else { return }
    if waiting.request.usesWeb { leases.end(connection: peer.connection) }
    try? record(waiting, "denied", uid: peer.uid)
    // Nobody was asked, so nobody refused. In a setup it was the administrator.
    guard !waiting.needsNoApproval, !waiting.request.isProposal, counting else { return }
    countRefusal(uid: peer.uid, ofAgents: waiting.isForAgent)
  }

  /// A pause also ends prompts that are already waiting, or a caller could queue them in advance.
  private func countRefusal(uid: UserID, ofAgents: Bool = false) {
    let now = uptime()
    guard ofAgents ? agentRefusals.add(uid: uid, now: now) : refusals.add(uid: uid, now: now) else { return }
    for (peer, waiting) in pending
    where peer.uid == uid && waiting.isForAgent == ofAgents && !waiting.isFree && !waiting.request.isProposal
    {
      pending[peer] = nil
      try? record(waiting, "denied", uid: uid)
    }
  }

  private func dropExpired() {
    let now = uptime()
    for (peer, waiting) in pending where now >= waiting.challenge.expires { refuse(peer) }
  }

  // MARK: History

  private func logged(
    _ request: ServiceRequest, uid: UserID, _ work: () throws -> ServiceMessage
  ) throws -> ServiceMessage {
    func record(_ result: String) throws {
      guard request.isQuiet else { return try self.record(request, result, uid: uid) }
      try recordQuietly(request.action(), request.names, result, uid: uid)
    }
    try record("attempt")
    do {
      let reply = try work()
      try? record("success")
      return reply
    } catch {
      try? record(error is Denied ? "denied" : "failed")
      throw error
    }
  }

  /// For what a program can repeat without anybody's approval. After many lines in one day, it counts
  /// what is the same and writes that in one line, or a program could push out the older history.
  private func recordQuietly(_ action: String, _ names: [String], _ result: String, uid: UserID) throws {
    var quiet = quiet[uid] ?? Quiet(day: today)
    if quiet.day != today { (quiet.day, quiet.lines) = (today, 0) }
    defer { self.quiet[uid] = quiet }
    let names = names.isEmpty ? ["service"] : names
    if quiet.lines + names.count <= Quiet.maximumLines {
      try vault.record(action, names, result, uid: uid)
      quiet.lines += names.count
      return
    }
    // The name of a program can be anything, so it is left out.
    let words = action.split(separator: " ")
    let kind = ([words[0].prefix { $0 != "/" }] + words.dropFirst()).joined(separator: " ")
    if quiet.counts.isEmpty { quiet.since = uptime() }
    for name in names { quiet.counts[Quiet.Line(kind: kind, name: name, result: result), default: 0] += 1 }
  }

  private var today: Int { Int(uptime() / 86_400) }

  /// Writes what was only counted, once an hour or on a new day. If that fails, the next request tries
  /// again.
  private func writeCounts(uid: UserID) {
    guard var quiet = quiet[uid], !quiet.counts.isEmpty,
      uptime() - quiet.since >= 3600 || Int(quiet.since / 86_400) != today
    else { return }
    defer { self.quiet[uid] = quiet }
    // The files of a locked vault wait too.
    for line in quiet.lines(of: quiet.counts) {
      guard (try? vault.record(line.action, [line.name], line.result, uid: uid)) != nil else { return }
      for counted in line.counted { quiet.counts[counted] = nil }
    }
  }

  /// The history, and after it what was only counted so far. All pages come from the same text.
  func shownHistory(skip: Int, for peer: Peer) throws -> Data {
    if skip > 0, let shown = shown[peer] { return shown }
    let date = ISO8601DateFormatter().string(from: Date())
    let quiet = quiet[peer.uid]
    let counted = (quiet?.lines(of: quiet?.counts ?? [:]) ?? [])
      .map { "\(date) \($0.action) \($0.name) \($0.result)\n" }.joined()
    let text = try vault.history(uid: peer.uid) + Data(counted.utf8)
    shownOrder.removeAll { $0 == peer || shown[$0] == nil }
    // A connection can close just before this, and then nobody asks for the rest.
    let mine = shownOrder.filter { $0.uid == peer.uid }
    if mine.count >= 3 { shown[mine[0]] = nil }
    shownOrder.append(peer)
    shown[peer] = text
    return text
  }

  func logRejected(
    _ request: ServiceRequest, grant: AccessRule? = nil, _ result: String, uid: UserID
  ) {
    // Counts lines, because one request can name 64 entries. The daily limit keeps older history
    // for months, whatever a program asks for.
    let minute = Int(uptime() / 60)
    let day = Int(uptime() / 86_400)
    let old = rejected[uid]
    let count = old?.minute == minute ? old!.count : 0
    let total = old?.day == day ? old!.total : 0
    let left = min(60 - count, 1000 - total)
    guard left > 0 else { return }
    let all = grant.map { [$0.entry(for: request)] } ?? request.names
    let names = (all.isEmpty ? ["service"] : all).prefix(left)
    rejected[uid] = (minute, count + names.count, day, total + names.count)
    try? vault.record(request.action(grant), Array(names), result, uid: uid)
  }

  /// Logs a refusal within the limits above.
  private func allowed<T>(_ request: ServiceRequest, uid: UserID, _ work: () throws -> T) throws -> T {
    do { return try work() } catch {
      logRejected(request, error is Denied ? "denied" : "failed", uid: uid)
      throw error
    }
  }

  /// Says which entries were used without an approval.
  func record(_ waiting: Pending, _ result: String, uid: UserID) throws {
    let free = waiting.open.union(waiting.inSession)
    guard !free.isEmpty else {
      return try record(waiting.request, grant: waiting.grant, result, uid: uid)
    }
    let action = waiting.request.action(waiting.grant)
    let names = waiting.entries.map(\.details.name)
    let asked = names.filter { !free.contains($0) }
    for (kind, covered) in [("open", waiting.open), ("session", waiting.inSession)] where !covered.isEmpty {
      try recordQuietly(action + " " + kind, names.filter(covered.contains), result, uid: uid)
    }
    if !asked.isEmpty { try vault.record(action, asked, result, uid: uid) }
  }

  package func record(
    _ request: ServiceRequest, grant: AccessRule? = nil, _ result: String, uid: UserID
  ) throws {
    let names = grant.map { [$0.entry(for: request)] } ?? request.names
    try vault.record(
      request.action(grant), names.isEmpty ? ["service"] : names, result, uid: uid)
  }
}

extension ServiceRequest {
  /// Every entry this request is about. A rename also mentions its new name.
  package var names: [String] { names(existing: false) }

  package func names(existing: Bool) -> [String] {
    switch self {
    case .list, .check, .history, .grants, .revoke, .settle, .use, .export, .propose, .forgetOld,
      .downgradePlan, .leftBehind, .cancelDowngrade, .setDefault, .defaultLimits, .ways, .notices,
      .clearNotices, .decoys, .alerts, .clearAlerts,
      .lock, .browsers, .pairBrowser, .removeBrowser:
      return []
    case .openInBrowser(let login, _): return [Login(name: login).password]
    case .allow(let rule): return [rule.name]
    case .read(let names, _), .moveIn(let names, _): return names
    case .rename(let name, let to): return existing ? [name] : [name, to]
    case .renameLogin(let from, let to, let code):
      return Login(name: from).parts(code: code) + (existing ? [] : Login(name: to).parts(code: code))
    case .deleteLogin(let name, let code): return Login(name: name).parts(code: code)
    case .deleteDamaged(let id): return ["damaged/\(id)"]
    case .add(let name, _, _, _, _, _, _, _, _), .setUsername(let name, _), .setSites(let name, _),
      .delete(let name),
      .describe(let name, _),
      .rotate(let name, _),
      .protect(let name, _), .finishMove(let name), .reopen(let name), .verify(let name, _, _),
      .compare(let name, _), .broker(let name), .exportValue(let name, _), .code(let name, _),
      .limit(let name, _), .allowPrograms(let name, _, _), .expire(let name, _), .addDecoy(let name):
      return [name]
    }
  }

  /// A request that uses a value.
  struct Use {
    let kind: String
    var program: String?
    /// Whether the mode of the entry decides about the approval. Agents have their own.
    var followsMode = true
  }

  /// Lists every request, so that a new one cannot be used before someone decides whether it needs an
  /// approval in every mode.
  var use: Use? {
    switch self {
    case .read(_, .show): return Use(kind: "show")
    case .read(_, .copy): return Use(kind: "copy")
    case .read(_, .output): return Use(kind: "output")
    case .read(_, .run(let program, _)): return Use(kind: "run", program: program)
    case .broker: return Use(kind: "broker")
    case .code: return Use(kind: "code", followsMode: false)
    case .use: return Use(kind: "agent", followsMode: false)
    case .read(_, .move), .list, .history, .grants, .check, .compare, .export, .exportValue, .reopen,
      .verify, .downgradePlan, .leftBehind, .add, .delete, .deleteDamaged, .rename, .describe, .rotate,
      .setUsername, .setSites, .renameLogin, .deleteLogin, .protect, .finishMove, .allow, .revoke, .settle,
      .propose, .forgetOld, .cancelDowngrade, .limit, .allowPrograms, .setDefault, .defaultLimits, .ways,
      .expire, .notices, .clearNotices, .addDecoy, .decoys, .alerts, .clearAlerts, .lock, .moveIn, .browsers,
      .pairBrowser, .removeBrowser, .openInBrowser:
      return nil
    }
  }

  var dependsOnLimits: Bool {
    switch self {
    // After a move out, every program can use it. Agents and codes always ask, but the prompt
    // has to say if the limits are unknown.
    case .limit, .allowPrograms, .read(_, .move), .moveIn, .export, .code, .use: return true
    default: return use?.followsMode == true
    }
  }

  /// Whether it changes anything that is stored, apart from the history. Lists every request, so that
  /// a new one cannot be used before someone decides.
  var changesVault: Bool {
    switch self {
    // A move out deletes the original only with `finishMove`.
    case .list, .history, .grants, .check, .compare, .export, .exportValue, .read, .code, .broker,
      .reopen, .verify, .downgradePlan, .leftBehind, .defaultLimits, .ways, .notices, .decoys, .alerts, .lock,
      .browsers, .openInBrowser:
      return false
    case .use(let use):
      if case .act = use.how { return true }
      return false
    case .add, .delete, .deleteDamaged, .rename, .describe, .rotate, .setUsername, .setSites, .renameLogin,
      .deleteLogin, .protect, .finishMove, .allow, .revoke, .settle, .propose, .forgetOld,
      .cancelDowngrade, .limit, .allowPrograms, .setDefault, .expire, .clearNotices, .addDecoy, .clearAlerts,
      .moveIn, .pairBrowser, .removeBrowser:
      return true
    }
  }

  var isProposal: Bool {
    if case .propose = self { return true }
    return false
  }

  var isExport: Bool {
    if case .export = self { return true }
    return false
  }

  package var usesWeb: Bool {
    switch self {
    case .broker: return true
    case .use(let use): return use.how != .code && !use.how.isSignIn
    default: return false
    }
  }

  /// Addresses and folders can be long. Those prompts put the most important part first.
  var maximumPrompt: Int {
    switch self {
    case .limit, .allow, .allowPrograms, .broker, .use, .export, .setSites: return 4096
    default: return 200
    }
  }

  package var seconds: TimeInterval {
    if case .use(let use) = self, case .act = use.how { return 30 }
    return Approval.seconds
  }

  /// Whether it may also be used on a file that cannot be read.
  /// Changes something else, and would keep the settings as they are.
  var keepsSettings: Bool {
    switch self {
    case .rotate, .describe, .protect, .setUsername, .setSites, .rename, .renameLogin: return true
    default: return false
    }
  }

  /// Needs no approval, although it writes to the history.
  var isQuiet: Bool {
    switch self {
    case .limit, .allowPrograms, .setDefault, .expire, .cancelDowngrade, .forgetOld: return true
    default: return false
    }
  }

  var setsAside: Bool {
    if case .deleteDamaged = self { return true }
    return false
  }

  var deletedID: String? {
    switch self {
    case .delete(let name): return Vault.id(name)
    case .deleteDamaged(let id): return id
    default: return nil
    }
  }

  func action(_ grant: AccessRule? = nil) -> String {
    switch self {
    case .history: return "history"
    case .grants, .settle: return "access"
    case .allow(let rule): return "allow/\(rule.agent.rawValue)/\(rule.workspace.label)"
    case .revoke: return "revoke"
    case .propose: return "enroll"
    case .forgetOld: return "forget-old"
    case .downgradePlan, .leftBehind: return "list"
    case .cancelDowngrade: return "cancel-downgrade"
    case .limit(_, let limits): return "mode/\(limits.mode.rawValue)"
    case .allowPrograms(_, let programs, let only):
      guard let programs else { return "program/any" }
      if only { return "programs/only-\(programs.count)" }
      return programs.count == 1 ? "program/" + programLabel(programs[0].path) : "programs/\(programs.count)"
    case .setDefault(let limits): return "default/\(limits.mode.rawValue)"
    case .defaultLimits, .ways: return "list"
    case .expire: return "expires"
    case .notices: return "notices"
    case .lock: return "lock"
    // These lines must not say who has decoys.
    case .addDecoy: return "add"
    case .decoys: return "check"
    case .alerts: return "list"
    case .clearNotices, .clearAlerts: return "clear-notices"
    case .broker: return "broker"
    case .use(let use):
      let label = "mcp/\(use.agent.rawValue)/\(use.workspace.label)"
      switch use.how {
      case .check: return "\(label)/check"
      case .fetch: return "\(label)/fetch"
      case .act: return "\(label)/act" + (grant?.action.map { "/\($0.name)" } ?? "")
      case .code: return "\(label)/otp"
      case .signIn, .signInCode:
        return "\(label)/sign-in" + (use.how == .signIn ? "" : "-code")
          + (grant?.browser.map { "/\($0)" } ?? "")
      }
    case .list: return "list"
    case .check: return "check"
    case .finishMove: return "moved"
    case .moveIn: return "move-in"
    case .export, .exportValue: return "backup"
    case .reopen, .verify: return "verify"
    case .compare: return "compare"
    case .add: return "add"
    case .read(_, .show), .read(_, .output): return "show"
    case .read(_, .copy): return "copy"
    case .read(_, .move): return "move"
    case .read(_, .run(let program, _)): return "run/\(program)"
    case .code(_, .copy): return "otp-copy"
    case .code: return "otp"
    case .setUsername: return "username"
    case .setSites: return "addresses"
    case .browsers: return "list"
    case .pairBrowser(let name, _): return "browser-pair/\(name)"
    case .removeBrowser(let name):
      // Any program can ask for this, with any text.
      let isName = name.map { (try? Browser.check(name: $0)) != nil } ?? false
      return "browser-remove/" + (isName ? name! : name == nil ? "all" : "unknown")
    case .openInBrowser(_, let name):
      return "browser-check/" + ((try? Browser.check(name: name)) != nil ? name : "unknown")
    case .delete, .deleteDamaged, .deleteLogin: return "delete"
    case .rename, .renameLogin: return "rename"
    case .describe: return "describe"
    case .rotate: return "rotate"
    case .protect: return "protect"
    }
  }

  /// Completes the sentence "secret is trying to …".
  func prompt(
    damaged: Bool, grant: AccessRule?, entries: [StoredEntry.Details], free: Set<String> = [],
    limits: [Limits] = [], isIncomplete: Bool = false, notices: [Notice] = [],
    alerts: AlertReport = AlertReport(), leftBehind: [String] = [], knowsOldFiles: Bool = true
  ) -> String {
    let list = names(existing: true).filter { !free.contains($0) }.joined(separator: ", ")
    let old = limits.first?.text ?? ""
    switch self {
    case .limit(_, let new):
      var text =
        new.text == old ? "let \(list) \(old) every time" : "change \(list) from \(old) to \(new.text)"
      // Nobody knows whether there was a stricter list.
      if isIncomplete, entries.allSatisfy({ EntryKind(rule: $0.rule) == .password }) {
        if let programs = limits.first?.programs {
          text += ", and let it be used by \(programs.count) program\(programs.count == 1 ? "" : "s")"
          text += ". If it was limited to fewer, that limit is dropped. The programs: "
          text += Self.paths(programs, besides: text)
        } else {
          text +=
            ", and let every program use it. If it was limited to certain programs, that limit is dropped"
        }
      }
      return text
    case .allowPrograms(_, let programs, let only):
      return Self.prompt(
        list, allowing: programs, only: only, isIncomplete ? nil : limits.first?.programs)
    case .setDefault(let new):
      return "change the default for new credentials from \(old) to \(new.text)"
    case .forgetOld:
      // As many as fit. The command lists all of them.
      var shown: [String] = []
      for name in leftBehind
      where shown.count == 0 || (shown + [name]).joined(separator: ", ").utf8.count <= 80 {
        shown.append(name)
      }
      let more = leftBehind.count - shown.count
      return "delete the older files for good"
        + (shown.isEmpty ? "" : ", also what is only there: " + shown.joined(separator: ", "))
        + (more > 0 ? " and \(more) more" : "")
        + (knowsOldFiles ? "" : ". Some of them could not be compared")
    case .clearNotices:
      let count = notices.reduce(0) { $0 + $1.count }
      return "clear the notices about \(count) use\(count == 1 ? "" : "s") of open credentials"
    case .list, .add, .finishMove, .reopen, .verify, .history, .grants, .revoke, .settle,
      .exportValue, .propose, .downgradePlan, .leftBehind, .cancelDowngrade, .defaultLimits,
      .ways,
      .expire, .notices, .addDecoy, .alerts, .lock:
      return action()
    case .decoys: return "show which credentials are decoys"
    case .clearAlerts:
      let count = alerts.notices.reduce(alerts.dropped) { $0 + $1.count }
      return "clear the alerts about "
        + (count == 0 ? "decoys" : "\(count) request\(count == 1 ? "" : "s") for decoys")
        + (alerts.notices.contains { $0.name.isEmpty } ? " or backups" : "")
        + (alerts.isComplete ? "" : ", also those that cannot be read now")
    case .export(let login, let risky, let path):
      let risky = risky || entries.contains { production($0.name) }
      let codes = entries.filter { EntryKind(rule: $0.rule) == .code }.count
      return "Export all \(login + entries.count) credentials"
        + (entries.isEmpty ? "" : " (\(entries.count) isolated")
        + (codes > 0 ? ", including \(codes) authenticator setup key\(codes == 1 ? "" : "s")" : "")
        + (entries.isEmpty ? "" : ")")
        + (risky ? ", including production," : "") + " to \(path)"
    case .allow(let rule): return rule.approval
    case .broker: return "GET \(entries.first?.rule ?? "") using \(list) and print the reply"
    case .use(let use):
      switch use.how {
      case .check, .fetch: return grant?.usePrompt ?? ""
      case .act(let choices): return grant?.actPrompt(Action.describe(choices)) ?? ""
      case .code: return grant?.codePrompt ?? ""
      // Depends on the page, so `signInPrompt` says it.
      case .signIn, .signInCode: return ""
      }
    case .read(_, .move): return "move \(list) to the login Keychain"
    case .moveIn(let names, _):
      let longest = limits.filter { $0.mode == .session }.compactMap(\.minutes).max() ?? 0
      let ways: [(Mode, String)] = [
        (.open, "open without asking"),
        (.session, "ask once in each terminal for up to \(longest) minutes"),
      ]
      let how = ways.compactMap { mode, text in
        let count = limits.filter { $0.mode == mode }.count
        return count == 0 ? nil : (names.count == 1 ? "it" : "\(count) of them") + " will " + text
      }
      let text =
        "move \(names.count == 1 ? list : "\(names.count) credentials") from the login Keychain into the vault"
        + (how.isEmpty ? "" : ", where " + how.joined(separator: " and "))
      // The terminal shows the full list. If something is unknown, the prompt starts with that.
      let isShort = names.count > 1 && list.utf8.count <= (isIncomplete ? 40 : 100)
      return isShort && text.utf8.count + list.utf8.count + (isIncomplete ? 40 : 2) <= maximumPrompt
        ? text + ": " + list : text
    case .compare: return "compare \(list) with its copy in the login Keychain"
    case .check: return Words.check
    case .read(_, .output): return "give \(list) to another program or file"
    case .read(_, .show): return "show \(list) in the terminal"
    case .read(_, .copy): return "copy \(list) to the clipboard"
    case .read(_, .run(let program, _)): return "give \(list) to the program \"\(program)\""
    case .code(_, .show): return "show the current code for \(list) in the terminal"
    case .code(_, .copy): return "copy the current code for \(list) to the clipboard"
    case .code(_, .output): return "give the current code for \(list) to another program or file"
    case .delete: return "delete \(list)" + (damaged ? ", which is damaged" : "")
    case .deleteDamaged(let id): return "delete the damaged entry \(id.prefix(12))"
    case .rename(_, let to): return "rename \(list) to \(to)"
    case .describe(_, let text): return "describe \(list) as \"\(Self.short(text))\""
    case .setUsername(_, ""): return "remove the username of \(list)"
    case .setUsername(_, let text): return "change the username of \(list) to \"\(Self.short(text))\""
    case .pairBrowser(let name, _):
      return "connect the browser profile that you clicked, as \"\(name)\", to open the sites of your logins"
    case .setSites(_, nil): return "remove the addresses of \(list)"
    case .setSites(_, let sites?): return "let \(list) be filled in only at \(sites.text)"
    case .renameLogin(let from, let to, _): return "rename the login \(from) to \(to)"
    case .deleteLogin(let name, let code):
      return "delete the login \(name)" + (code ? ", its password and its code" : " and its password")
    case .rotate: return "replace the value of \(list)"
    case .protect(_, "touch"): return "let \(list) be used with approval"
    case .protect(_, let rule): return "let \(list) be used only for \(rule)"
    case .browsers, .removeBrowser, .openInBrowser: return "use a browser"
    }
  }

  /// Counts bytes, because one visible character can hide thousands of combining marks.
  static func short(_ text: String) -> String {
    let text = text.replacingOccurrences(of: "\"", with: "'", options: .literal)
    var result = String.UnicodeScalarView()
    var size = 0
    for scalar in text.unicodeScalars {
      size += String(scalar).utf8.count
      if size > 70 { return String(result) + "…" }
      result.append(scalar)
    }
    return String(result)
  }
}
