import Foundation
import VaultCore

/// The keys that can approve. None: Windows asks for them in a window that the user's own programs can read, and
/// nobody has verified that they cannot change what is signed there. Only the passphrase stays on the separate
/// screen from beginning to end.
package enum OfferedKeys {
  package static let all: Set<SecurityKey.Kind> = []
}

/// Asks the user whatever the service wants to know before it answers a request. On a Mac, the client does this.
/// Here a client could be controlled by another program, so it never sees a question, and only waits.
final class Questions: @unchecked Sendable {
  private let service: Service
  private let keys: ChipKeys
  private let screen: any Screen
  private let state = NSCondition()
  /// There is one screen, for one request at a time.
  private var isBusy = false
  /// The connections that are open, with the screen that answers them.
  private var connected: [UUID: (any OpenScreen)?] = [:]
  /// What agents wait for and is being decided.
  private var deciding: Set<UUID> = []
  /// How long a request waits for the end of another one.
  var patience: TimeInterval = 20

  init(service: Service, keys: ChipKeys, screen: any Screen) {
    self.service = service
    self.keys = keys
    self.screen = screen
  }

  func canUse(_ kind: SecurityKey.Kind) -> Bool { service.computer.securityKeys.contains(kind) }

  func connected(_ peer: Peer) { state.withLock { connected[peer.connection] = .some(nil) } }

  /// Nobody waits for an answer any more, so the question disappears.
  func closed(_ peer: Peer) {
    let its = state.withLock { () -> (any OpenScreen)? in
      state.broadcast()
      return connected.removeValue(forKey: peer.connection) ?? nil
    }
    its?.cancel()
  }

  /// Whether the service's reply is a question.
  static func isNeeded(after reply: Data) -> Bool {
    switch try? Wire.decode(ServiceMessage.self, from: reply) {
    case .locked, .challenge, .unlock: return true
    default: return false
    }
  }

  /// Goes on after `reply`, the service's first answer to `request`, until there is one for the client.
  /// Without `mayAsk`, it only does what needs no question, such as opening the vault with the chip.
  func finish(
    _ reply: Data, to request: ServiceRequest, from peer: Peer, sid: String, mayAsk: Bool = true
  ) -> ServiceMessage {
    // The client then says that the vault is locked, as on other systems. A failure would mean that something
    // is wrong, such as alerts that cannot be read.
    if !mayAsk, case .locked(let locks)? = try? Wire.decode(ServiceMessage.self, from: reply),
      locks.contains(where: { $0.unlockingHandle.isEmpty })
    {
      return .locked([])
    }
    var first: Data? = reply
    let shown = Shown(self, peer, sid, mayAsk: mayAsk)
    defer { shown.close() }
    return answer(shown) { [service] message, _ in
      defer { first = nil }
      return first ?? service.handle(message, from: peer)
    } work: { client in
      client.asks = mayAsk
      // An agent goes on by itself after `decide`.
      if case .use = request { return try client.send(.request(request)) }
      return try client.perform(
        request, prove: { try shown.prove($0, request: $1, uid: peer.uid, of: request) },
        unlock: { _, _ in Data() })
    }
  }

  // MARK: Agents

  static func isWaiting(after reply: Data) -> Bool {
    (try? Wire.decode(ServiceMessage.self, from: reply)) == .notYet
  }

  /// Shows what the agent on this connection waits for, and tells the service what the user says. The agent
  /// only learns that it may go on. It can cancel meanwhile, or lose its access.
  func decide(_ request: ServiceRequest, of peer: Peer, sid: String) {
    let own = Peer(uid: peer.uid, connection: UUID())
    defer { service.disconnected(own) }
    guard let first = take(request, own) else { return }
    let id = first.id
    let isOver = Flag()
    defer {
      isOver.set()
      state.withLock { _ = deciding.remove(id) }
    }
    Thread { [self] in
      while !isOver.isSet {
        if say(.forAgent(id, .waiting), own) != .done { cancelScreen(of: peer) }
        Thread.sleep(forTimeInterval: 0.3)
      }
    }.start()
    let shown = Shown(self, peer, sid)
    defer { shown.close() }
    do {
      let message = try Wire.encode(ClientMessage.request(request))
      var asked = first
      while true {
        let proof = try shown.prove(asked, request: message, uid: peer.uid, of: request)
        // After a wrong passphrase, the same question again.
        guard case .challenge(let again)? = say(.forAgent(id, .proof(proof)), own) else { return }
        asked = again
      }
    } catch { _ = say(.forAgent(id, .cancel), own) }
  }

  /// Two agents can wait for the same, and then each question is for one of them.
  private func take(_ request: ServiceRequest, _ own: Peer) -> Challenge? {
    guard case .agentRequests(let all)? = say(.agentRequests, own) else { return nil }
    return state.withLock {
      let found = all.first { $0.request == request && !deciding.contains($0.challenge.id) }?.challenge
      if let found { deciding.insert(found.id) }
      return found
    }
  }

  private func say(_ message: ClientMessage, _ peer: Peer) -> ServiceMessage? {
    guard let data = try? Wire.encode(message) else { return nil }
    return try? Wire.decode(ServiceMessage.self, from: service.handle(data, from: peer))
  }

  private func cancelScreen(of peer: Peer) {
    let its = state.withLock { connected[peer.connection] ?? nil }
    its?.cancel()
  }

  private final class Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    var isSet: Bool { lock.withLock { value } }
    func set() { lock.withLock { value = true } }
  }

  /// Runs `work` with a client that asks on this screen, and turns errors into an answer.
  func answer(
    _ shown: Shown, exchange: @escaping ServiceClient.Exchange,
    work: (ServiceClient) throws -> ServiceMessage
  ) -> ServiceMessage {
    var warnings: [String] = []
    var isLost = false
    let client = ServiceClient(
      clock: Service.clock,
      openVault: { [keys] in
        do { return try keys.unlock($0.lock, handle: $0.unlockingHandle, for: .index) } catch {
          isLost = true
          throw error
        }
      },
      askPassphrase: { note in
        try shown.passphrase("Your vault is locked. Its passphrase opens it.", note: note, seconds: 180)
      }, exchange: exchange)
    client.warn = { warnings.append($0) }
    let answer: ServiceMessage
    do { answer = try work(client) } catch let error as Denied {
      answer = .failed(error.description, denied: true)
    } catch {
      let text = (error as? Failure)?.description ?? "The service could not finish this"
      answer = .failed(isLost ? ChipKeys.failed : text, denied: false)
    }
    return warnings.reversed().reduce(answer) { .warning($1, $0) }
  }

  // MARK: Taking turns

  fileprivate func open(_ peer: Peer, _ sid: String) throws -> any OpenScreen {
    let end = Date().addingTimeInterval(patience)
    func check() throws {
      guard connected[peer.connection] != nil else { throw Denied("Cancelled") }
    }
    try state.withLock {
      try check()
      while isBusy {
        guard state.wait(until: end) else {
          throw Failure("Another question is on the screen. Answer it first")
        }
        try check()
      }
      isBusy = true
    }
    do {
      let new = try screen.open(for: sid)
      try state.withLock {
        try check()
        connected[peer.connection] = .some(new)
      }
      return new
    } catch {
      done(peer)
      throw error
    }
  }

  fileprivate func done(_ peer: Peer) {
    state.withLock {
      if connected[peer.connection] != nil { connected[peer.connection] = .some(nil) }
      isBusy = false
      state.broadcast()
    }
  }
}

/// The screen of one request, which appears with its first question.
final class Shown {
  private let questions: Questions
  private let peer: Peer
  private let sid: String
  private let mayAsk: Bool
  private var screen: (any OpenScreen)?

  init(_ questions: Questions, _ peer: Peer, _ sid: String, mayAsk: Bool = true) {
    self.mayAsk = mayAsk
    self.questions = questions
    self.peer = peer
    self.sid = sid
  }

  private func current() throws -> any OpenScreen {
    if let screen { return screen }
    guard mayAsk else { throw Failure("This needs an approval") }
    let new = try questions.open(peer, sid)
    screen = new
    return new
  }

  func close() {
    guard let screen else { return }
    screen.cancel()
    self.screen = nil
    questions.done(peer)
  }

  func ask(_ question: Question) throws -> UserAnswer { try current().ask(question) }

  func make(_ name: String) throws -> Data { try current().make(name) }

  /// Asks until it could be a passphrase. Whether it is the right one, the service says.
  func passphrase(_ text: String, note: String? = nil, isNew: Bool = false, seconds: TimeInterval) throws
    -> Data
  {
    let end = Service.clock() + seconds
    var note = note
    while true {
      let answer = try ask(
        Question(
          text: text, note: note, ways: isNew ? .newPassphrase : .passphrase, seconds: end - Service.clock()))
      guard case .typed(let typed) = answer else { throw Denied("Cancelled") }
      guard isNew else { return Self.normal(typed) ?? typed }
      if let good = Self.normal(typed) { return good }
      note = "Use \(Passphrase.minimum) characters or more, up to 1,024 bytes."
    }
  }

  private static func normal(_ typed: Data) -> Data? {
    (try? Passphrase.bytes(String(decoding: typed, as: UTF8.self))).map { Data($0) }
  }

  /// Shows what the service would sign, and nothing that the client says about it.
  func prove(
    _ challenge: Challenge, request: Data, uid: UserID, of asked: ServiceRequest? = nil,
    start: String = "A program wants your approval:\n\n"
  ) throws -> Proof {
    var (start, text, limit) = (start, challenge.text, TimeInterval.infinity)
    if case .use? = asked {
      start =
        "An agent asks for your approval. Nobody can check which program is asking, so approve this only if "
        + "you expect it now. It is for one use.\n\n"
    } else if case .allow(let rule)? = asked, rule.action != nil {
      text += "\n\n" + rule.reviewText
      // The service only accepts access that was asked for in the last two minutes.
      limit = 110
    }
    var ways: Question.Ways = []
    if let kind = challenge.signingKind, questions.canUse(kind) {
      ways.insert(kind == .windowsHello ? .hello : .key)
    }
    if challenge.takesPassphrase { ways.insert(.passphrase) }
    guard !ways.isEmpty else {
      throw Failure("There is no way to approve this here. Run secret service enroll")
    }
    // Whoever waited for the end of another question may have little time left.
    let screen = try current()
    let left = min(challenge.expires - Service.clock(), limit)
    guard left > 5 else { throw Denied("Nobody approved this in time") }
    let answer = try screen.ask(
      Question(
        text: start + text, note: challenge.note, ways: ways, seconds: left))
    let proof: (signature: Data, authenticatorData: Data)?
    var typed = Data()
    switch answer {
    case .typed(let text): (proof, typed) = (nil, Self.normal(text) ?? text)
    case .key, .hello:
      let statement = try Approval.statement(challenge, request: request, uid: uid)
      let signed = try screen.sign(SecurityKey.clientData(for: statement), with: challenge.signingHandle)
      proof = (signed.signature, signed.authenticatorData)
    case .confirmed: throw Denied("Cancelled")
    }
    // The service opens the entries itself, with the chip or with what the passphrase opened.
    let unlocked = challenge.locks.map { _ in Data() }
    guard let proof else { return Proof(id: challenge.id, passphrase: typed, keys: unlocked) }
    return Proof(
      id: challenge.id, signature: proof.signature, authenticatorData: proof.authenticatorData,
      keys: unlocked)
  }
}
