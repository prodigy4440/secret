import Foundation
import VaultCore

/// Whether Windows Hello is offered. Its PIN window, and whether it accepts the account of the screen, have to
/// be tried on a computer that has it. If that fails, this is the only place to change: security keys and the
/// passphrase stay.
package enum WindowsHello {
  package static let isOffered = true
}

/// Asks the user whatever the service wants to know before it answers a request. On a Mac, the client does this.
/// Here a client could be controlled by another program, so it never sees a question, and only waits.
final class Questions: @unchecked Sendable {
  private let service: Service
  fileprivate let keys: ChipKeys
  private let screen: any Screen
  private let state = NSCondition()
  /// There is one screen, for one request at a time.
  private var isBusy = false
  /// The connections that are open, with the screen that answers them.
  private var connected: [UUID: (any OpenScreen)?] = [:]
  private var isStopped = false
  /// How long a request waits for the end of another one.
  var patience: TimeInterval = 20

  init(service: Service, keys: ChipKeys, screen: any Screen) {
    self.service = service
    self.keys = keys
    self.screen = screen
  }

  func connected(_ peer: Peer) { state.withLock { connected[peer.connection] = .some(nil) } }

  /// Nobody waits for an answer any more, so the question disappears.
  func closed(_ peer: Peer) {
    let its = state.withLock { () -> (any OpenScreen)? in
      state.broadcast()
      return connected.removeValue(forKey: peer.connection) ?? nil
    }
    its?.cancel()
  }

  func stop() {
    let all = state.withLock { () -> [any OpenScreen] in
      isStopped = true
      state.broadcast()
      return connected.values.compactMap { $0 }
    }
    all.forEach { $0.cancel() }
  }

  /// Whether the service's reply is a question.
  static func isNeeded(after reply: Data) -> Bool {
    switch try? Wire.decode(ServiceMessage.self, from: reply) {
    case .locked, .challenge, .unlock: return true
    default: return false
    }
  }

  /// Goes on after `reply`, the service's first answer to `request`, until there is one for the client.
  func finish(_ reply: Data, to request: ServiceRequest, from peer: Peer, sid: String) -> ServiceMessage {
    var first: Data? = reply
    let shown = Shown(self, peer, sid)
    defer { shown.close() }
    return answer(shown) { [service] message, _ in
      defer { first = nil }
      return first ?? service.handle(message, from: peer)
    } work: { client in
      try client.perform(
        request, prove: { try shown.prove($0, request: $1, uid: peer.uid) },
        unlock: { [keys] in try keys.unlock($0, handle: $1) })
    }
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
      guard !isStopped, connected[peer.connection] != nil else { throw Denied("Cancelled") }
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
  private let keys: ChipKeys
  private let peer: Peer
  private let sid: String
  private var screen: (any OpenScreen)?

  init(_ questions: Questions, _ peer: Peer, _ sid: String) {
    self.questions = questions
    keys = questions.keys
    self.peer = peer
    self.sid = sid
  }

  private func current() throws -> any OpenScreen {
    if let screen { return screen }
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
    _ challenge: Challenge, request: Data, uid: UserID, start: String = "A program wants your approval:\n\n"
  ) throws -> Proof {
    var ways: Question.Ways = []
    switch challenge.signingKind {
    case .windowsHello? where WindowsHello.isOffered: ways.insert(.hello)
    case .securityKey?: ways.insert(.key)
    default: break
    }
    if challenge.takesPassphrase { ways.insert(.passphrase) }
    guard !ways.isEmpty else {
      throw Failure("There is no way to approve this here. Run secret service enroll")
    }
    // Whoever waited for the end of another question may have little time left.
    let screen = try current()
    let left = challenge.expires - Service.clock()
    guard left > 5 else { throw Denied("Nobody approved this in time") }
    let answer = try screen.ask(
      Question(
        text: start + challenge.text, note: challenge.note, ways: ways,
        seconds: left))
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
    // Only now, so that nothing is unlocked for a request that nobody approves. The service still checks it.
    let unlocked = try challenge.locks.map { try keys.unlock($0, handle: challenge.unlockingHandle) }
    guard let proof else { return Proof(id: challenge.id, passphrase: typed, keys: unlocked) }
    return Proof(
      id: challenge.id, signature: proof.signature, authenticatorData: proof.authenticatorData,
      keys: unlocked)
  }
}
