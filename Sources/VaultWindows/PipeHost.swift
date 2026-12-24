import Foundation
import VaultCore

/// Accepts connections for the service. It knows which user is asking, but not which program: on Windows,
/// a program can change any other program of the same user.
package final class PipeHost: @unchecked Sendable {
  /// Together, for all users.
  static let maximumUnknown = 64
  /// How many clients can connect at the same moment. With one, a program that connects without a pause
  /// takes most turns.
  private static let entrances = 8
  /// How long a client may take to send a message that it has begun, or to read an answer.
  var seconds: TimeInterval = 10

  private let connections: Connections
  private let accounts: Accounts
  private let name: String
  private let owner: String
  private let lock = NSLock()
  /// Windows says who a client is only after its first message. The oldest comes first.
  private var unknown: [Pipe] = []
  /// Those that wait for a client.
  private var free: [Pipe] = []
  private var isStopped = false
  private let work = Work()

  /// Only tests, which connect within one account, use another name and owner.
  package init(
    service: Service, accounts: Accounts, keys: ChipKeys, name: String? = nil,
    owner: String = ServiceAccount.sid
  ) {
    self.accounts = accounts
    self.name = name ?? Pipe.name
    self.owner = owner
    connections = Connections(service: service) { [work] message, peer, reply in
      guard work.begin() else { return reply(Data()) }
      service.handle(message, from: peer) {
        let answer = Self.opened($0, message, peer, service, keys)
        work.end()
        reply(answer)
      }
    }
  }

  // For tests.
  var silent: Int { lock.withLock { unknown.count } }
  var busy: Int { work.busy }
  func connections(uid: UserID) -> Int { connections.count(uid: uid) }

  // MARK: Starting and stopping

  /// Fails if another program already has a pipe with this name.
  package func start() throws {
    do {
      for i in 0..<Self.entrances { free.append(try Pipe.listen(name, owner: owner, first: i == 0)) }
    } catch {
      free = []
      throw Failure("Another program uses the name of the service's connection")
    }
    for pipe in free {
      thread { [self] in
        var next: Pipe? = pipe
        while let pipe = next { next = accept(pipe) }
      }
    }
  }

  /// Returns when no message is being handled any more, because the program ends right afterwards.
  package func stop() {
    let all = lock.withLock { () -> [Pipe] in
      isStopped = true
      // Otherwise the name would stay taken.
      defer { free = [] }
      return unknown + free
    }
    all.forEach { $0.cancel() }
    connections.closeAll()
    // Windows was told to expect at most 30 seconds.
    work.stop(seconds: 25)
  }

  /// The messages being handled.
  private final class Work: @unchecked Sendable {
    private let state = NSCondition()
    private var count = 0
    private var isStopped = false

    var busy: Int { state.withLock { count } }

    /// False if nothing new may begin.
    func begin() -> Bool {
      state.withLock {
        if !isStopped { count += 1 }
        return !isStopped
      }
    }
    func end() {
      state.withLock {
        count -= 1
        state.broadcast()
      }
    }
    func stop(seconds: TimeInterval) {
      let end = Date().addingTimeInterval(seconds)
      state.withLock {
        isStopped = true
        while count > 0, state.wait(until: end) {}
      }
    }
  }

  private func thread(_ work: @escaping @Sendable () -> Void) { Thread(block: work).start() }

  /// Returns the pipe for the next client, or nil once everything stops.
  private func accept(_ pipe: Pipe) -> Pipe? {
    let isConnected = (try? pipe.accept()) != nil
    // There is always one that belongs to the service, so that no other program can take the name.
    var next: Pipe?
    while next == nil {
      let isDone = lock.withLock { () -> Bool in
        guard !isStopped else { return true }
        next = try? Pipe.listen(name, owner: owner, first: false)
        guard let next else { return false }
        free.removeAll { $0 === pipe }
        free.append(next)
        return true
      }
      if isDone { break }
      Thread.sleep(forTimeInterval: 0.1)
    }
    guard isConnected, next != nil else { return next }
    // Whoever sends nothing must not keep others out.
    let closing = lock.withLock { () -> Pipe? in
      unknown.append(pipe)
      return unknown.count > Self.maximumUnknown ? unknown.removeFirst() : nil
    }
    closing?.cancel()
    thread { [self] in serve(pipe) }
    return next
  }

  // MARK: One connection

  private func serve(_ pipe: Pipe) {
    let first = try? pipe.receive(limit: Wire.limit, seconds: seconds)
    let caller = first == nil ? nil : try? pipe.caller()
    let uid = caller.flatMap { try? accounts.number(for: $0.sid) }
    lock.withLock { unknown.removeAll { $0 === pipe } }
    guard let first, let caller, let uid else { return }
    let peer = Peer(uid: uid, connection: UUID(), process: caller.process)
    guard connections.admit(peer, close: { pipe.cancel() }) else { return }
    defer { connections.closed(peer) }
    // It may have been stopped just before.
    guard !lock.withLock({ isStopped }) else { return }
    var message = first
    while let answer = try? handle(message, from: peer, pipe),
      (try? pipe.send(answer, seconds: seconds)) != nil,
      let following = try? pipe.receive(limit: Wire.limit, seconds: seconds, patient: true),
      // A connection stays with one user, even if a program passes it on.
      (try? pipe.caller())?.sid == caller.sid
    { message = following }
  }

  // MARK: One message

  private func handle(_ message: Data, from peer: Peer, _ pipe: Pipe) throws -> Data {
    let answer = try Pipe.Answer()
    connections.handle(message, from: peer) { answer.set($0) }
    return try pipe.wait(for: answer)
  }

  /// If the vault is still locked and there is a chip, opens it and asks again. On a Mac, the client does
  /// this, but here only the service can use the chip.
  private static func opened(
    _ reply: Data, _ message: Data, _ peer: Peer, _ service: Service, _ keys: ChipKeys
  ) -> Data {
    guard reply.count < 16_384,
      case .locked(let locks)? = try? Wire.decode(ServiceMessage.self, from: reply), !locks.isEmpty,
      locks.allSatisfy({ !$0.unlockingHandle.isEmpty })
    else { return reply }
    let found = locks.compactMap { try? keys.unlock($0.lock, handle: $0.unlockingHandle, for: .index) }
    guard !found.isEmpty, let open = try? Wire.encode(ClientMessage.open(keys: found)) else {
      return (try? Wire.encode(ServiceMessage.failed(ChipKeys.failed, denied: false))) ?? Data()
    }
    let result = service.handle(open, from: peer)
    guard (try? Wire.decode(ServiceMessage.self, from: result)) == .done else { return result }
    return service.handle(message, from: peer)
  }
}
