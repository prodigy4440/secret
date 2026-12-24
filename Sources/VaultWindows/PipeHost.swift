import Foundation
import VaultCore

/// Accepts connections for the service. It knows which user is asking, but not which program: on Windows,
/// a program can change any other program of the same user.
package final class PipeHost: @unchecked Sendable {
  static let maximumConnections = 64
  /// How long a client may take to send a message that it has begun, or to read an answer.
  var seconds: TimeInterval = 10

  private let service: Service
  private let accounts: Accounts
  private let keys: ChipKeys
  private let name: String
  private let owner: String
  private let lock = NSLock()
  /// Lists are handled one at a time, so that however many are asked for, a revocation or an approval
  /// waits for one at most.
  private let lists = DispatchQueue(label: "lists")

  private struct Open {
    let pipe: Pipe
    var used = Service.clock()
    /// Requests being handled now, without lists.
    var changing = 0
  }
  private var open: [UserID: [UUID: Open]] = [:]
  /// Windows says who a client is only after its first message. The oldest comes first.
  private var unknown: [Pipe] = []
  private var next: Pipe?
  private var isStopped = false

  /// Only tests, which connect within one account, use another name and owner.
  package init(
    service: Service, accounts: Accounts, keys: ChipKeys, name: String? = nil,
    owner: String = ServiceAccount.sid
  ) {
    self.service = service
    self.accounts = accounts
    self.keys = keys
    self.name = name ?? Pipe.name
    self.owner = owner
    service.watch = { [weak self] in self?.watch() }
  }

  // For tests.
  var silent: Int { lock.withLock { unknown.count } }
  func connections(uid: UserID) -> Int { lock.withLock { open[uid]?.count ?? 0 } }

  // MARK: Starting and stopping

  /// Fails if another program already has a pipe with this name.
  package func start() throws {
    do { next = try Pipe.listen(name, owner: owner, first: true) } catch {
      throw Failure("Another program uses the name of the service's connection")
    }
    thread { [self] in while acceptOne() {} }
  }

  package func stop() {
    let all = lock.withLock { () -> [Pipe] in
      isStopped = true
      return open.values.flatMap(\.values).map(\.pipe) + unknown + [next].compactMap { $0 }
    }
    all.forEach { $0.cancel() }
  }

  private func thread(_ work: @escaping @Sendable () -> Void) { Thread(block: work).start() }

  private func acceptOne() -> Bool {
    guard let pipe = lock.withLock({ isStopped ? nil : next }) else { return false }
    let isConnected = (try? pipe.accept()) != nil
    // There is always one that belongs to the service, so that no other program can take the name.
    while true {
      let isDone = lock.withLock { () -> Bool in
        next = isStopped ? nil : try? Pipe.listen(name, owner: owner, first: false)
        return next != nil || isStopped
      }
      if isDone { break }
      Thread.sleep(forTimeInterval: 0.1)
    }
    guard isConnected, !lock.withLock({ isStopped }) else { return true }
    // Whoever sends nothing must not keep others out.
    let closing = lock.withLock { () -> Pipe? in
      unknown.append(pipe)
      return unknown.count > Self.maximumConnections ? unknown.removeFirst() : nil
    }
    closing?.cancel()
    thread { [self] in serve(pipe) }
    return true
  }

  // MARK: One connection

  private func serve(_ pipe: Pipe) {
    let first = try? pipe.receive(limit: Wire.limit, seconds: seconds)
    let caller = first == nil ? nil : try? pipe.caller()
    let uid = caller.flatMap { try? accounts.number(for: $0.sid) }
    lock.withLock { unknown.removeAll { $0 === pipe } }
    guard let first, let caller, let uid else { return }
    let peer = Peer(uid: uid, connection: UUID(), process: caller.process)
    guard admit(peer, pipe) else { return }
    var message = first
    while let answer = try? handle(message, from: peer, pipe),
      (try? pipe.send(answer, seconds: seconds)) != nil,
      let following = try? pipe.receive(limit: Wire.limit, seconds: seconds, patient: true),
      // A connection stays with one user, even if a program passes it on.
      (try? pipe.caller())?.sid == caller.sid
    { message = following }
    closed(peer)
  }

  private func admit(_ peer: Peer, _ pipe: Pipe) -> Bool {
    let (accepted, closing) = lock.withLock { () -> (Bool, Pipe?) in
      guard !isStopped else { return (false, nil) }
      let mine = open[peer.uid, default: [:]]
      var closing: UUID?
      if mine.count >= Self.maximumConnections {
        // The same rule as on a Mac: the least recently used one goes, but never an approval or a change.
        let free = mine.filter {
          $0.value.changing == 0 && !service.isWaiting(Peer(uid: peer.uid, connection: $0.key))
        }
        closing = free.min { $0.value.used < $1.value.used }?.key
        guard closing != nil else { return (false, nil) }
      }
      let old = closing.flatMap { open[peer.uid]?.removeValue(forKey: $0) }
      open[peer.uid, default: [:]][peer.connection] = Open(pipe: pipe)
      return (true, old?.pipe)
    }
    closing?.cancel()
    return accepted
  }

  private func closed(_ peer: Peer) {
    lock.withLock {
      open[peer.uid]?[peer.connection] = nil
      if open[peer.uid]?.isEmpty == true { open[peer.uid] = nil }
    }
    service.disconnected(peer)
  }

  private func isOpen(_ peer: Peer) -> Bool { lock.withLock { open[peer.uid]?[peer.connection] != nil } }

  private func count(_ peer: Peer, _ change: Int) {
    lock.withLock {
      open[peer.uid]?[peer.connection]?.changing += change
      open[peer.uid]?[peer.connection]?.used = Service.clock()
    }
  }

  // MARK: One message

  private func handle(_ message: Data, from peer: Peer, _ pipe: Pipe) throws -> Data {
    let answer = try Pipe.Answer()
    if Self.onlyLists(message) {
      lists.async { [self] in
        // Nobody waits for it any more if the connection was closed.
        guard isOpen(peer) else { return }
        service.handle(message, from: peer) { [self] in answer.set(opened($0, message, peer)) }
      }
    } else {
      count(peer, 1)
      service.handle(message, from: peer) { [self] in
        let reply = opened($0, message, peer)
        count(peer, -1)
        answer.set(reply)
      }
    }
    return try pipe.wait(for: answer)
  }

  private static func onlyLists(_ message: Data) -> Bool {
    guard message.count < 4096 else { return false }
    switch try? Wire.decode(ClientMessage.self, from: message) {
    case .request(.list), .request(.grants), .request(.history): return true
    default: return false
    }
  }

  /// If the vault is still locked and there is a chip, opens it and asks again. On a Mac, the client does
  /// this, but here only the service can use the chip.
  private func opened(_ reply: Data, _ message: Data, _ peer: Peer) -> Data {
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

  // MARK: Leaving

  private let watching = DispatchQueue(label: "watching")
  private var timer: DispatchSourceTimer?

  /// Looks every two seconds whether the user has left, but only while that would end something.
  private func watch() {
    watching.async { [self] in
      guard timer == nil else { return }
      let new = DispatchSource.makeTimerSource(queue: watching)
      new.schedule(deadline: .now() + 2, repeating: 2)
      new.setEventHandler { [weak self] in
        guard let self, !service.checkPresence() else { return }
        timer?.cancel()
        timer = nil
      }
      timer = new
      new.resume()
    }
  }
}
