import Foundation
import LinuxCalls
import VaultCore

/// Accepts connections for the service, and recognises each caller before it reads anything from them.
/// Follows the version for a Mac.
package final class ServiceHost: @unchecked Sendable {
  static let maximumConnections = 64
  /// Of all users together. Linux/secret.service allows enough threads and open files for them.
  static let maximumTotal = 1024
  /// How long the content of a message may take, once it has begun, and an answer until it is read.
  var messageSeconds: TimeInterval = 10

  private struct Open {
    let connection: Connection
    var used = Service.clock()
    /// Requests being handled now, without lists.
    var changing = 0
  }
  private let service: Service
  private let listener: Int32
  private let group: gid_t?
  private let key: ServiceKey?
  private let setting: URL
  private let lock = NSLock()
  private var open: [UserID: [UUID: Open]] = [:]
  private var isStopped = false
  /// Each user's lists are handled one at a time, so that however many somebody asks for, a revocation, an
  /// approval or another user waits for one at most.
  private var lists: [UserID: NSLock] = [:]

  /// Only tests, which connect within one process, leave out the group.
  package init(
    service: Service, listener: Int32, group: gid_t?, key: ServiceKey?, setting: URL = Protection.setting
  ) {
    self.service = service
    self.listener = listener
    self.group = group
    self.key = key
    self.setting = setting
    service.watch = { [weak self] in self?.watch() }
  }

  func connections(uid: UserID) -> Int { lock.withLock { open[uid]?.count ?? 0 } }

  package func start() { Thread { self.accept() }.start() }

  func stop() {
    let connections = lock.withLock {
      isStopped = true
      return open.values.flatMap(\.values).map(\.connection)
    }
    // Ends the wait for the next connection, which then closes it.
    shutdown(listener, Int32(SHUT_RDWR))
    connections.forEach { $0.shut() }
  }

  // MARK: Connections

  private func accept() {
    while !lock.withLock({ isStopped }) {
      let socket = secret_accept(listener)
      guard socket >= 0 else {
        // Perhaps there are too many open files for a moment.
        usleep(50_000)
        continue
      }
      let connection = Connection(socket)
      // An administrator can change the setting at any time.
      guard (try? Protection.check(setting)) != nil, let caller = try? VerifiedCaller(socket, group: group)
      else {
        continue
      }
      let peer = Peer(uid: caller.uid, connection: UUID(), process: caller.process)
      guard add(connection, peer) else { continue }
      Thread { self.serve(connection, caller, peer) }.start()
    }
    close(listener)
  }

  private func add(_ connection: Connection, _ peer: Peer) -> Bool {
    let (accepted, closing) = lock.withLock { () -> (Bool, Connection?) in
      let mine = open[peer.uid, default: [:]]
      var closing: UUID?
      if isStopped || open.values.reduce(0, { $0 + $1.count }) >= Self.maximumTotal { return (false, nil) }
      if mine.count >= Self.maximumConnections {
        // One program must not keep others out, least of all a revocation. So the least recently used one
        // goes, even if it is waiting for a list, but never an approval or a change.
        let free = mine.filter {
          $0.value.changing == 0 && !service.isWaiting(Peer(uid: peer.uid, connection: $0.key))
        }
        closing = free.min { $0.value.used < $1.value.used }?.key
        guard closing != nil else { return (false, nil) }
      }
      let old = closing.flatMap { open[peer.uid]?.removeValue(forKey: $0) }
      open[peer.uid, default: [:]][peer.connection] = Open(connection: connection)
      return (true, old?.connection)
    }
    closing?.shut()
    return accepted
  }

  private func serve(_ connection: Connection, _ caller: VerifiedCaller, _ peer: Peer) {
    // One message at a time. The client also waits for each answer.
    while let message = try? connection.receive(limit: Wire.limit, start: nil, seconds: messageSeconds),
      // Its number could already belong to a program in another terminal.
      caller.isRunning
    {
      if message.isEmpty {
        // The client cannot connect again, so this stands for a new connection.
        service.disconnected(peer)
        continue
      }
      guard let reply = answer(message, connection, peer) else { break }
      guard (try? connection.send(reply, seconds: messageSeconds)) != nil else { break }
    }
    lock.withLock {
      open[peer.uid]?[peer.connection] = nil
      if open[peer.uid]?.isEmpty == true { open[peer.uid] = nil }
    }
    connection.shut()
    service.disconnected(peer)
  }

  /// Nil if nobody waits for it any more.
  private func answer(_ message: Data, _ connection: Connection, _ peer: Peer) -> Data? {
    if Self.onlyLists(message) {
      let turn = lock.withLock { () -> NSLock in
        let turn = lists[peer.uid] ?? NSLock()
        lists[peer.uid] = turn
        return turn
      }
      return turn.withLock { connection.isClosed ? nil : handle(message, connection, peer) }
    }
    count(peer, 1)
    defer { count(peer, -1) }
    return handle(message, connection, peer)
  }

  private static func onlyLists(_ message: Data) -> Bool {
    guard message.count < 4096 else { return false }
    switch try? Wire.decode(ClientMessage.self, from: message) {
    case .request(.list), .request(.grants), .request(.history): return true
    default: return false
    }
  }

  private func count(_ peer: Peer, _ change: Int) {
    lock.withLock {
      open[peer.uid]?[peer.connection]?.changing += change
      open[peer.uid]?[peer.connection]?.used = Service.clock()
    }
  }

  private func handle(_ message: Data, _ connection: Connection, _ peer: Peer) -> Data? {
    guard let reply = wait(for: message, connection, peer) else { return nil }
    // The service opens the vault itself with the key of the computer, so clients never see any key.
    guard let locks = Self.locks(in: reply), locks.contains(where: { !$0.unlockingHandle.isEmpty }) else {
      return reply
    }
    let lost = try? Wire.encode(ServiceMessage.failed(ServiceKey.lost, denied: false))
    guard let keys = key?.open(locks, uid: peer.uid), !keys.isEmpty,
      let opening = try? Wire.encode(ClientMessage.open(keys: keys)),
      let opened = wait(for: opening, connection, peer),
      (try? Wire.decode(ServiceMessage.self, from: opened)) == .done
    else { return lost }
    return wait(for: message, connection, peer)
  }

  private static func locks(in reply: Data) -> [VaultLock]? {
    guard reply.count < 65536, case .locked(let locks)? = try? Wire.decode(ServiceMessage.self, from: reply)
    else { return nil }
    return locks
  }

  /// Requests to websites take long. If the client goes away meanwhile, its approvals end at once.
  private func wait(for message: Data, _ connection: Connection, _ peer: Peer) -> Data? {
    final class Answer: @unchecked Sendable { var data = Data() }
    let answer = Answer(), done = DispatchSemaphore(value: 0)
    service.handle(message, from: peer) {
      answer.data = $0
      done.signal()
    }
    while done.wait(timeout: .now() + 0.25) == .timedOut {
      if connection.isClosed { return nil }
    }
    return answer.data
  }

  // MARK: When the user leaves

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
