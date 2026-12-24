import Foundation
import LinuxCalls
import VaultCore

/// Accepts connections for the service, and recognises each caller before it reads anything from them.
package final class ServiceHost: @unchecked Sendable {
  /// Of all users together. Linux/secret.service allows enough threads and open files for them.
  var maximumTotal = 1024
  /// How long the content of a message may take, once it has begun, and an answer until it is read.
  var messageSeconds: TimeInterval = 10

  private let connections: Connections
  private let listener: Int32
  private let group: gid_t?
  private let setting: URL
  private let lock = NSLock()
  private var total = 0
  private var isStopped = false
  /// Messages that the service is working on, and whether it takes no more of them.
  private var working = 0
  private var isEnding = false

  /// Only tests, which connect within one process, leave out the group.
  package init(
    service: Service, listener: Int32, group: gid_t?, key: ServiceKey?, setting: URL = Protection.setting
  ) {
    connections = Connections(service: service, answer: Self.answer(service, key))
    self.listener = listener
    self.group = group
    self.setting = setting
  }

  func connections(uid: UserID) -> Int { connections.count(uid: uid) }

  package func start() { Thread { self.accept() }.start() }

  func stop() {
    lock.withLock { isStopped = true }
    // Ends the wait for the next connection.
    shutdown(listener, Int32(SHUT_RDWR))
    connections.closeAll()
  }

  /// Finishes what the service is doing, and begins nothing new. Then the process can end without leaving a
  /// change of which nobody knows whether it was made.
  func finish(seconds: TimeInterval) {
    lock.withLock { isEnding = true }
    let end = Service.clock() + seconds
    while lock.withLock({ working > 0 }), Service.clock() < end { usleep(20_000) }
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
      guard (try? Protection.check(setting)) != nil,
        let caller = try? VerifiedCaller(socket, group: group)
      else { continue }
      let peer = Peer(uid: caller.uid, connection: UUID(), process: caller.process)
      guard lock.withLock({ !isStopped && !isEnding && total < maximumTotal }),
        connections.admit(peer, close: { connection.shut() })
      else { continue }
      lock.withLock { total += 1 }
      Thread { self.serve(connection, caller, peer) }.start()
    }
    close(listener)
  }

  private func serve(_ connection: Connection, _ caller: VerifiedCaller, _ peer: Peer) {
    // One message at a time. The client also waits for each answer.
    while let message = try? connection.receive(limit: Wire.limit, start: nil, seconds: messageSeconds),
      // Its number could already belong to a program in another terminal.
      caller.isRunning
    {
      if message.isEmpty {
        // The client cannot connect again, so this stands for a new connection.
        connections.closed(peer)
        guard connections.admit(peer, close: { connection.shut() }) else { break }
        continue
      }
      guard begins() else { break }
      defer { lock.withLock { working -= 1 } }
      guard let reply = answer(message, connection, peer),
        (try? connection.send(reply, seconds: messageSeconds)) != nil
      else { break }
    }
    connection.shut()
    connections.closed(peer)
    lock.withLock { total -= 1 }
  }

  private func begins() -> Bool {
    lock.withLock {
      if !isEnding { working += 1 }
      return !isEnding
    }
  }

  /// Nil if nobody waits for it any more. Requests to websites take long. If the client goes away meanwhile,
  /// its approvals end at once.
  private func answer(_ message: Data, _ connection: Connection, _ peer: Peer) -> Data? {
    final class Answer: @unchecked Sendable { var data = Data() }
    let answer = Answer(), done = DispatchSemaphore(value: 0)
    connections.handle(message, from: peer) {
      answer.data = $0
      done.signal()
    }
    while done.wait(timeout: .now() + 0.25) == .timedOut {
      if connection.isClosed { return nil }
    }
    return answer.data
  }

  // MARK: The key of the computer

  /// The service opens the vault itself with that key, so clients never see it.
  static func answer(_ service: Service, _ key: ServiceKey?) -> Connections.Handle {
    { message, peer, reply in
      service.handle(message, from: peer) { first in
        guard let locks = locks(in: first), locks.contains(where: { !$0.unlockingHandle.isEmpty }) else {
          return reply(first)
        }
        let user = user(of: message, from: peer)
        guard let keys = key?.open(locks, uid: user.uid), !keys.isEmpty,
          let opening = try? Wire.encode(ClientMessage.open(keys: keys))
        else { return reply(lost) }
        service.handle(opening, from: user) {
          guard (try? Wire.decode(ServiceMessage.self, from: $0)) == .done else { return reply(lost) }
          service.handle(message, from: peer, reply: reply)
        }
      }
    }
  }

  /// Whose vault this is about. An administrator who sets up a user has none.
  private static func user(of message: Data, from peer: Peer) -> Peer {
    guard peer.uid == 0, case .asUser(let uid, _)? = try? Wire.decode(ClientMessage.self, from: message)
    else { return peer }
    return Peer(uid: uid, connection: peer.connection)
  }

  private static var lost: Data {
    (try? Wire.encode(ServiceMessage.failed(ServiceKey.lost, denied: false))) ?? Data()
  }

  private static func locks(in reply: Data) -> [VaultLock]? {
    guard reply.count < 65536, case .locked(let locks)? = try? Wire.decode(ServiceMessage.self, from: reply)
    else { return nil }
    return locks
  }
}
