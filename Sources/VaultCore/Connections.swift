import Foundation

/// The open connections of the service: how many each user may have, which requests run at the same time,
/// and when to look whether a user has left. Each system only accepts them and passes on messages.
package final class Connections: @unchecked Sendable {
  package typealias Handle = (_ message: Data, _ peer: Peer, _ reply: @escaping (Data) -> Void) -> Void
  /// For each user.
  package static let maximum = 64

  private let service: Service
  private let answer: Handle
  private let lock = NSLock()
  /// Each user's lists are handled one at a time, so that however many somebody asks for, a revocation, an
  /// approval or another user waits for one at most.
  private var lists: [UserID: DispatchQueue] = [:]
  private struct Open {
    let close: () -> Void
    var used: TimeInterval
    /// Requests being handled now, without lists.
    var changing = 0
  }
  private var open: [UserID: [UUID: Open]] = [:]
  private var total = 0
  private let watching = DispatchQueue(label: "watching")
  private var timer: DispatchSourceTimer?

  /// `answer` is for a system where more has to happen than asking the service, such as opening the vault.
  package init(service: Service, answer: Handle? = nil) {
    self.service = service
    self.answer = answer ?? { service.handle($0, from: $1, reply: $2) }
    service.watch = { [weak self] in self?.watch() }
  }

  /// Connections ever accepted.
  package var accepted: Int { lock.withLock { total } }
  package func count(uid: UserID) -> Int { lock.withLock { open[uid]?.count ?? 0 } }

  /// False if the user has too many that are busy. `close` may be called from any thread, and
  /// `closed` must still follow.
  package func admit(_ peer: Peer, close: @escaping () -> Void) -> Bool {
    let (accepted, closing) = lock.withLock { () -> (Bool, Open?) in
      let mine = open[peer.uid, default: [:]]
      var closing: UUID?
      if mine.count >= Self.maximum {
        // One program must not keep others out, least of all a revocation. A closed client
        // connects again by itself, and at worst asks for an approval once more. The least recently
        // used one goes, even if it is waiting for a list, but never an approval or a change.
        // Preferring idle ones would close a command that is between two messages.
        let free = mine.filter {
          $0.value.changing == 0 && !service.isWaiting(Peer(uid: peer.uid, connection: $0.key))
        }
        closing = free.min { $0.value.used < $1.value.used }?.key
        guard closing != nil else { return (false, nil) }
      }
      let old = closing.flatMap { open[peer.uid]?.removeValue(forKey: $0) }
      open[peer.uid, default: [:]][peer.connection] = Open(close: close, used: service.uptime())
      total += 1
      return (true, old)
    }
    closing?.close()
    return accepted
  }

  /// `reply` is called once, perhaps on another thread. It gets no data if the connection has closed.
  package func handle(_ message: Data, from peer: Peer, reply: @escaping (Data) -> Void) {
    if Self.onlyLists(message) {
      let queue = lock.withLock { () -> DispatchQueue in
        let queue = lists[peer.uid] ?? DispatchQueue(label: "lists")
        lists[peer.uid] = queue
        return queue
      }
      return queue.async { [self] in
        // Nobody waits for it any more if the connection was closed.
        guard isOpen(peer) else { return reply(Data()) }
        answer(message, peer, reply)
      }
    }
    count(peer, 1)
    answer(message, peer) { [self] in
      count(peer, -1)
      reply($0)
    }
  }

  /// The connection is gone, whoever closed it.
  package func closed(_ peer: Peer) {
    lock.withLock {
      open[peer.uid]?[peer.connection] = nil
      if open[peer.uid]?.isEmpty == true { open[peer.uid] = nil }
    }
    service.disconnected(peer)
  }

  package func closeAll() {
    let all = lock.withLock { open.values.flatMap(\.values) }
    all.forEach { $0.close() }
  }

  private static func onlyLists(_ message: Data) -> Bool {
    guard message.count < 4096 else { return false }
    switch try? Wire.decode(ClientMessage.self, from: message) {
    case .request(.list), .request(.grants), .request(.history): return true
    default: return false
    }
  }

  private func isOpen(_ peer: Peer) -> Bool {
    lock.withLock { open[peer.uid]?[peer.connection] != nil }
  }

  private func count(_ peer: Peer, _ change: Int) {
    lock.withLock {
      open[peer.uid]?[peer.connection]?.changing += change
      open[peer.uid]?[peer.connection]?.used = service.uptime()
    }
  }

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
