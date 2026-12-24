import Foundation
import VaultCore

@objc protocol ServiceLink {
  func handle(_ message: Data, reply: @escaping (Data) -> Void)
}

/// Accepts connections for the service. macOS checks each caller's code before any message arrives.
package final class ServiceHost: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
  static let maximumConnections = 64
  let listener: NSXPCListener
  private let service: Service
  private let lock = NSLock()
  /// Lists are handled one at a time, so that however many are asked for, a revocation or an
  /// approval waits for one at most.
  private let lists = DispatchQueue(label: "lists")
  private struct Open {
    let connection: NSXPCConnection
    var used = Service.clock()
    /// Requests being handled now, without lists.
    var changing = 0
  }
  private var open: [uid_t: [UUID: Open]] = [:]
  private var total = 0

  private final class Caller: NSObject, ServiceLink {
    let peer: Peer
    weak var host: ServiceHost?
    init(peer: Peer, host: ServiceHost) { (self.peer, self.host) = (peer, host) }
    func handle(_ message: Data, reply: @escaping (Data) -> Void) {
      guard let host else { return reply(Data()) }
      if Self.onlyLists(message) {
        return host.lists.async { [peer] in
          // Nobody waits for it any more if the connection was closed.
          guard host.isOpen(peer) else { return reply(Data()) }
          host.service.handle(message, from: peer, reply: reply)
        }
      }
      host.count(peer, 1)
      host.service.handle(message, from: peer) { [peer] in
        host.count(peer, -1)
        reply($0)
      }
    }
    private static func onlyLists(_ message: Data) -> Bool {
      guard message.count < 4096 else { return false }
      switch try? Wire.decode(ClientMessage.self, from: message) {
      case .request(.list), .request(.grants), .request(.history): return true
      default: return false
      }
    }
  }

  /// Only tests, which connect within one process, leave out the requirement.
  package init(service: Service, listener: NSXPCListener, requirement: String?) {
    self.service = service
    self.listener = listener
    super.init()
    if let requirement { listener.setConnectionCodeSigningRequirement(requirement) }
    listener.delegate = self
    service.watch = { [weak self] in self?.watch() }
  }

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

  /// For tests: connections ever accepted.
  var accepted: Int { lock.withLock { total } }
  func connections(uid: uid_t) -> Int { lock.withLock { open[uid]?.count ?? 0 } }

  package func start() { listener.resume() }

  func stop() {
    listener.invalidate()
    let connections = lock.withLock { open.values.flatMap(\.values).map(\.connection) }
    connections.forEach { $0.invalidate() }
  }

  package func listener(_ listener: NSXPCListener, shouldAcceptNewConnection new: NSXPCConnection) -> Bool {
    let peer = Peer(
      uid: new.effectiveUserIdentifier, connection: UUID(), process: new.processIdentifier)
    let (accepted, closing) = lock.withLock { () -> (Bool, NSXPCConnection?) in
      let mine = open[peer.uid, default: [:]]
      var closing: UUID?
      if mine.count >= Self.maximumConnections {
        // One program must not keep others out, least of all a revocation. A closed client
        // connects again by itself, and at worst asks for Touch ID once more. The least recently
        // used one goes, even if it is waiting for a list, but never an approval or a change.
        // Preferring idle ones would close a command that is between two messages.
        let free = mine.filter {
          $0.value.changing == 0 && !service.isWaiting(Peer(uid: peer.uid, connection: $0.key))
        }
        closing = free.min { $0.value.used < $1.value.used }?.key
        guard closing != nil else { return (false, nil) }
      }
      let old = closing.flatMap { open[peer.uid]?.removeValue(forKey: $0) }
      open[peer.uid, default: [:]][peer.connection] = Open(connection: new)
      total += 1
      return (true, old?.connection)
    }
    guard accepted else { return false }
    closing?.invalidate()
    new.exportedInterface = NSXPCInterface(with: ServiceLink.self)
    new.exportedObject = Caller(peer: peer, host: self)
    new.invalidationHandler = { [weak self] in self?.closed(peer) }
    // A client that crashes only interrupts the connection.
    new.interruptionHandler = { [weak new] in new?.invalidate() }
    new.resume()
    return true
  }

  private func isOpen(_ peer: Peer) -> Bool {
    lock.withLock { open[peer.uid]?[peer.connection] != nil }
  }

  private func count(_ peer: Peer, _ change: Int) {
    lock.withLock {
      open[peer.uid]?[peer.connection]?.changing += change
      open[peer.uid]?[peer.connection]?.used = Service.clock()
    }
  }

  private func closed(_ peer: Peer) {
    lock.withLock {
      open[peer.uid]?[peer.connection] = nil
      if open[peer.uid]?.isEmpty == true { open[peer.uid] = nil }
    }
    service.disconnected(peer)
  }
}

/// The service may or may not have acted on the message.
package struct Unanswered: Error, CustomStringConvertible {
  package let description = "The secret service did not answer. Run secret service status"
}

package final class ServiceClient {
  package typealias Prove = (Challenge, Data) throws -> Proof
  package typealias Unlock = (_ lock: Data, _ handle: Data) throws -> Data
  private let connection: NSXPCConnection
  /// Only tests, which have no security chip, use another one.
  var openVault: (VaultLock) throws -> Data = {
    try EnclaveKeys.unlock($0.lock, handle: $0.unlockingHandle, for: .index)
  }
  /// Without a chip, asks for the passphrase that opens the vault. Only tests use another one.
  var askPassphrase: (_ note: String?) throws -> Data = {
    try PassphraseWindow.ask("open your vault", note: $0, seconds: 180)
  }
  static let noDesktop = "A passphrase needs a logged-in desktop session"
  /// When that window last did not help. One command asks the service several things, and must not open
  /// it again for each of them.
  private var refused: TimeInterval?
  var clock: () -> TimeInterval = Service.clock
  /// Whether a window may open. Not for tab completion, which nobody would expect to ask.
  package var asks = true
  /// Tells the user about something that did not stop the request.
  package var warn: (String) -> Void = {
    try? FileHandle.standardError.write(contentsOf: Data("secret: \($0)\n".utf8))
  }
  /// Tab completion must not make the user wait.
  package var seconds: TimeInterval = 30

  init(connection: NSXPCConnection, requirement: String?) {
    self.connection = connection
    connection.remoteObjectInterface = NSXPCInterface(with: ServiceLink.self)
    if let requirement { connection.setCodeSigningRequirement(requirement) }
    connection.resume()
  }
  deinit { connection.invalidate() }

  /// Connects to the installed service, if this program is the approved one.
  package static func installed(seconds: TimeInterval = 30) throws -> ServiceClient {
    let record = try InstallRecord.installed()
    guard CodeHash.isRunning(record) else {
      throw Failure("This copy of secret is not approved. Run secret service update")
    }
    let client = ServiceClient(
      connection: NSXPCConnection(machServiceName: Installer.label, options: .privileged),
      requirement: record.requirement)
    client.seconds = seconds
    client.asks = seconds >= 30
    return client
  }

  /// Opens the vault first if the service asks for it. That needs no approval, only this Mac's chip or,
  /// without one, the passphrase.
  package func send(_ message: ClientMessage) throws -> ServiceMessage {
    let reply = try exchange(message)
    guard case .locked(let locks) = reply else { return reply }
    let opened = try locks.contains { $0.unlockingHandle.isEmpty } ? typeToOpen() : open(locks)
    if case .failed(let text, let denied) = opened { return .failed(text, denied: denied) }
    let second = try exchange(message)
    if case .locked = second { throw Failure("The vault could not be opened") }
    return second
  }

  private func open(_ locks: [VaultLock]) throws -> ServiceMessage {
    guard !locks.isEmpty else {
      throw Failure("The vault is locked. Open it with secret list, and try again")
    }
    let keys = locks.compactMap { try? openVault($0) }
    guard !keys.isEmpty else { throw Failure("This Mac's security chip could not open the vault") }
    return try exchange(.open(keys: keys))
  }

  private func typeToOpen() throws -> ServiceMessage {
    guard asks else { throw Failure("The vault is locked") }
    if let refused, clock() < refused + 10 { throw Denied("Authentication failed") }
    var note: String?
    var reply = try exchange(.askingForPassphrase)
    while true {
      if case .failed = reply { refused = clock() }
      guard reply == .wrongPassphrase || note == nil && reply == .done else { return reply }
      let typed: Data
      do { typed = try askPassphrase(note) } catch {
        refused = clock()
        // Nobody closed a window that could not open.
        if (error as? Denied)?.description != Self.noDesktop { _ = try? exchange(.notTyped) }
        throw error
      }
      reply = try exchange(.unlock(typed))
      guard reply != .done else { return reply }
      note = "That was not the right passphrase."
    }
  }

  private func exchange(_ message: ClientMessage) throws -> ServiceMessage {
    let data = try Wire.encode(message)
    let done = DispatchSemaphore(value: 0)
    let lock = NSLock()
    var answer: Data?
    let link = connection.remoteObjectProxyWithErrorHandler { _ in done.signal() } as? ServiceLink
    link?.handle(data) { reply in
      lock.withLock { answer = reply }
      done.signal()
    }
    guard link != nil, done.wait(timeout: .now() + seconds) == .success,
      let reply = lock.withLock({ answer })
    else { throw Unanswered() }
    guard let message = try? Wire.decode(ServiceMessage.self, from: reply) else {
      throw Unanswered()
    }
    return message
  }

  /// Sends a request and, if the service asks, the user's approval of it.
  package func perform(
    _ request: ServiceRequest, prove: Prove, unlock: Unlock = { try EnclaveKeys.unlock($0, handle: $1) }
  ) throws -> ServiceMessage {
    let message = ClientMessage.request(request)
    var reply = try send(message)
    if case .challenge = reply {
      // A wrong passphrase brings the same question again.
      while case .challenge(let challenge) = reply {
        let proof: Proof
        do { proof = try prove(challenge, Wire.encode(message)) } catch {
          _ = try? send(.cancel)
          throw error
        }
        reply = try send(.proof(proof))
      }
    } else if case .unlock(let id, let locks, let handle) = reply {
      let keys: [Data]
      do { keys = try locks.map { try unlock($0, handle) } } catch {
        _ = try? send(.cancel)
        throw error
      }
      reply = try send(.unlocked(id: id, keys: keys))
    }
    if case .warning(let text, let rest) = reply {
      warn(text)
      reply = rest
    }
    if case .failed(let text, let denied) = reply {
      if denied { throw Denied(text) }
      throw Failure(text)
    }
    return reply
  }
}
