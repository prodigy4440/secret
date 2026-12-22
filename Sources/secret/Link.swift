import Foundation

@objc protocol ServiceLink {
  func handle(_ message: Data, reply: @escaping (Data) -> Void)
}

/// Accepts connections for the service. macOS checks each caller's code before any message arrives.
final class ServiceHost: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
  static let maximumConnections = 32
  let listener: NSXPCListener
  private let service: Service
  private let lock = NSLock()
  private var open: [uid_t: [UUID: NSXPCConnection]] = [:]

  private final class Caller: NSObject, ServiceLink {
    let peer: Peer
    let service: Service
    init(peer: Peer, service: Service) { (self.peer, self.service) = (peer, service) }
    func handle(_ message: Data, reply: @escaping (Data) -> Void) {
      service.handle(message, from: peer, reply: reply)
    }
  }

  /// Only tests, which connect within one process, leave out the requirement.
  init(service: Service, listener: NSXPCListener, requirement: String?) {
    self.service = service
    self.listener = listener
    super.init()
    if let requirement { listener.setConnectionCodeSigningRequirement(requirement) }
    listener.delegate = self
  }

  func start() { listener.resume() }

  func stop() {
    listener.invalidate()
    let connections = lock.withLock { open.values.flatMap(\.values) }
    connections.forEach { $0.invalidate() }
  }

  func listener(_ listener: NSXPCListener, shouldAcceptNewConnection new: NSXPCConnection) -> Bool {
    let peer = Peer(uid: new.effectiveUserIdentifier, connection: UUID())
    let accepted = lock.withLock {
      guard open[peer.uid, default: [:]].count < Self.maximumConnections else { return false }
      open[peer.uid, default: [:]][peer.connection] = new
      return true
    }
    guard accepted else { return false }
    new.exportedInterface = NSXPCInterface(with: ServiceLink.self)
    new.exportedObject = Caller(peer: peer, service: service)
    new.invalidationHandler = { [weak self] in self?.closed(peer) }
    // A client that crashes only interrupts the connection.
    new.interruptionHandler = { [weak new] in new?.invalidate() }
    new.resume()
    return true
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
struct Unanswered: Error, CustomStringConvertible {
  let description = "The secret service did not answer. Run secret service status"
}

final class ServiceClient {
  typealias Prove = (Challenge, Data) throws -> Proof
  typealias Unlock = (_ lock: Data, _ handle: Data) throws -> Data
  private let connection: NSXPCConnection
  /// Tab completion must not make the user wait.
  var seconds: TimeInterval = 30

  init(connection: NSXPCConnection, requirement: String?) {
    self.connection = connection
    connection.remoteObjectInterface = NSXPCInterface(with: ServiceLink.self)
    if let requirement { connection.setCodeSigningRequirement(requirement) }
    connection.resume()
  }
  deinit { connection.invalidate() }

  /// Connects to the installed service, if this program is the approved one.
  static func installed(seconds: TimeInterval = 30) throws -> ServiceClient {
    let record = try InstallRecord.installed()
    guard CodeHash.isRunning(record) else {
      throw Failure("This copy of secret is not approved. Run secret service update")
    }
    let client = ServiceClient(
      connection: NSXPCConnection(machServiceName: Installer.label, options: .privileged),
      requirement: record.requirement)
    client.seconds = seconds
    return client
  }

  func send(_ message: ClientMessage) throws -> ServiceMessage {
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
  func perform(
    _ request: ServiceRequest, prove: Prove, unlock: Unlock = { try EnclaveKeys.unlock($0, handle: $1) }
  ) throws -> ServiceMessage {
    let message = ClientMessage.request(request)
    var reply = try send(message)
    if case .challenge(let challenge) = reply {
      let proof: Proof
      do { proof = try prove(challenge, Wire.encode(message)) } catch {
        _ = try? send(.cancel)
        throw error
      }
      reply = try send(.proof(proof))
    } else if case .unlock(let id, let lock, let handle) = reply {
      let key: Data
      do { key = try unlock(lock, handle) } catch {
        _ = try? send(.cancel)
        throw error
      }
      reply = try send(.unlocked(id: id, key: key))
    }
    if case .failed(let text, let denied) = reply {
      if denied { throw Denied(text) }
      throw Failure(text)
    }
    return reply
  }
}
