import Foundation
import VaultCore

@objc protocol ServiceLink {
  func handle(_ message: Data, reply: @escaping (Data) -> Void)
}

/// Accepts connections for the service. macOS checks each caller's code before any message arrives.
package final class ServiceHost: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
  static let maximumConnections = Connections.maximum
  let listener: NSXPCListener
  private let connections: Connections

  private final class Caller: NSObject, ServiceLink {
    let peer: Peer
    weak var connections: Connections?
    init(peer: Peer, connections: Connections) { (self.peer, self.connections) = (peer, connections) }
    func handle(_ message: Data, reply: @escaping (Data) -> Void) {
      guard let connections else { return reply(Data()) }
      connections.handle(message, from: peer, reply: reply)
    }
  }

  /// Only tests, which connect within one process, leave out the requirement.
  package init(service: Service, listener: NSXPCListener, requirement: String?) {
    connections = Connections(service: service)
    self.listener = listener
    super.init()
    if let requirement { listener.setConnectionCodeSigningRequirement(requirement) }
    listener.delegate = self
  }

  /// For tests: connections ever accepted.
  var accepted: Int { connections.accepted }
  func connections(uid: uid_t) -> Int { connections.count(uid: uid) }

  package func start() { listener.resume() }

  func stop() {
    listener.invalidate()
    connections.closeAll()
  }

  package func listener(_ listener: NSXPCListener, shouldAcceptNewConnection new: NSXPCConnection) -> Bool {
    let peer = Peer(
      uid: new.effectiveUserIdentifier, connection: UUID(), process: new.processIdentifier)
    guard connections.admit(peer, close: { new.invalidate() }) else { return false }
    new.exportedInterface = NSXPCInterface(with: ServiceLink.self)
    new.exportedObject = Caller(peer: peer, connections: connections)
    new.invalidationHandler = { [weak connections] in connections?.closed(peer) }
    // A client that crashes only interrupts the connection.
    new.interruptionHandler = { [weak new] in new?.invalidate() }
    new.resume()
    return true
  }
}

/// One connection of a command to the service.
private final class ServiceConnection {
  private let connection: NSXPCConnection

  init(_ connection: NSXPCConnection, requirement: String?) {
    self.connection = connection
    connection.remoteObjectInterface = NSXPCInterface(with: ServiceLink.self)
    if let requirement { connection.setCodeSigningRequirement(requirement) }
    connection.resume()
  }
  deinit { connection.invalidate() }

  func exchange(_ message: Data, seconds: TimeInterval) throws -> Data {
    let done = DispatchSemaphore(value: 0)
    let lock = NSLock()
    var answer: Data?
    let link = connection.remoteObjectProxyWithErrorHandler { _ in done.signal() } as? ServiceLink
    link?.handle(message) { reply in
      lock.withLock { answer = reply }
      done.signal()
    }
    guard link != nil, done.wait(timeout: .now() + seconds) == .success,
      let reply = lock.withLock({ answer })
    else { throw Unanswered() }
    return reply
  }
}

extension ServiceClient {
  /// Only tests, which connect within one process, leave out the requirement.
  convenience init(connection: NSXPCConnection, requirement: String?) {
    let connection = ServiceConnection(connection, requirement: requirement)
    self.init(
      clock: Service.clock,
      openVault: { try EnclaveKeys.unlock($0.lock, handle: $0.unlockingHandle, for: .index) },
      askPassphrase: { try PassphraseWindow.ask("open your vault", note: $0, seconds: 180) },
      exchange: connection.exchange)
  }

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

  /// Opens released entries with this Mac's chip.
  package func perform(_ request: ServiceRequest, prove: Prove) throws -> ServiceMessage {
    try perform(request, prove: prove, unlock: { try EnclaveKeys.unlock($0, handle: $1) })
  }
}
