import Foundation
import VaultCore

/// Accepts connections for the service. It knows which user is asking, but not which program: on Windows,
/// a program can change any other program of the same user.
package final class PipeHost: ServicePart, @unchecked Sendable {
  /// Together, for all users.
  static let maximumUnknown = 64
  /// From one program. Whatever is above that is closed at once, which costs less than a thread for each.
  var maximumSilent = 8
  /// How many clients can connect at the same moment. With one, a program that connects without a pause
  /// takes most turns.
  private static let entrances = 8
  /// How long a client may take to send a message that it has begun, or to read an answer.
  var seconds: TimeInterval = 10

  private let service: Service
  private let connections: Connections
  private let accounts: Accounts
  private let questions: Questions
  private let setup: Setup
  /// One name for users, and one for administrators.
  private let names: [Pipe.Clients: String]
  private let owner: String
  private let lock = NSLock()
  /// Windows says who a client is only after its first message. The oldest comes first.
  private var unknown: [Pipe] = []
  private var programs: [ObjectIdentifier: UInt32] = [:]
  /// Those that wait for a client.
  private var free: [Pipe] = []
  /// Users by connection, for the screen.
  private var sids: [UUID: String] = [:]
  private var isStopped = false
  private let work = Work()

  /// Only tests, which connect within one account, use other names, another owner and another screen.
  package init(
    service: Service, vault: Vault, accounts: Accounts, keys: ChipKeys,
    screen: any Screen = InstalledScreen(), name: String? = nil, owner: String = ServiceAccount.sid
  ) {
    self.accounts = accounts
    self.owner = owner
    names = [
      .users: name ?? Pipe.name, .administrators: name.map { $0 + "Setup" } ?? Pipe.setupName,
    ]
    questions = Questions(service: service, keys: keys, screen: screen)
    setup = Setup(service: service, vault: vault, accounts: accounts, keys: keys, questions: questions)
    let answers = Answers()
    connections = Connections(service: service) { message, peer, reply in
      answers.host?.answer(message, from: peer, reply) ?? reply(Data())
    }
    self.service = service
    answers.host = self
  }

  /// The real one, with its files.
  package static func installed(keys: ChipKeys, securityKeys: Set<SecurityKey.Kind> = OfferedKeys.all) throws
    -> (host: PipeHost, vault: Vault, accounts: Accounts)
  {
    let root = WindowsService.data
    let files = try WindowsFiles()
    try files.checkFolder(root)
    let accounts = try Accounts(root: root, files: files)
    let vault = try keys.vault(root, files: files)
    vault.prepare()
    let computer = WindowsComputer(keys: keys, securityKeys: securityKeys) {
      accounts.sid(of: $0).flatMap(InstalledScreen().isPresent)
    }
    let service = Service(
      vault: vault, web: .helper(), clock: Service.clock, date: Date.init, maximumEntries: 2000,
      computer: computer)
    return (PipeHost(service: service, vault: vault, accounts: accounts, keys: keys), vault, accounts)
  }

  /// The connections exist before the host does.
  private final class Answers: @unchecked Sendable { weak var host: PipeHost? }

  // For tests.
  var silent: Int { lock.withLock { unknown.count } }
  var busy: Int { work.busy }
  var patience: TimeInterval {
    get { questions.patience }
    set { questions.patience = newValue }
  }
  func connections(uid: UserID) -> Int { connections.count(uid: uid) }

  // MARK: Starting and stopping

  /// Fails if another program already has a pipe with this name.
  package func start() throws {
    var all: [(Pipe, Pipe.Clients)] = []
    do {
      for (clients, count) in [(Pipe.Clients.users, Self.entrances), (.administrators, 1)] {
        for i in 0..<count {
          all.append(
            (try Pipe.listen(names[clients]!, owner: owner, for: clients, first: i == 0), clients))
        }
      }
    } catch { throw Failure("Another program uses the name of the service's connection") }
    free = all.map(\.0)
    for (pipe, clients) in all {
      let first = First(pipe)
      thread { [self] in
        var next = first.take()
        while let pipe = next { next = accept(pipe, clients) }
      }
    }
  }

  /// The thread must not keep its first connection for as long as it runs, or that would never close.
  private final class First: @unchecked Sendable {
    private var pipe: Pipe?
    init(_ pipe: Pipe) { self.pipe = pipe }
    func take() -> Pipe? {
      defer { pipe = nil }
      return pipe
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
    // Also ends their questions.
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
  private func accept(_ pipe: Pipe, _ clients: Pipe.Clients) -> Pipe? {
    let isConnected = (try? pipe.accept()) != nil
    // There is always one that belongs to the service, so that no other program can take the name.
    var next: Pipe?
    while next == nil {
      let isDone = lock.withLock { () -> Bool in
        guard !isStopped else { return true }
        next = try? Pipe.listen(names[clients]!, owner: owner, for: clients, first: false)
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
    let program = pipe.program
    let (isTooMuch, closing) = lock.withLock { () -> (Bool, Pipe?) in
      guard programs.values.filter({ $0 == program }).count < maximumSilent else { return (true, nil) }
      unknown.append(pipe)
      programs[ObjectIdentifier(pipe)] = program
      return (false, unknown.count > Self.maximumUnknown ? unknown.first.map(forget) : nil)
    }
    if isTooMuch { return next }
    closing?.cancel()
    thread { [self] in clients == .users ? serve(pipe) : serveAdministrator(pipe) }
    return next
  }

  /// Only with the lock.
  private func forget(_ pipe: Pipe) -> Pipe {
    unknown.removeAll { $0 === pipe }
    programs[ObjectIdentifier(pipe)] = nil
    return pipe
  }

  // MARK: One connection

  private func serve(_ pipe: Pipe) {
    let first = try? pipe.receive(limit: Wire.limit, seconds: seconds)
    let caller = first == nil ? nil : try? pipe.caller()
    let uid = caller.flatMap { try? accounts.number(for: $0.sid) }
    lock.withLock { _ = forget(pipe) }
    guard let first, let caller, let uid else { return }
    let peer = Peer(uid: uid, connection: UUID(), process: caller.process)
    guard connections.admit(peer, close: { pipe.cancel() }) else { return }
    lock.withLock { sids[peer.connection] = caller.sid }
    questions.connected(peer)
    defer {
      questions.closed(peer)
      connections.closed(peer)
      lock.withLock { sids[peer.connection] = nil }
    }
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

  /// One request, and its answer. Windows lets only administrators in, and this looks again.
  private func serveAdministrator(_ pipe: Pipe) {
    let first = try? pipe.receive(limit: 4096, seconds: seconds)
    let caller = first == nil ? nil : try? pipe.caller()
    lock.withLock { _ = forget(pipe) }
    guard let first, let caller, caller.isAdministrator else { return }
    let peer = Peer(uid: 0, connection: UUID(), process: caller.process)
    guard connections.admit(peer, close: { pipe.cancel() }) else { return }
    questions.connected(peer)
    defer {
      questions.closed(peer)
      connections.closed(peer)
    }
    guard let answer = try? Pipe.Answer(), work.begin() else { return }
    thread { [self] in
      let reply: ServiceMessage
      if let request = try? Wire.decode(SetupRequest.self, from: first) {
        reply = setup.carryOut(request, caller: caller.sid, peer: peer)
      } else if case .status? = try? Wire.decode(ClientMessage.self, from: first) {
        // Counts what the service can read of what all users have. The installer compares it.
        reply =
          (try? Wire.decode(ServiceMessage.self, from: service.handle(first, from: peer)))
          ?? .failed("The service could not finish this", denied: false)
      } else {
        reply = .failed("Unsupported message", denied: false)
      }
      work.end()
      answer.set((try? Wire.encode(reply)) ?? Data())
    }
    // Ends early if the administrator's program does.
    guard let data = try? pipe.wait(for: answer) else { return }
    try? pipe.send(data, seconds: seconds)
    // Leaves the other end time to read it.
    _ = try? pipe.receive(limit: 1, seconds: seconds)
  }

  // MARK: One message

  private func handle(_ message: Data, from peer: Peer, _ pipe: Pipe) throws -> Data {
    let answer = try Pipe.Answer()
    connections.handle(message, from: peer) { answer.set($0) }
    return try pipe.wait(for: answer)
  }

  /// A client may only ask for something. On a Mac it also proves approvals, opens the vault and sets up keys,
  /// but here another program could do that in its place.
  private func answer(_ message: Data, from peer: Peer, _ reply: @escaping (Data) -> Void) {
    let mayAsk = message.first != PipeConnection.quiet
    let message = mayAsk ? message : Data(message.dropFirst())
    let request: ServiceRequest?
    switch try? Wire.decode(ClientMessage.self, from: message) {
    case .request(let asked): request = asked
    // The last three are for an agent that waits, and approve nothing.
    case .status, .waiting, .cancel, .carryOut: request = nil
    default: return reply(Self.unsupported)
    }
    guard work.begin() else { return reply(Data()) }
    service.handle(message, from: peer) { [self] first in
      let isAgent = Questions.isWaiting(after: first)
      guard let request, isAgent || Questions.isNeeded(after: first),
        let sid = lock.withLock({ sids[peer.connection] })
      else {
        work.end()
        return reply(first)
      }
      guard mayAsk else {
        // Nobody will answer what the service prepared.
        if let cancel = try? Wire.encode(ClientMessage.cancel) { _ = service.handle(cancel, from: peer) }
        work.end()
        return reply(Self.quiet)
      }
      // This can take minutes, so nothing else may wait for it.
      thread { [self] in
        let answer = isAgent ? .notYet : questions.finish(first, to: request, from: peer, sid: sid)
        reply((try? Wire.encode(answer)) ?? Data())
        if case .use = request, answer == .notYet { questions.decide(request, of: peer, sid: sid) }
        work.end()
      }
    }
  }

  private static let quiet =
    (try? Wire.encode(ServiceMessage.failed("The vault is locked", denied: false))) ?? Data()
  private static let unsupported =
    (try? Wire.encode(ServiceMessage.failed("Unsupported message", denied: false))) ?? Data()
}
