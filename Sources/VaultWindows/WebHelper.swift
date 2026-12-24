import Foundation
import VaultCore
import WindowsCalls

/// The vault's service sends nothing to a website itself. It asks another service with an account that has a
/// network but cannot open the vault. That one starts this program again for each request, so that a website
/// which ends or takes over the program that talks to it reaches no other request. As on Linux.
package enum WebHelper {
  static let pipeName = "\\\\.\\pipe\\\(WebAccount.name)"

  enum Request: Codable, Equatable {
    case fetch(URL, token: String, statusOnly: Bool)
    case send(URL, method: String, body: Data?, token: String)
  }
  enum Answer: Codable, Equatable {
    /// Without `json`, only the status was wanted.
    case fetched(status: Int, json: Data?)
    case failed
    case changed(status: Int, json: Data), changedWithoutReply(status: Int), changedWithheld(status: Int)
    case rejected(status: Int), unknown(status: Int?), notSent
  }
  /// More than the largest answer of a website.
  private static let limit = 4 * Wire.limit
  /// Longer than a website may take.
  private static let seconds: TimeInterval = 40

  // MARK: The helper's side

  /// Answers one request and ends. `number` comes from `WebHost`.
  package static func serve(_ number: String) throws -> Never {
    try WindowsService.protectProcess()
    let pipe = try Pipe.adopt(number)
    Task {
      do { try await answer(pipe, for: ServiceAccount.sid, web: .direct) } catch { exit(1) }
      exit(0)
    }
    while true { Thread.sleep(forTimeInterval: 3600) }
  }

  static func answer(_ pipe: Pipe, for account: String, web: Web) async throws {
    let message = try pipe.receive(limit: limit, seconds: 10)
    // Windows lets nobody else connect, and this looks again.
    guard try pipe.caller().sid == account else { throw Denied("Only the secret service can use this") }
    let answer: Answer
    switch try JSONDecoder().decode(Request.self, from: message) {
    case .fetch(let url, let token, let statusOnly):
      do {
        let reply = try await web.fetch(url, token, statusOnly)
        answer = try .fetched(status: reply.status, json: statusOnly ? nil : encode(reply.json ?? NSNull()))
      } catch { answer = .failed }
    case .send(let url, let method, let body, let token):
      switch try? await web.send(url, method, body, token) {
      case .succeeded(let status, .json(let json)):
        answer = (try? .changed(status: status, json: encode(json))) ?? .changedWithheld(status: status)
      case .succeeded(let status, .empty): answer = .changedWithoutReply(status: status)
      case .succeeded(let status, .withheld): answer = .changedWithheld(status: status)
      case .rejected(let status): answer = .rejected(status: status)
      case .unknown(let status): answer = .unknown(status: status)
      case .notSent: answer = .notSent
      case nil: answer = .unknown(status: nil)
      }
    }
    try pipe.send(JSONEncoder().encode(answer), seconds: 10)
    // Windows throws away what the other end has not read yet when this one closes.
    _ = try? pipe.receive(limit: 1, seconds: 10)
  }

  private static func encode(_ json: Any) throws -> Data {
    try JSONSerialization.data(withJSONObject: json, options: .fragmentsAllowed)
  }

  // MARK: The vault's side

  static func fetch(_ url: URL, _ token: String, _ statusOnly: Bool, open: () throws -> Pipe) throws
    -> Web.Reply
  {
    let pipe = try open()
    try pipe.send(
      JSONEncoder().encode(Request.fetch(url, token: token, statusOnly: statusOnly)), seconds: 10)
    guard case .fetched(let status, let json) = try receive(pipe) else { throw Failure("Request rejected") }
    return Web.Reply(status: status, json: try json.map(decode))
  }

  static func send(_ url: URL, _ method: String, _ body: Data?, _ token: String, open: () throws -> Pipe)
    -> Outcome
  {
    let pipe: Pipe
    do {
      pipe = try open()
      // The helper does nothing with half a message.
      try pipe.send(
        JSONEncoder().encode(Request.send(url, method: method, body: body, token: token)), seconds: 10)
    } catch { return .notSent }
    switch try? receive(pipe) {
    case .changed(let status, let json):
      return .succeeded(status: status, reply: (try? .json(decode(json))) ?? .withheld)
    case .changedWithoutReply(let status): return .succeeded(status: status, reply: .empty)
    case .changedWithheld(let status): return .succeeded(status: status, reply: .withheld)
    case .rejected(let status): return .rejected(status: status)
    case .notSent: return .notSent
    case .unknown(let status): return .unknown(status: status)
    // The website may have received it.
    case .fetched, .failed, nil: return .unknown(status: nil)
    }
  }

  private static func receive(_ pipe: Pipe) throws -> Answer {
    try JSONDecoder().decode(Answer.self, from: pipe.receive(limit: limit, seconds: seconds))
  }

  private static func decode(_ json: Data) throws -> Any {
    try JSONSerialization.jsonObject(with: json, options: .fragmentsAllowed)
  }
}

extension Web {
  /// Real requests. Only for the helper: a website can end or fill the program that sends them.
  static let direct = Web(
    fetch: { try await Broker().fetch($0, token: $1, statusOnly: $2) },
    send: { try await Sender().send($0, method: $1, body: $2, token: $3) })

  /// Lets the other service send every request. Nobody else can create a pipe that belongs to it.
  package static func helper() -> Web {
    helper { try Pipe.connect(WebHelper.pipeName, owner: WebAccount.sid, seconds: 5) }
  }

  static func helper(_ open: @escaping @Sendable () throws -> Pipe) -> Web {
    /// Each one waits on a thread of its own, because Swift has only a few for asynchronous work.
    func wait<T>(_ work: @escaping () -> T) async -> T {
      await withCheckedContinuation { done in Thread { done.resume(returning: work()) }.start() }
    }
    return Web(
      fetch: { url, token, statusOnly in
        try await wait { Result { try WebHelper.fetch(url, token, statusOnly, open: open) } }.get()
      },
      send: { url, method, body, token in
        await wait { WebHelper.send(url, method, body, token, open: open) }
      },
      // `WebHost` allows 64 for all users together.
      maximum: 4)
  }
}

/// The service that starts a helper for each request.
package final class WebHost: ServicePart, @unchecked Sendable {
  private let name: String, owner: String, clients: Pipe.Clients, words: String
  var maximum = 64
  private let lock = NSLock()
  private var count = 0
  private var next: Pipe?
  private let stopping: win_handle

  /// `words` start the helper, and the number of its pipe follows them. Only tests, which connect within one
  /// account, use another name and account.
  package convenience init(words: String) throws {
    try self.init(name: WebHelper.pipeName, owner: WebAccount.sid, clients: .vault, words: words)
  }

  init(name: String, owner: String, clients: Pipe.Clients, words: String) throws {
    guard let event = win_event_new() else { throw Failure("Windows has no resources left") }
    (self.name, self.owner, self.clients, self.words) = (name, owner, clients, words)
    stopping = event
  }
  deinit { win_close(stopping) }

  package func start() throws {
    do { next = try Pipe.listen(name, owner: owner, for: clients, first: true) } catch {
      throw Failure("Another program uses the name of the service's connection")
    }
    Thread { self.accept() }.start()
  }

  package func stop() {
    win_event_set(stopping)
    lock.withLock {
      next?.cancel()
      next = nil
    }
  }

  private func accept() {
    while let pipe = lock.withLock({ next }) {
      let isConnected = (try? pipe.accept()) != nil
      // There is always one that belongs to the service, so that no other program can take the name.
      var isReady = false
      while !isReady {
        isReady = lock.withLock {
          guard next != nil else { return true }
          guard let new = try? Pipe.listen(name, owner: owner, for: clients, first: false) else {
            return false
          }
          next = new
          return true
        }
        if !isReady { Thread.sleep(forTimeInterval: 0.1) }
      }
      guard isConnected,
        lock.withLock({ () -> Bool in
          guard next != nil, count < maximum else { return false }
          count += 1
          return true
        })
      else { continue }
      Thread { [self] in
        // Longer than the helper needs at most, and enough memory for the largest answer.
        try? pipe.run(words, seconds: 60, memory: 512 << 20, stop: stopping)
        lock.withLock { count -= 1 }
      }.start()
    }
  }
}
