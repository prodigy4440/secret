import Foundation
import LinuxCalls
import VaultCore
import VaultUnix

/// The service has no network. For each request to a website it starts this helper, which has a network but
/// cannot read the vault. See Linux/secret-web@.service. It does exactly what the service decided, and ends.
package enum WebHelper {
  package static let socket = "/run/secret-web.socket"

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

  /// Handles the one connection that systemd started it for. Only the vault service may use it.
  package static func serve(web: Web) throws -> Never {
    guard secret_forbid_dumps() == 0 else { throw Failure("Cannot protect this program") }
    guard LinuxService.given("LISTEN_PID") == "\(getpid())", LinuxService.given("LISTEN_FDS") == "1",
      secret_close_on_exec(3) == 0
    else { throw Failure("Only systemd starts this") }
    // The service owns this socket. The other one is hidden from the helper.
    let account = try LinuxService.account(socket)
    guard account != 0 else { throw Failure("The socket has the wrong owner") }
    Task {
      do { try await answer(Connection(3), for: account, web: web) } catch { exit(1) }
      exit(0)
    }
    while true { sleep(3600) }
  }

  static func answer(_ connection: Connection, for account: UserID, web: Web) async throws {
    var process: pid_t = 0
    var uid: uid_t = 0
    var gid: gid_t = 0
    guard secret_peer(connection.socket, &process, &uid, &gid) == 0, uid == account else {
      throw Denied("Only the secret service can use this")
    }
    let message = try connection.receive(limit: limit, start: 10, seconds: 10)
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
    try connection.send(JSONEncoder().encode(answer), seconds: 10)
  }

  private static func encode(_ json: Any) throws -> Data {
    try JSONSerialization.data(withJSONObject: json, options: .fragmentsAllowed)
  }

  // MARK: The service's side

  static func fetch(_ url: URL, _ token: String, _ statusOnly: Bool, open: () throws -> Connection) throws
    -> Web.Reply
  {
    let connection = try open()
    try connection.send(
      JSONEncoder().encode(Request.fetch(url, token: token, statusOnly: statusOnly)), seconds: 10)
    guard case .fetched(let status, let json) = try receive(connection) else {
      throw Failure("Request rejected")
    }
    return Web.Reply(status: status, json: try json.map(decode))
  }

  static func send(
    _ url: URL, _ method: String, _ body: Data?, _ token: String, open: () throws -> Connection
  ) -> Outcome {
    let connection: Connection
    do {
      connection = try open()
      // The helper does nothing with half a message.
      try connection.send(
        JSONEncoder().encode(Request.send(url, method: method, body: body, token: token)), seconds: 10)
    } catch { return .notSent }
    switch try? receive(connection) {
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

  private static func receive(_ connection: Connection) throws -> Answer {
    try JSONDecoder().decode(
      Answer.self, from: connection.receive(limit: limit, start: seconds, seconds: 10))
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

  /// Lets the helper send every request. systemd, which is root, listens for it.
  package static func helper(
    open: @escaping @Sendable () throws -> Connection = { try Connection.open(WebHelper.socket, account: 0) }
  ) -> Web {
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
      // Linux/secret-web.socket allows 64 helpers for all users together.
      maximum: 4)
  }
}
