import Foundation

/// What is known about a change after trying to make it.
package enum Outcome {
  package enum Reply {
    case json(Any)
    case empty
    /// The change succeeded but its reply was unreadable, too large or contained the credential.
    case withheld
  }
  case succeeded(status: Int, reply: Reply)
  case rejected(status: Int)
  /// The service may have made the change. Never repeat it without asking the user.
  case unknown(status: Int?)
  case notSent

  /// A wrong `notSent` invites a harmful repeat, so any doubt becomes `unknown`.
  static func classify(
    status: Int?, body: Data?, error: URLError.Code?, started: Bool, token: String
  ) -> Outcome {
    guard let status else {
      let failedToConnect = error.map(connectionErrors.contains) ?? false
      return failedToConnect && !started ? .notSent : .unknown(status: nil)
    }
    switch status {
    case 200..<300:
      guard error == nil, let body else { return .succeeded(status: status, reply: .withheld) }
      if body.isEmpty { return .succeeded(status: status, reply: .empty) }
      let json = try? rejectToken(token, body: body)
      return .succeeded(status: status, reply: json.map(Reply.json) ?? .withheld)
    // Redirects often follow a successful change, so only a clear refusal counts as one.
    case 408: return .unknown(status: status)
    case 400..<500: return .rejected(status: status)
    default: return .unknown(status: status)
    }
  }

  private static let connectionErrors: Set<URLError.Code> = [
    .cannotFindHost, .dnsLookupFailed, .cannotConnectToHost, .notConnectedToInternet,
    .secureConnectionFailed, .serverCertificateUntrusted, .serverCertificateHasBadDate,
    .serverCertificateNotYetValid, .serverCertificateHasUnknownRoot,
    .appTransportSecurityRequiresSecureConnection,
  ]
}

package func jsonText(_ json: Any) throws -> String {
  String(
    decoding: try JSONSerialization.data(withJSONObject: json, options: [.sortedKeys]),
    as: UTF8.self)
}

extension Outcome {
  /// What the agent may see, and the word that history uses.
  package func report(fields: FieldList?) throws -> (text: String, audit: String) {
    var json: [String: Any]
    var audit = "success"
    switch self {
    case .succeeded(let status, let reply):
      json = ["outcome": "succeeded", "status": status]
      switch reply {
      case .empty: json["response"] = "empty"
      case .withheld: json["response"] = "withheld"
      case .json(let body):
        guard let selected = fields?.select(from: body) else { break }
        json["fields"] = selected.fields
        json["unavailable"] = selected.unavailable
      }
    case .rejected(let status):
      json = ["outcome": "rejected", "status": status]
      audit = "rejected"
    case .unknown(let status):
      json = ["outcome": "unknown"]
      json["status"] = status
      audit = "unknown"
    case .notSent:
      json = ["outcome": "not_sent"]
      audit = "failed"
    }
    return (try jsonText(json), audit)
  }
}

/// Sends one change and never repeats it. Tests confirm macOS does not resend these methods.
package struct Sender {
  private let protocols: [AnyClass]
  package init(protocols: [AnyClass] = []) { self.protocols = protocols }

  package func send(
    _ url: URL, method: String, body: Data?, token: String, seconds: TimeInterval = 20
  ) async throws -> Outcome {
    try validateBearer(token)
    let config = URLSessionConfiguration.ephemeral
    if !protocols.isEmpty { config.protocolClasses = protocols }
    config.urlCache = nil
    config.httpCookieStorage = nil
    config.urlCredentialStorage = nil
    config.timeoutIntervalForRequest = seconds
    config.timeoutIntervalForResource = seconds
    var request = URLRequest(url: url)
    request.httpMethod = method
    request.httpBody = body
    request.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
    request.setValue("application/json", forHTTPHeaderField: "Accept")
    if body != nil { request.setValue("application/json", forHTTPHeaderField: "Content-Type") }
    let exchange = Exchange()
    let session = URLSession(configuration: config, delegate: exchange, delegateQueue: nil)
    defer { session.finishTasksAndInvalidate() }
    let error = await withCheckedContinuation { continuation in
      exchange.done = continuation
      session.dataTask(with: request).resume()
    }
    return Outcome.classify(
      status: exchange.status, body: exchange.body, error: error, started: exchange.started,
      token: token)
  }
}

/// Collects one reply. URLSession calls its delegate from one serial queue.
private final class Exchange: NSObject, URLSessionDataDelegate, @unchecked Sendable {
  var done: CheckedContinuation<URLError.Code?, Never>?
  var status: Int?
  var body: Data? = Data()
  // Assume the request left this Mac until the metrics prove otherwise.
  var started = true

  func urlSession(
    _ session: URLSession, task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
    completionHandler: @escaping @Sendable (URLRequest?) -> Void
  ) {
    status = response.statusCode
    completionHandler(nil)
  }

  /// Without this, macOS answers a 401 sign-in challenge by sending the change again.
  func urlSession(
    _ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
    completionHandler:
      @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) ->
      Void
  ) {
    // TLS checks have no HTTP reply yet and keep their normal handling.
    guard let response = challenge.failureResponse as? HTTPURLResponse else {
      return completionHandler(.performDefaultHandling, nil)
    }
    status = response.statusCode
    completionHandler(.cancelAuthenticationChallenge, nil)
  }

  func urlSession(
    _ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
    completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void
  ) {
    status = (response as? HTTPURLResponse)?.statusCode
    completionHandler(.allow)
  }

  func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
    guard let received = body else { return }
    if received.count + data.count > 1_048_576 {
      body = nil
      dataTask.cancel()
    } else {
      body = received + data
    }
  }

  func urlSession(
    _ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics
  ) {
    started = metrics.transactionMetrics.contains {
      $0.requestStartDate != nil || $0.countOfRequestHeaderBytesSent > 0
    }
  }

  func urlSession(
    _ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?
  ) {
    done?.resume(returning: error.map { ($0 as? URLError)?.code ?? .unknown })
    done = nil
  }
}
