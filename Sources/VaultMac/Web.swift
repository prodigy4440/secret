import Foundation
import VaultCore

extension Web {
  /// Real requests. Tests replace them.
  package init() {
    self.init(
      fetch: { try await Broker().fetch($0, token: $1, statusOnly: $2) },
      send: { try await Sender().send($0, method: $1, body: $2, token: $3) })
  }
}

package final class Broker: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
  package typealias Reply = Web.Reply

  private let protocols: [AnyClass]
  /// Tests pass a stub protocol here. Normal use keeps the system defaults.
  package init(protocols: [AnyClass] = []) { self.protocols = protocols }

  package func urlSession(
    _ session: URLSession, task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest,
    completionHandler: @escaping @Sendable (URLRequest?) -> Void
  ) {
    completionHandler(nil)
  }

  package func fetch(_ url: URL, token: String, statusOnly: Bool = false) async throws -> Reply {
    try validateBearer(token)
    let config = URLSessionConfiguration.ephemeral
    if !protocols.isEmpty { config.protocolClasses = protocols }
    config.urlCache = nil
    config.httpCookieStorage = nil
    config.urlCredentialStorage = nil
    config.timeoutIntervalForResource = 30
    let session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
    defer { session.invalidateAndCancel() }
    var request = URLRequest(url: url)
    request.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
    let (bytes, response) = try await session.bytes(for: request)
    guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
      throw Failure("Request rejected")
    }
    if statusOnly { return Reply(status: http.statusCode, json: nil) }
    var body = Data()
    for try await byte in bytes {
      guard body.count < 1_048_576 else { throw Failure("Response exceeds 1 MiB") }
      body.append(byte)
    }
    return Reply(status: http.statusCode, json: try rejectToken(token, body: body))
  }
}

extension Outcome {
  static func classify(
    status: Int?, body: Data?, error: URLError.Code?, started: Bool, token: String
  ) -> Outcome {
    classify(
      status: status, body: body,
      failure: error.map { connectionErrors.contains($0) ? .connecting : .other },
      started: started, token: token)
  }

  private static let connectionErrors: Set<URLError.Code> = [
    .cannotFindHost, .dnsLookupFailed, .cannotConnectToHost, .notConnectedToInternet,
    .secureConnectionFailed, .serverCertificateUntrusted, .serverCertificateHasBadDate,
    .serverCertificateNotYetValid, .serverCertificateHasUnknownRoot,
    .appTransportSecurityRequiresSecureConnection,
  ]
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
