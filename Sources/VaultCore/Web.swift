import Foundation

#if canImport(FoundationNetworking)
  import FoundationNetworking
#endif

// The only code that talks to websites, with the same rules on every system: one address, no redirects,
// limited time and size, no cookies, no cache, no saved credentials, and nothing is ever sent twice.

extension Web {
  // Missing on other systems on purpose. Swift's network code there handles a redirect before anybody can
  // stop it. A strange address in one ends the whole program, and a long body fills its memory and holds
  // up the time limit. A website could do that after a change, whose outcome would then be lost.
  #if os(macOS)
    /// Real requests. Tests replace them.
    package init() {
      self.init(
        fetch: { try await Broker().fetch($0, token: $1, statusOnly: $2) },
        send: { try await Sender().send($0, method: $1, body: $2, token: $3) })
    }

    /// A hardened token-less GET for the public release check: one HTTPS address, no credential, no
    /// redirect, capped at 1 MiB, refused when the environment is unsafe. It carries nothing secret, so
    /// it needs no service round trip; only a Mac, whose network code obeys the limits, uses it.
    package static func publicGet(_ url: URL, seconds: TimeInterval = 20) async throws -> Data {
      guard isSafe() else { throw Failure("Variables for a proxy or for certificates are set") }
      var request = URLRequest(url: url)
      request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
      let exchange = Exchange()
      let error = await exchange.run(request, protocols: [], seconds: seconds)
      guard let status = exchange.status, (200..<300).contains(status) else {
        throw error ?? Failure("Request rejected")
      }
      guard let body = exchange.body else { throw Failure("Response exceeds 1 MiB") }
      if let error { throw error }
      return body
    }
  #endif

  /// Variables that Swift's network code outside a Mac can obey, depending on how it was built. They choose
  /// another way to the website or other certificates to trust, load a library, save the keys of the
  /// connection, or print the request with its credential. Whoever starts `secret` could set them. The
  /// program or its service should drop them at the start.
  static let refusedVariables: Set = [
    "http_proxy", "https_proxy", "all_proxy", "ssl_cert_file", "ssl_cert_dir", "openssl_conf",
    "openssl_modules", "openssl_engines", "sslkeylogfile", "urlsessiondebug", "urlsessiondebuglibcurl",
  ]

  /// Always true on a Mac, which obeys none of them.
  package static func isSafe(_ environment: [String: String] = ProcessInfo.processInfo.environment) -> Bool {
    #if canImport(FoundationNetworking)
      return refusedVariables.isDisjoint(with: environment.keys.map { $0.lowercased() })
    #else
      return true
    #endif
  }
}

package struct Broker {
  package typealias Reply = Web.Reply

  private let protocols: [AnyClass]
  /// Tests pass a stub protocol here. Normal use keeps the system defaults.
  package init(protocols: [AnyClass] = []) { self.protocols = protocols }

  package func fetch(
    _ url: URL, token: String, statusOnly: Bool = false, seconds: TimeInterval = 30
  ) async throws -> Reply {
    try validateBearer(token)
    guard Web.isSafe() else { throw Failure("Variables for a proxy or for certificates are set") }
    var request = URLRequest(url: url)
    request.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
    let exchange = Exchange { !statusOnly && (200..<300).contains($0) }
    let error = await exchange.run(request, protocols: protocols, seconds: seconds)
    guard let status = exchange.status else { throw error ?? Failure("Request rejected") }
    guard (200..<300).contains(status) else { throw Failure("Request rejected") }
    if statusOnly { return Reply(status: status, json: nil) }
    guard let body = exchange.body else { throw Failure("Response exceeds 1 MiB") }
    if let error { throw error }
    return Reply(status: status, json: try rejectToken(token, body: body))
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

/// Sends one change and never repeats it. Tests confirm that no system resends these methods.
package struct Sender {
  private let protocols: [AnyClass]
  package init(protocols: [AnyClass] = []) { self.protocols = protocols }

  package func send(
    _ url: URL, method: String, body: Data?, token: String, seconds: TimeInterval = 20
  ) async throws -> Outcome {
    try validateBearer(token)
    guard Web.isSafe() else { return .notSent }
    var request = URLRequest(url: url)
    request.httpMethod = method
    request.httpBody = body
    request.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
    request.setValue("application/json", forHTTPHeaderField: "Accept")
    if body != nil { request.setValue("application/json", forHTTPHeaderField: "Content-Type") }
    let exchange = Exchange()
    let error = await exchange.run(request, protocols: protocols, seconds: seconds)
    return Outcome.classify(
      status: exchange.status, body: exchange.body,
      error: error.map { ($0 as? URLError)?.code ?? .unknown }, started: exchange.started, token: token)
  }
}

/// Makes one request and collects its reply. URLSession calls its delegate from one serial queue.
private final class Exchange: NSObject, URLSessionDataDelegate, @unchecked Sendable {
  private var done: CheckedContinuation<Error?, Never>?
  private(set) var status: Int?
  /// Nil if it was too large.
  private(set) var body: Data? = Data()
  // Assume the request left this computer until something proves otherwise.
  private(set) var started = true
  /// Whether the body of a reply with this status is needed. If not, nothing waits for it.
  private let wantsBody: (Int) -> Bool

  init(wantsBody: @escaping (Int) -> Bool = { _ in true }) { self.wantsBody = wantsBody }

  /// Returns the error that ended it, if any.
  func run(_ request: URLRequest, protocols: [AnyClass], seconds: TimeInterval) async -> Error? {
    let config = URLSessionConfiguration.ephemeral
    if !protocols.isEmpty { config.protocolClasses = protocols }
    config.urlCache = nil
    config.httpCookieStorage = nil
    config.urlCredentialStorage = nil
    config.timeoutIntervalForRequest = seconds
    config.timeoutIntervalForResource = seconds
    let session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
    defer { session.finishTasksAndInvalidate() }
    let task = session.dataTask(with: request)
    #if canImport(FoundationNetworking)
      // There, only silence ends a request, so a website that sends a little at a time could go on forever.
      let limit = DispatchWorkItem { task.cancel() }
      DispatchQueue.global().asyncAfter(deadline: .now() + seconds, execute: limit)
      defer { limit.cancel() }
    #endif
    return await withCheckedContinuation { continuation in
      done = continuation
      task.resume()
    }
  }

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
    let goesOn = status.map(wantsBody) ?? true
    completionHandler(goesOn ? .allow : .cancel)
    // Only a Mac obeys the answer above.
    if !goesOn { dataTask.cancel() }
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
    #if canImport(FoundationNetworking)
      // There are no metrics there. Without an address nothing was sent, but its other errors prove nothing:
      // "cannot connect" can also come from a first address, after which a second one worked.
      if (error as? URLError)?.code == .cannotFindHost { started = false }
    #endif
    done?.resume(returning: error)
    done = nil
  }
}
