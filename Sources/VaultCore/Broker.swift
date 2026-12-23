import Foundation

/// The web requests of the service. Tests replace them.
package struct Web {
  /// The address, the credential, and whether only the status matters.
  package var fetch: (URL, String, Bool) async throws -> Broker.Reply = {
    try await Broker().fetch($0, token: $1, statusOnly: $2)
  }
  /// The address, method, body and credential.
  package var send: (URL, String, Data?, String) async throws -> Outcome = {
    try await Sender().send($0, method: $1, body: $2, token: $3)
  }

  package init() {}
}

package func endpoint(_ text: String) throws -> URL {
  guard let url = URL(string: text), url.scheme == "https", url.host?.isEmpty == false,
    url.user == nil, url.password == nil, url.fragment == nil, url.query == nil,
    url.absoluteString == text, text.count <= 256
  else { throw Failure("Expected a fixed HTTPS URL without credentials, query or fragment") }
  return url
}

package final class Broker: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
  package struct Reply {
    package let status: Int
    package let json: Any?

    package init(status: Int, json: Any?) {
      self.status = status
      self.json = json
    }
  }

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

/// Decodes a JSON response, refusing it if the credential appears anywhere in it.
func rejectToken(_ token: String, body: Data) throws -> Any {
  let secret = Data(token.utf8)
  guard body.range(of: secret) == nil else { throw Failure("Response contains credential") }
  let json = try JSONSerialization.jsonObject(with: body)
  // Writing an infinite number raises an exception Swift cannot catch.
  guard JSONSerialization.isValidJSONObject(json) else { throw Failure("Unsupported number") }
  let output = try JSONSerialization.data(withJSONObject: json, options: [.sortedKeys])
  // Decoded text also catches spellings such as "\/" that the encoded forms hide.
  guard output.range(of: secret) == nil, !mentions(token, in: json) else {
    throw Failure("Response contains credential")
  }
  return json
}

private func mentions(_ token: String, in json: Any) -> Bool {
  func found(_ text: String) -> Bool { Data(text.utf8).range(of: Data(token.utf8)) != nil }
  switch json {
  case let text as String: return found(text)
  case let list as [Any]: return list.contains { mentions(token, in: $0) }
  case let object as [String: Any]:
    return object.contains { found($0.key) || mentions(token, in: $0.value) }
  default: return false
  }
}

package func validateBearer(_ token: String) throws {
  guard token.wholeMatch(of: #/[a-zA-Z0-9._~+\/-]+=*/#) != nil else {
    throw Failure("Expected a bearer token")
  }
}
