import Foundation

func endpoint(_ text: String) throws -> URL {
  guard let url = URL(string: text), url.scheme == "https", url.host?.isEmpty == false,
    url.user == nil, url.password == nil, url.fragment == nil, url.query == nil,
    url.absoluteString == text, text.count <= 256
  else { throw Failure("Expected a fixed HTTPS URL without credentials, query or fragment") }
  return url
}

final class Broker: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
  func urlSession(
    _ session: URLSession, task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest,
    completionHandler: @escaping @Sendable (URLRequest?) -> Void
  ) {
    completionHandler(nil)
  }

  func fetch(_ url: URL, token: String, statusOnly: Bool = false) async throws {
    try validateBearer(token)
    let config = URLSessionConfiguration.ephemeral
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
    if statusOnly { return }
    var body = Data()
    for try await byte in bytes {
      guard body.count < 1_048_576 else { throw Failure("Response exceeds 1 MiB") }
      body.append(byte)
    }
    guard body.range(of: Data(token.utf8)) == nil else {
      throw Failure("Response contains credential")
    }
    let json = try JSONSerialization.jsonObject(with: body)
    let output = try JSONSerialization.data(withJSONObject: json, options: [.sortedKeys])
    guard output.range(of: Data(token.utf8)) == nil else {
      throw Failure("Response contains credential")
    }
    FileHandle.standardOutput.write(output + Data([10]))
  }
}

func validateBearer(_ token: String) throws {
  guard token.wholeMatch(of: #/[a-zA-Z0-9._~+\/-]+=*/#) != nil else {
    throw Failure("Expected a bearer token")
  }
}
