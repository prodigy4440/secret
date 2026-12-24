import Foundation

/// The web requests of the service.
package struct Web {
  package struct Reply {
    package let status: Int
    package let json: Any?

    package init(status: Int, json: Any?) {
      self.status = status
      self.json = json
    }
  }
  package typealias Fetch = (URL, String, Bool) async throws -> Reply
  package typealias Send = (URL, String, Data?, String) async throws -> Outcome

  /// The address, the credential, and whether only the status matters.
  package var fetch: Fetch
  /// The address, method, body and credential.
  package var send: Send
  /// How many requests of one user may be under way.
  package var maximum: Int

  package init(fetch: @escaping Fetch, send: @escaping Send, maximum: Int = 16) {
    self.maximum = maximum
    self.fetch = fetch
    self.send = send
  }
}

package func endpoint(_ text: String) throws -> URL {
  guard let url = URL(string: text), url.scheme == "https", url.host?.isEmpty == false,
    url.user == nil, url.password == nil, url.fragment == nil, url.query == nil,
    url.absoluteString == text, text.count <= 256
  else { throw Failure("Expected a fixed HTTPS URL without credentials, query or fragment") }
  return url
}

/// Decodes a JSON response, refusing it if the credential appears anywhere in it.
package func rejectToken(_ token: String, body: Data) throws -> Any {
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
