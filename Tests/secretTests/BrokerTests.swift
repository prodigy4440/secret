import XCTest

@testable import VaultCore
@testable import VaultMac
@testable import secret

final class StubProtocol: URLProtocol {
  nonisolated(unsafe) static var status = 200
  nonisolated(unsafe) static var body = Data()
  nonisolated(unsafe) static var location: String?
  nonisolated(unsafe) static var requests = [URLRequest]()

  override class func canInit(with request: URLRequest) -> Bool { true }
  override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
  override func stopLoading() {}
  override func startLoading() {
    Self.requests.append(request)
    let headers = Self.location.map { ["Location": $0] }
    let response = HTTPURLResponse(
      url: request.url!, statusCode: Self.status, httpVersion: "HTTP/1.1", headerFields: headers)!
    if let target = Self.location.flatMap(URL.init(string:)) {
      client?.urlProtocol(
        self, wasRedirectedTo: URLRequest(url: target), redirectResponse: response)
    }
    client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
    client?.urlProtocol(self, didLoad: Self.body)
    client?.urlProtocolDidFinishLoading(self)
  }
}

final class BrokerTests: XCTestCase {
  let url = URL(string: "https://example.invalid/account")!

  override func setUp() {
    StubProtocol.status = 200
    StubProtocol.body = Data()
    StubProtocol.location = nil
    StubProtocol.requests = []
  }

  func fetch(statusOnly: Bool = false) async throws -> Broker.Reply {
    try await Broker(protocols: [StubProtocol.self]).fetch(
      url, token: "test-token", statusOnly: statusOnly)
  }

  func assertRefused(_ message: String, line: UInt = #line) async {
    do {
      _ = try await fetch()
      XCTFail(message, line: line)
    } catch {}
  }

  func testSuccessfulFetch() async throws {
    StubProtocol.body = Data(#"{"plan":"pro"}"#.utf8)
    let reply = try await fetch()
    XCTAssertEqual(reply.status, 200)
    XCTAssertEqual(reply.json as? [String: String], ["plan": "pro"])
    XCTAssertEqual(StubProtocol.requests.count, 1)
    XCTAssertEqual(StubProtocol.requests[0].httpMethod, "GET")
    XCTAssertEqual(
      StubProtocol.requests[0].value(forHTTPHeaderField: "Authorization"), "Bearer test-token")
  }

  func testStatusOnlyIgnoresBody() async throws {
    StubProtocol.body = Data("not json".utf8)
    let reply = try await fetch(statusOnly: true)
    XCTAssertEqual(reply.status, 200)
    XCTAssertNil(reply.json)
  }

  func testBadResponsesRefused() async {
    StubProtocol.body = Data("{}".utf8)
    StubProtocol.status = 404
    await assertRefused("404")
    StubProtocol.status = 200
    StubProtocol.body = Data("<html>".utf8)
    await assertRefused("not JSON")
    StubProtocol.body = Data(("[\"" + String(repeating: "a", count: 1_048_576) + "\"]").utf8)
    await assertRefused("over 1 MiB")
  }

  func testRedirectNotFollowed() async {
    StubProtocol.status = 302
    StubProtocol.location = "https://elsewhere.invalid/"
    StubProtocol.body = Data("{}".utf8)
    await assertRefused("redirect")
    XCTAssertEqual(StubProtocol.requests.map(\.url), [url])
  }
}
