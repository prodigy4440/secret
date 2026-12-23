import Darwin
import XCTest

@testable import VaultCore
@testable import VaultMac
@testable import secret

extension Outcome {
  /// Short text so tests can compare results.
  var label: String {
    switch self {
    case .succeeded(let status, .json(let json)):
      let data = try! JSONSerialization.data(withJSONObject: json, options: .sortedKeys)
      return "succeeded \(status) \(String(decoding: data, as: UTF8.self))"
    case .succeeded(let status, let reply): return "succeeded \(status) \(reply)"
    case .rejected(let status): return "rejected \(status)"
    case .unknown(let status): return "unknown \(status.map(String.init) ?? "-")"
    case .notSent: return "notSent"
    }
  }
}

/// Counts requests and then misbehaves according to the path.
final class DropServer: @unchecked Sendable {
  private let listener: Int32
  private let lock = NSLock()
  private var seen = [String]()
  private(set) var port: UInt16 = 0
  var requests: [String] { lock.withLock { seen } }

  init() {
    listener = socket(AF_INET, SOCK_STREAM, 0)
    var address = sockaddr_in()
    address.sin_family = sa_family_t(AF_INET)
    address.sin_addr.s_addr = inet_addr("127.0.0.1")
    var size = socklen_t(MemoryLayout<sockaddr_in>.size)
    let bound = withUnsafeMutablePointer(to: &address) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        bind(listener, $0, size) == 0 && listen(listener, 32) == 0
          && getsockname(listener, $0, &size) == 0
      }
    }
    precondition(bound)
    port = UInt16(bigEndian: address.sin_port)
    let descriptor = listener
    Thread.detachNewThread { [weak self] in
      while case let client = accept(descriptor, nil, nil), client >= 0 {
        Thread.detachNewThread { self?.serve(client) }
      }
    }
  }

  func stop() { close(listener) }

  private func serve(_ client: Int32) {
    defer { close(client) }
    var on: Int32 = 1
    setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
    var text = ""
    var buffer = [UInt8](repeating: 0, count: 65536)
    func more() -> Bool {
      let count = read(client, &buffer, buffer.count)
      if count > 0 { text += String(decoding: buffer[..<count], as: UTF8.self) }
      return count > 0
    }
    while !text.contains("\r\n\r\n") { if !more() { return } }
    let path = text.split(separator: " ")[1]
    if path != "/early" {
      let length = text.lowercased().firstMatch(of: #/content-length: (\d+)/#).map { Int($0.1)! }
      while text.components(separatedBy: "\r\n\r\n")[1].utf8.count < length ?? 0 {
        if !more() { return }
      }
    }
    lock.withLock { seen.append(text) }
    switch path {
    case "/partial": reply(client, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{")
    case "/reset":
      var linger = linger(l_onoff: 1, l_linger: 0)
      setsockopt(client, SOL_SOCKET, SO_LINGER, &linger, socklen_t(MemoryLayout<Darwin.linger>.size))
    case "/ok": reply(client, "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n{\"id\":1}")
    case "/hang": sleep(3)
    case "/Basic", "/Digest", "/NTLM", "/Negotiate", "/Bearer":
      let detail = path == "/Digest" ? #" realm="x", nonce="abc", qop="auth""# : ""
      let scheme = path == "/Basic" ? #"Basic realm="x""# : path.dropFirst() + detail
      reply(
        client,
        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: \(scheme)\r\nContent-Length: 2\r\n\r\n{}")
    default: break
    }
  }
  private func reply(_ client: Int32, _ text: String) { _ = write(client, text, text.utf8.count) }
}

final class OutcomeTests: XCTestCase {
  func classify(
    _ status: Int?, _ body: String? = nil, _ error: URLError.Code? = nil, started: Bool = true
  ) -> String {
    Outcome.classify(
      status: status, body: body.map { Data($0.utf8) }, error: error, started: started,
      token: "ab/cd"
    ).label
  }

  func testSuccessSurvivesUnreadableReplies() {
    XCTAssertEqual(classify(201, #"{"id":1}"#), #"succeeded 201 {"id":1}"#)
    XCTAssertEqual(classify(204, ""), "succeeded 204 empty")
    for body in ["<html>", #"{"x":"ab\/cd"}"#, #"{"x":-1e400}"#] {
      XCTAssertEqual(classify(200, body), "succeeded 200 withheld", body)
    }
    XCTAssertEqual(classify(200, nil, .networkConnectionLost), "succeeded 200 withheld")
    XCTAssertEqual(classify(200, nil, .timedOut), "succeeded 200 withheld")
  }

  func testRejectedAndUnknownStatuses() {
    for status in [400, 401, 404, 409, 429] {
      XCTAssertEqual(classify(status, "{}"), "rejected \(status)")
    }
    // A service often answers a successful POST with a redirect.
    for status in [301, 302, 303, 307, 408, 500, 502, 503, 504] {
      XCTAssertEqual(classify(status, "{}"), "unknown \(status)")
    }
  }

  func testNotSentNeedsBothSignals() {
    for error: URLError.Code in [
      .cannotFindHost, .dnsLookupFailed, .cannotConnectToHost, .notConnectedToInternet,
      .secureConnectionFailed, .serverCertificateUntrusted,
    ] {
      XCTAssertEqual(classify(nil, nil, error, started: false), "notSent")
      XCTAssertEqual(classify(nil, nil, error, started: true), "unknown -")
    }
    for error: URLError.Code in [.timedOut, .networkConnectionLost, .cancelled, .unknown] {
      XCTAssertEqual(classify(nil, nil, error, started: false), "unknown -")
    }
    XCTAssertEqual(classify(nil), "unknown -")
  }

  func testEachChangeIsSentOnceWhenTheConnectionDrops() async throws {
    let server = DropServer()
    defer { server.stop() }
    let expected = [
      ("drop", "unknown -"), ("reset", "unknown -"), ("early", "unknown -"),
      ("ok", #"succeeded 200 {"id":1}"#),
    ]
    var sent = 0
    for (path, result) in expected {
      for method in ["POST", "PUT", "PATCH"] {
        for body in [nil, Data(#"{"a":1}"#.utf8)] {
          let url = URL(string: "http://127.0.0.1:\(server.port)/\(path)")!
          let outcome = try await Sender().send(
            url, method: method, body: body, token: "test-token")
          XCTAssertEqual(outcome.label, result, "\(method) \(path)")
          sent += 1
          XCTAssertEqual(server.requests.count, sent, "\(method) \(path) was repeated")
        }
      }
    }
    let last = try XCTUnwrap(server.requests.last)
    XCTAssertTrue(last.hasPrefix("PATCH /ok HTTP/1.1\r\n"))
    XCTAssertTrue(last.contains("Authorization: Bearer test-token\r\n"))
    XCTAssertTrue(last.contains("Content-Type: application/json\r\n"))
    XCTAssertTrue(last.hasSuffix("\r\n\r\n{\"a\":1}"))
  }

  func testSignInChallengeDoesNotRepeatTheChange() async throws {
    let server = DropServer()
    defer { server.stop() }
    var sent = 0
    for scheme in ["Basic", "Digest", "NTLM", "Negotiate", "Bearer"] {
      for method in ["POST", "PUT", "PATCH"] {
        let url = URL(string: "http://127.0.0.1:\(server.port)/\(scheme)")!
        let outcome = try await Sender().send(
          url, method: method, body: Data("{}".utf8), token: "t")
        XCTAssertEqual(outcome.label, "rejected 401", "\(method) \(scheme)")
        sent += 1
        XCTAssertEqual(server.requests.count, sent, "\(method) \(scheme) was repeated")
        sent = server.requests.count
      }
    }
  }

  func testPartialReplyIsNeverReportedAsUnsent() async throws {
    let server = DropServer()
    defer { server.stop() }
    let url = URL(string: "http://127.0.0.1:\(server.port)/partial")!
    for method in ["POST", "PUT", "PATCH"] {
      let label = try await Sender().send(url, method: method, body: nil, token: "t").label
      XCTAssertTrue(["succeeded 200 withheld", "unknown -"].contains(label), label)
    }
    XCTAssertEqual(server.requests.count, 3)
  }

  func testTimeoutIsUnknownAndRefusedConnectionIsNotSent() async throws {
    let server = DropServer()
    let base = "http://127.0.0.1:\(server.port)"
    let slow = try await Sender().send(
      URL(string: base + "/hang")!, method: "POST", body: nil, token: "t", seconds: 1)
    XCTAssertEqual(slow.label, "unknown -")
    let refused = try await Sender().send(
      URL(string: "http://127.0.0.1:1/")!, method: "POST", body: nil, token: "t")
    XCTAssertEqual(refused.label, "notSent")
    server.stop()
  }

  func testRedirectIsNotFollowedAndLargeReplyWithheld() async throws {
    let url = URL(string: "https://example.invalid/act")!
    func send() async throws -> String {
      try await Sender(protocols: [StubProtocol.self]).send(
        url, method: "POST", body: Data("{}".utf8), token: "t"
      ).label
    }
    StubProtocol.requests = []
    StubProtocol.status = 307
    StubProtocol.location = "https://elsewhere.invalid/"
    StubProtocol.body = Data()
    var label = try await send()
    XCTAssertEqual(label, "unknown 307")
    XCTAssertEqual(StubProtocol.requests.map(\.url), [url])
    StubProtocol.status = 200
    StubProtocol.location = nil
    StubProtocol.body = Data(("[\"" + String(repeating: "a", count: 1_048_576) + "\"]").utf8)
    label = try await send()
    XCTAssertEqual(label, "succeeded 200 withheld")
  }

  func testInvalidTokenIsRefusedBeforeSending() async {
    do {
      _ = try await Sender().send(
        URL(string: "http://127.0.0.1:1/")!, method: "POST", body: nil, token: "bad\ntoken")
      XCTFail("accepted")
    } catch {}
  }
}
