// Real requests to a server in this process, because Swift's network code differs between systems.
// Windows has its own sockets, so nothing here has run there.
#if !os(Windows)
  import Foundation
  import XCTest

  @testable import VaultCore

  /// Answers each connection with `answer`, which gets the request and a way to send text.
  private final class Website: @unchecked Sendable {
    typealias Send = (String) -> Bool
    private let listener: Int32
    private let lock = NSLock()
    private var seen: [String] = []
    private(set) var port: UInt16 = 0
    var requests: [String] { lock.withLock { seen } }

    init(_ answer: @escaping (_ request: String, _ send: Send) -> Void) {
      #if os(Linux)
        listener = socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
      #else
        listener = socket(AF_INET, SOCK_STREAM, 0)
      #endif
      signal(SIGPIPE, SIG_IGN)
      var address = sockaddr_in()
      address.sin_family = sa_family_t(AF_INET)
      address.sin_addr.s_addr = inet_addr("127.0.0.1")
      var size = socklen_t(MemoryLayout<sockaddr_in>.size)
      let listener = listener
      let isReady = withUnsafeMutablePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
          bind(listener, $0, size) == 0 && listen(listener, 32) == 0 && getsockname(listener, $0, &size) == 0
        }
      }
      precondition(isReady)
      port = UInt16(bigEndian: address.sin_port)
      Thread.detachNewThread { [weak self] in
        while case let client = accept(listener, nil, nil), client >= 0 {
          Thread.detachNewThread { [weak self] in
            defer { close(client) }
            guard let request = Self.read(client) else { return }
            self?.add(request)
            answer(request) { text in
              let bytes = Array(text.utf8)
              return write(client, bytes, bytes.count) == bytes.count
            }
          }
        }
      }
    }
    deinit { close(listener) }

    private func add(_ request: String) { lock.withLock { seen.append(request) } }

    private static func read(_ client: Int32) -> String? {
      var text = ""
      var buffer = [UInt8](repeating: 0, count: 65536)
      func isComplete() -> Bool {
        let parts = text.components(separatedBy: "\r\n\r\n")
        guard parts.count > 1 else { return false }
        let length = text.lowercased().firstMatch(of: #/content-length: (\d+)/#).flatMap { Int($0.1) } ?? 0
        return parts[1].utf8.count >= length
      }
      while !isComplete() {
        let count = recv(client, &buffer, buffer.count, 0)
        guard count > 0 else { return nil }
        text += String(decoding: buffer[..<count], as: UTF8.self)
      }
      return text
    }

    func url(_ path: String = "/", host: String = "127.0.0.1") -> URL {
      URL(string: "http://\(host):\(port)\(path)")!
    }
  }

  final class WebTests: XCTestCase {
    private let ok = "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n{\"id\":1}"

    private func send(_ url: URL, _ method: String = "POST", seconds: TimeInterval = 20) async throws
      -> String
    {
      switch try await Sender().send(
        url, method: method, body: Data("{}".utf8), token: "made-up", seconds: seconds)
      {
      case .succeeded(let status, .json): return "succeeded \(status)"
      case .succeeded(let status, let reply): return "succeeded \(status) \(reply)"
      case .rejected(let status): return "rejected \(status)"
      case .unknown(let status): return "unknown \(status.map(String.init) ?? "-")"
      case .notSent: return "not sent"
      }
    }
    private func assertRefused(_ url: URL, seconds: TimeInterval = 30, line: UInt = #line) async {
      do {
        _ = try await Broker().fetch(url, token: "made-up", seconds: seconds)
        XCTFail("Accepted", line: line)
      } catch {}
    }

    func testACredentialThatIsNoTokenIsNeitherSentNorShown() async {
      let site = Website { [ok] _, send in _ = send(ok) }
      do {
        _ = try await Broker().fetch(site.url(), token: "made-up secret")
        XCTFail("Accepted")
      } catch { XCTAssertFalse("\(error)".contains("made-up"), "\(error)") }
      XCTAssertEqual(site.requests, [])
    }

    func testNothingIsKeptBetweenRequests() async throws {
      let site = Website { _, send in
        _ = send(
          "HTTP/1.1 200 OK\r\nSet-Cookie: a=b; Path=/; Max-Age=900\r\nCache-Control: max-age=900\r\n"
            + "Content-Length: 8\r\n\r\n{\"id\":1}")
      }
      for _ in 0..<2 {
        let reply = try await Broker().fetch(site.url(), token: "made-up")
        XCTAssertEqual(reply.json as? [String: Int], ["id": 1])
      }
      let sent = try await send(site.url())
      XCTAssertEqual(sent, "succeeded 200")
      XCTAssertEqual(site.requests.count, 3, "answered from a cache")
      for request in site.requests {
        XCTAssertTrue(request.contains("Authorization: Bearer made-up\r\n"), request)
        XCTAssertFalse(request.lowercased().contains("cookie"), request)
      }
      XCTAssertTrue(site.requests[0].hasPrefix("GET / HTTP/1.1\r\n"))
      XCTAssertTrue(site.requests[2].hasSuffix("\r\n\r\n{}"))
    }

    func testNoRedirectIsFollowed() async throws {
      let other = Website { [ok] _, send in _ = send(ok) }
      let target = other.url().absoluteString
      let site = Website { request, send in
        let path = request.split(separator: " ")[1].dropFirst()
        _ = send("HTTP/1.1 \(path) Moved\r\nLocation: \(target)\r\nContent-Length: 2\r\n\r\n{}")
      }
      for status in [301, 302, 303, 307, 308] {
        await assertRefused(site.url("/\(status)"))
        for method in ["POST", "PUT", "PATCH"] {
          let outcome = try await send(site.url("/\(status)"), method)
          XCTAssertEqual(outcome, "unknown \(status)", method)
        }
      }
      XCTAssertEqual(site.requests.count, 20)
      XCTAssertEqual(other.requests, [])
    }

    func testLargeRepliesAreCutOff() async throws {
      let site = Website { request, send in
        let part = String(repeating: "a", count: 65536)
        let isChunked = request.contains("/chunked ")
        _ = send(
          (request.contains(" /moved") ? "HTTP/1.1 302 Moved\r\nLocation: /other\r\n" : "HTTP/1.1 200 OK\r\n")
            + (isChunked ? "Transfer-Encoding: chunked" : "Content-Length: 100000000000") + "\r\n\r\n")
        while send(isChunked ? "10000\r\n\(part)\r\n" : part) {}
      }
      for path in ["/chunked", "/long"] {
        await assertRefused(site.url(path))
        let outcome = try await send(site.url(path))
        XCTAssertEqual(outcome, "succeeded 200 withheld")
      }
      // Elsewhere, this would never end. That is one reason why `Web()` is missing there.
      #if os(macOS)
        for path in ["/moved/chunked", "/moved/long"] {
          await assertRefused(site.url(path), seconds: 2)
          let outcome = try await send(site.url(path), seconds: 2)
          XCTAssertEqual(outcome, "unknown 302")
        }
      #endif
    }

    /// A website could keep a request open by sending a little at a time.
    func testTimeIsLimitedAsAWhole() async throws {
      let site = Website { request, send in
        let path = request.split(separator: " ")[1]
        if path != "/silent" { _ = send("HTTP/1.1 200 OK\r\n") }
        if path == "/body" { _ = send("Content-Length: 1000\r\n\r\n") }
        for _ in 0..<60 where path == "/silent" || send(path == "/body" ? "a" : "X-A: b\r\n") {
          Thread.sleep(forTimeInterval: 0.2)
        }
      }
      for path in ["/silent", "/headers", "/body"] {
        let start = Date()
        await assertRefused(site.url(path), seconds: 2)
        let outcome = try await send(site.url(path), seconds: 2)
        XCTAssertTrue(["unknown -", "succeeded 200 withheld"].contains(outcome), "\(path) \(outcome)")
        XCTAssertLessThan(Date().timeIntervalSince(start), 8, path)
      }
      XCTAssertEqual(site.requests.count, 6)
    }

    func testOnlyTheStatusNeedsNoBody() async throws {
      let site = Website { _, send in
        // A Mac waits for the first part of a body before it tells the status.
        _ = send(
          "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 10000\r\n\r\n"
            + String(repeating: "a", count: 5000))
        Thread.sleep(forTimeInterval: 5)
      }
      let start = Date()
      let reply = try await Broker().fetch(site.url(), token: "made-up", statusOnly: true)
      XCTAssertEqual(reply.status, 200)
      XCTAssertLessThan(Date().timeIntervalSince(start), 4)
    }

    func testAChangeIsNeverRepeated() async throws {
      let site = Website { request, send in
        let path = request.split(separator: " ")[1].dropFirst()
        if path == "half" { _ = send("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{") }
        if path == "garbage" { _ = send("no protocol at all\r\n\r\n") }
        guard ["Basic", "Digest", "NTLM", "Negotiate", "Bearer"].contains(path) else { return }
        let detail = path == "Digest" ? #" realm="x", nonce="abc", qop="auth""# : #" realm="x""#
        _ = send(
          "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: \(path)\(detail)\r\nContent-Length: 2\r\n\r\n{}")
      }
      var count = 0
      for path in ["drop", "half", "garbage", "Basic", "Digest", "NTLM", "Negotiate", "Bearer"] {
        // Asking for something may be repeated, and a Mac does when the connection drops.
        await assertRefused(site.url("/" + path))
        count = site.requests.count
        for method in ["POST", "PUT", "PATCH"] {
          let outcome = try await send(site.url("/" + path), method)
          let isSignIn = path.first!.isUppercase
          XCTAssertTrue(
            (isSignIn ? ["rejected 401"] : ["unknown -", "succeeded 200 withheld"]).contains(outcome),
            "\(method) \(path) \(outcome)")
          count += 1
          XCTAssertEqual(site.requests.count, count, "\(method) \(path) was repeated")
        }
      }
    }

    /// The first address of this name refuses the connection, and the second one gets the request.
    func testARequestThatArrivedIsNeverCalledUnsent() async throws {
      let site = Website { _, _ in }
      for _ in 0..<5 {
        let outcome = try await send(site.url(host: "localhost"))
        XCTAssertEqual(outcome, "unknown -")
      }
    }

    func testARequestWithoutAnAddressWasNotSent() async throws {
      var outcome = try await send(URL(string: "http://nowhere.invalid/")!)
      XCTAssertEqual(outcome, "not sent")
      outcome = try await send(URL(string: "http://127.0.0.1:1/")!)
      #if os(macOS)
        XCTAssertEqual(outcome, "not sent")
      #else
        // Swift does not say there whether something was sent, so this stays careful.
        XCTAssertEqual(outcome, "unknown -")
      #endif
    }

    func testAnUnknownCertificateIsRefused() async throws {
      let openssl = "/usr/bin/openssl"
      guard FileManager.default.isExecutableFile(atPath: openssl) else { throw XCTSkip("Needs openssl") }
      let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
      try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: folder) }
      func start(_ arguments: [String]) throws -> Process {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: openssl)
        process.arguments = arguments
        process.currentDirectoryURL = folder
        process.standardInput = Pipe()
        process.standardOutput = FileHandle(forWritingAtPath: folder.appendingPathComponent("out").path)
        process.standardError = FileHandle.nullDevice
        try process.run()
        return process
      }
      _ = FileManager.default.createFile(atPath: folder.appendingPathComponent("out").path, contents: nil)
      let make = try start([
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "key", "-out", "cert", "-days", "1",
        "-subj", "/CN=localhost",
      ])
      make.waitUntilExit()
      XCTAssertEqual(make.terminationStatus, 0)
      let port = 20000 + Int.random(in: 0..<20000)
      let server = try start(["s_server", "-accept", "\(port)", "-key", "key", "-cert", "cert", "-WWW"])
      defer { server.terminate() }
      try Data("{\"id\":1}".utf8).write(to: folder.appendingPathComponent("page"))
      try await Task.sleep(nanoseconds: 1_000_000_000)
      XCTAssertTrue(server.isRunning)

      let url = URL(string: "https://localhost:\(port)/page")!
      await assertRefused(url)
      let outcome = try await send(url)
      #if os(macOS)
        XCTAssertEqual(outcome, "not sent")
      #else
        XCTAssertEqual(outcome, "unknown -")
      #endif
      let seen = try String(contentsOf: folder.appendingPathComponent("out"), encoding: .utf8)
      XCTAssertFalse(seen.contains("page"), "The request arrived")
    }

    func testVariablesCannotChangeTheWay() async throws {
      #if os(macOS)
        throw XCTSkip("A Mac obeys none of them")
      #else
        let site = Website { [ok] _, send in _ = send(ok) }
        for name in ["https_proxy", "ALL_PROXY", "SSL_CERT_FILE", "SSLKEYLOGFILE", "URLSessionDebugLibcurl"] {
          setenv(name, "x", 1)
          await assertRefused(site.url())
          let outcome = try await send(site.url())
          XCTAssertEqual(outcome, "not sent", name)
          unsetenv(name)
        }
        XCTAssertEqual(site.requests, [])
        let outcome = try await send(site.url())
        XCTAssertEqual(outcome, "succeeded 200")
      #endif
    }
  }
#endif
