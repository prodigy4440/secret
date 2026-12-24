import Foundation
import VaultCore
import XCTest

@testable import VaultLinux

/// What the service gives to its helper for websites, and gets back. No test uses a network.
final class WebHelperTests: XCTestCase {
  private let url = URL(string: "https://example.com/path")!

  /// The service's side, connected to a helper that uses `web`.
  private func connected(to web: Web, account: UserID = getuid()) -> Web {
    .helper {
      var pair = [Int32](repeating: 0, count: 2)
      XCTAssertEqual(socketpair(AF_UNIX, Int32(SOCK_STREAM.rawValue), 0, &pair), 0)
      let other = Connection(pair[1])
      Task { try? await WebHelper.answer(other, for: account, web: web) }
      return Connection(pair[0])
    }
  }
  private func web(
    fetch: @escaping Web.Fetch = { _, _, _ in throw Failure("Not expected") },
    send: @escaping Web.Send = { _, _, _, _ in throw Failure("Not expected") }
  ) -> Web { Web(fetch: fetch, send: send) }

  func testReading() async throws {
    let helper = connected(
      to: web(fetch: { [url] in
        XCTAssertEqual($0, url)
        XCTAssertEqual($1, "made-up-token")
        return .init(status: 201, json: $2 ? nil : ["a": [1, "b"]])
      }))
    let reply = try await helper.fetch(url, "made-up-token", false)
    XCTAssertEqual(reply.status, 201)
    XCTAssertEqual(reply.json as? NSDictionary, ["a": [1, "b"]] as NSDictionary)
    let status = try await helper.fetch(url, "made-up-token", true)
    XCTAssertNil(status.json)
  }

  /// Otherwise a few users could take all helpers that Linux/secret-web.socket allows.
  func testEachUserGetsFewHelpers() { XCTAssertEqual(connected(to: web()).maximum, 4) }

  func testAFailureCarriesNothing() async throws {
    let helper = connected(to: web(fetch: { _, token, _ in throw Failure(token) }))
    do {
      _ = try await helper.fetch(url, "made-up-token", false)
      XCTFail("No error")
    } catch { XCTAssertFalse("\(error)".contains("made-up"), "\(error)") }
  }

  func testEveryOutcomeOfAChange() async throws {
    let outcomes: [Outcome] = [
      .succeeded(status: 200, reply: .json(["id": 7])), .succeeded(status: 200, reply: .json("text")),
      .succeeded(status: 204, reply: .empty), .succeeded(status: 200, reply: .withheld),
      .rejected(status: 403), .unknown(status: 500), .unknown(status: nil), .notSent,
    ]
    for outcome in outcomes {
      let helper = connected(
        to: web(send: { [url] in
          XCTAssertEqual($0, url)
          XCTAssertEqual($1, "PATCH")
          XCTAssertEqual($2, Data("body".utf8))
          XCTAssertEqual($3, "made-up-token")
          return outcome
        }))
      let result = try await helper.send(url, "PATCH", Data("body".utf8), "made-up-token")
      XCTAssertEqual("\(result)", "\(outcome)")
    }
  }

  /// A change must be called "not sent" only if that is certain.
  func testAHelperThatEnds() async throws {
    let missing = Web.helper { throw Connection.NotRunning() }
    guard case .notSent = try await missing.send(url, "POST", nil, "t") else { return XCTFail("Not sent") }
    let crashing = Web.helper {
      var pair = [Int32](repeating: 0, count: 2)
      XCTAssertEqual(socketpair(AF_UNIX, Int32(SOCK_STREAM.rawValue), 0, &pair), 0)
      let other = Connection(pair[1])
      Thread { _ = try? other.receive(limit: 10_000, start: 5, seconds: 5) }.start()
      return Connection(pair[0])
    }
    guard case .unknown(nil) = try await crashing.send(url, "POST", nil, "t") else {
      return XCTFail("It may have been sent")
    }
    let failing = connected(to: web())
    guard case .unknown(nil) = try await failing.send(url, "POST", nil, "t") else {
      return XCTFail("It may have been sent")
    }
  }

  func testOnlyTheServiceIsAnswered() async throws {
    let helper = connected(
      to: web(
        fetch: { _, _, _ in
          XCTFail("Used")
          return .init(status: 200, json: nil)
        }), account: getuid() + 1)
    do {
      _ = try await helper.fetch(url, "made-up-token", true)
      XCTFail("Answered")
    } catch {}
  }
}
