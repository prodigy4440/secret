import Foundation
import VaultCore
import XCTest

@testable import VaultWindows

/// What the service gives to its helper for websites, and gets back. No test uses a network.
final class WebHelperTests: XCTestCase {
  private let url = URL(string: "https://example.com/path")!
  private var me = ""
  override func setUpWithError() throws { me = try ServiceAccount.current() }

  /// Both ends of a new connection.
  private func pair() throws -> (VaultWindows.Pipe, VaultWindows.Pipe) {
    let name = "\\\\.\\pipe\\secret-test-\(UUID())"
    let other = try VaultWindows.Pipe.listen(name, owner: me, first: true)
    let own = try VaultWindows.Pipe.connect(name, owner: me, seconds: 5)
    try other.accept()
    return (own, other)
  }
  /// The service's side, connected to a helper that uses `web`.
  private func connected(to web: Web, account: String? = nil) -> Web {
    let account = account ?? me
    return .helper {
      let (own, other) = try self.pair()
      Task { try? await WebHelper.answer(other, for: account, web: web) }
      return own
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

  /// Otherwise a few users could take all helpers.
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
    let missing = Web.helper { throw VaultWindows.Pipe.Broken(code: 2) }
    guard case .notSent = try await missing.send(url, "POST", nil, "t") else { return XCTFail("Not sent") }
    let crashing = Web.helper {
      let (own, other) = try self.pair()
      Thread { _ = try? other.receive(limit: 10_000, seconds: 5) }.start()
      return own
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
        }), account: "S-1-5-18")
    do {
      _ = try await helper.fetch(url, "made-up-token", true)
      XCTFail("Answered")
    } catch {}
  }
}
