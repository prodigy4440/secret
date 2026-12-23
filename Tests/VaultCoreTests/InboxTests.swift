import XCTest

@testable import VaultCore

final class InboxTests: XCTestCase {
  /// Feeds lines on demand, like a client that is still connected.
  final class Feed: @unchecked Sendable {
    private let condition = NSCondition()
    private var lines = [String?]()
    func send(_ line: String?) {
      condition.lock()
      lines.append(line)
      condition.signal()
      condition.unlock()
    }
    func read() -> String? {
      condition.lock()
      defer { condition.unlock() }
      while lines.isEmpty { condition.wait() }
      return lines.removeFirst()
    }
  }

  func request(_ id: String) -> String { #"{"jsonrpc":"2.0","id":\#(id),"method":"tools/call"}"# }
  func cancel(_ id: String) -> String {
    #"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":\#(id)}}"#
  }
  func settle(_ done: @escaping () -> Bool) {
    let end = Date(timeIntervalSinceNow: 10)
    while !done(), Date() < end { Thread.sleep(forTimeInterval: 0.002) }
  }

  func testCancelBeforeSendingStopsTheRequest() {
    let call = Cancellation()
    var closed = 0
    call.onCancel { closed += 1 }
    call.cancel()
    call.cancel()
    XCTAssertEqual(closed, 1)
    XCTAssertTrue(call.isCancelled)
    XCTAssertFalse(call.beginSending())
  }

  func testCancelAfterSendingIsOnlyRemembered() {
    let call = Cancellation()
    var closed = 0
    call.onCancel { closed += 1 }
    XCTAssertTrue(call.beginSending())
    call.cancel()
    XCTAssertEqual(closed, 0)
    XCTAssertTrue(call.isCancelled)
  }

  func testHandlerAddedAfterCancelRunsAtOnce() {
    let call = Cancellation()
    call.cancel()
    var closed = 0
    call.onCancel { closed += 1 }
    XCTAssertEqual(closed, 1)
  }

  func testCancelAndSendNeverBothWin() {
    for _ in 0..<500 {
      let call = Cancellation()
      var closed = false
      var sent = false
      call.onCancel { closed = true }
      DispatchQueue.concurrentPerform(iterations: 2) {
        $0 == 0 ? call.cancel() : (sent = call.beginSending())
      }
      XCTAssertNotEqual(closed, sent)
    }
  }

  func testOnlyTheMatchingRequestIsCancelled() throws {
    let feed = Feed()
    let inbox = Inbox(read: feed.read)
    feed.send(request("1"))
    let first = try XCTUnwrap(inbox.next())
    for other in ["2", "\"1\"", "true", "null"] { feed.send(cancel(other)) }
    feed.send(request("5"))
    let second = try XCTUnwrap(inbox.next())
    XCTAssertFalse(first.call.isCancelled)
    feed.send(cancel("5"))
    settle { second.call.isCancelled }
    XCTAssertTrue(second.call.isCancelled)
    feed.send(nil)
  }

  func testWaitingRequestCanBeCancelled() throws {
    let feed = Feed()
    let inbox = Inbox(read: feed.read)
    for line in [request("1"), request("\"a\""), cancel("\"a\""), request("3"), nil] {
      feed.send(line)
    }
    var results = [Bool]()
    XCTAssertNotNil(inbox.next())
    settle { inbox.isClosed }
    while let next = inbox.next() {
      XCTAssertTrue(next.call.isCancelled)
      results.append(true)
    }
    XCTAssertEqual(results.count, 2)
  }

  func testDisconnectCancelsRequestsWithUnusableIDs() throws {
    let feed = Feed()
    let inbox = Inbox(read: feed.read)
    feed.send(request("true"))
    let first = try XCTUnwrap(inbox.next())
    feed.send(nil)
    settle { first.call.isCancelled }
    XCTAssertTrue(first.call.isCancelled)
  }

  func testFloodingClientIsDisconnected() throws {
    let feed = Feed()
    let inbox = Inbox(read: feed.read)
    feed.send(request("1"))
    let first = try XCTUnwrap(inbox.next())
    for id in 0..<Inbox.limit { feed.send(request("\(id + 2)")) }
    Thread.sleep(forTimeInterval: 0.05)
    XCTAssertFalse(first.call.isCancelled)
    feed.send(request("9999"))
    settle { first.call.isCancelled }
    XCTAssertTrue(first.call.isCancelled)
    XCTAssertTrue(inbox.isClosed)
  }

  func testDisconnectCancelsTheCurrentRequest() throws {
    let feed = Feed()
    let inbox = Inbox(read: feed.read)
    feed.send(request("1"))
    let first = try XCTUnwrap(inbox.next())
    feed.send(nil)
    settle { first.call.isCancelled }
    XCTAssertTrue(first.call.isCancelled)
    XCTAssertNil(inbox.next())
  }

  /// After a wrong passphrase nothing was sent, so giving up closes the next window too.
  func testGivingUpWhenAskedAgain() {
    for cancelsFirst in [false, true] {
      let call = Cancellation()
      XCTAssertTrue(call.beginSending())
      if cancelsFirst { call.cancel() }
      call.askAgain()
      var closed = 0
      call.onCancel { closed += 1 }
      if !cancelsFirst { call.cancel() }
      XCTAssertEqual(closed, 1)
      XCTAssertFalse(call.beginSending())
    }
  }
}
