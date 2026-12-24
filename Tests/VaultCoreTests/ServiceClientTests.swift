import Foundation
import VaultTesting
import XCTest

@testable import VaultCore

/// The client and the connections of the service, without any system's own connection between them.
final class ServiceClientTests: ServiceTestCase {
  override var sealing: Bool { true }
  private var connections: Connections!

  override func setUpWithError() throws {
    try super.setUpWithError()
    connections = Connections(service: service)
  }

  private func client(_ peer: Peer? = nil, opens: Bool = true) -> ServiceClient {
    let peer = peer ?? alice
    return ServiceClient(
      clock: { self.now },
      openVault: { [keys] in
        guard opens else { throw Failure("No chip") }
        return try keys.open($0.lock, for: .index)
      },
      askPassphrase: { _ in throw Failure("Not needed") },
      exchange: { [connections] message, seconds in
        var answer: Data?
        let done = DispatchSemaphore(value: 0)
        connections!.handle(message, from: peer) {
          answer = $0
          done.signal()
        }
        guard done.wait(timeout: .now() + seconds) == .success, let answer else { throw Unanswered() }
        return answer
      })
  }
  private let list = ClientMessage.request(.list(after: ""))

  /// As after a restart, when the vault is locked.
  private func restart() throws {
    vault = try Vault(root: root, files: Disk.system, cleaning: true, sealing: true)
    service = Service(vault: vault, uptime: { self.now }, computer: PretendComputer())
    connections = Connections(service: service)
  }

  func testALockedVaultIsOpenedOnTheWay() throws {
    try add("a")
    try restart()
    XCTAssertTrue(connections.admit(alice, close: {}))
    guard case .locked = try send(list) else { return XCTFail("Not locked") }
    XCTAssertThrowsError(try client(opens: false).send(list)) {
      XCTAssertEqual("\($0)", "This \(Words.computer)'s security chip could not open the vault")
    }
    guard case .entries(let entries, _, _) = try client().send(list) else { return XCTFail("Still locked") }
    XCTAssertEqual(entries.map(\.name), ["a"])
  }

  /// On a system where only the service can use the chip.
  func testTheServiceCanOpenItInstead() throws {
    try add("a")
    try restart()
    let service = service!
    connections = Connections(service: service) { [keys] message, peer, reply in
      let answer = service.handle(message, from: peer)
      guard case .locked(let locks)? = try? Wire.decode(ServiceMessage.self, from: answer),
        let open = try? Wire.encode(
          ClientMessage.open(keys: locks.map { try keys.open($0.lock, for: .index) }))
      else { return reply(answer) }
      _ = service.handle(open, from: peer)
      reply(service.handle(message, from: peer))
    }
    XCTAssertTrue(connections.admit(alice, close: {}))
    guard case .entries = try client(opens: false).send(list) else { return XCTFail("Still locked") }
  }

  func testAnApprovalIsAskedForAndSent() throws {
    try add("a")
    let client = client()
    let prove: ServiceClient.Prove = { [keys, alice] in try keys.proof($0, request: $1, uid: alice.uid) }
    let unlock: ServiceClient.Unlock = { [keys] lock, _ in try keys.open(lock) }
    XCTAssertEqual(try client.perform(read("a"), prove: prove, unlock: unlock), .values(["value-one"]))
    XCTAssertThrowsError(
      try client.perform(read("a"), prove: { _, _ in throw Denied("Cancelled") }, unlock: unlock)
    ) { XCTAssertTrue($0 is Denied) }
    assertDenied(try send(.waiting))
  }

  func testWithoutAnAnswerNobodyKnowsWhatHappened() {
    for answer in [nil, Data(), Data("{}".utf8)] {
      let client = ServiceClient(
        clock: { 0 }, openVault: { _ in Data() }, askPassphrase: { _ in Data() },
        exchange: { _, _ in
          guard let answer else { throw Failure("Broken") }
          return answer
        })
      XCTAssertThrowsError(try client.send(.status)) { XCTAssertTrue($0 is Unanswered) }
    }
    let client = ServiceClient(
      clock: { 0 }, openVault: { _ in Data() }, askPassphrase: { _ in Data() },
      exchange: { _, _ in throw ServiceClient.NotStarted("a reason") })
    XCTAssertThrowsError(try client.send(.status)) { XCTAssertEqual("\($0)", "a reason") }
  }

  func testListsOfOneUserDoNotHoldUpAnother() throws {
    let gate = DispatchSemaphore(value: 0)
    connections = Connections(service: service) { _, peer, reply in
      if peer.uid == 501 { gate.wait() }
      reply(Data([1]))
    }
    let mine = expectation(description: "answered"), other = expectation(description: "answered another user")
    let message = try Wire.encode(list)
    for (peer, done) in [(alice, mine), (bob, other)] {
      XCTAssertTrue(connections.admit(peer, close: {}))
      connections.handle(message, from: peer) {
        XCTAssertEqual($0, Data([1]))
        done.fulfill()
      }
    }
    wait(for: [other], timeout: 60)
    gate.signal()
    wait(for: [mine], timeout: 60)
  }

  func testTheConnectionUsedLeastMakesRoom() throws {
    var closed: [Int] = []
    let peers = (0..<Connections.maximum).map { _ in Peer(uid: 501, connection: UUID()) }
    for (index, peer) in peers.enumerated() {
      now += 1
      XCTAssertTrue(connections.admit(peer) { closed.append(index) })
    }
    now += 1
    connections.handle(try Wire.encode(ClientMessage.status), from: peers[0]) { _ in }
    XCTAssertTrue(connections.admit(Peer(uid: 501, connection: UUID())) { closed.append(-1) })
    XCTAssertEqual(closed, [1])
    XCTAssertEqual(connections.count(uid: 501), Connections.maximum)
    // Others have their own number.
    XCTAssertTrue(connections.admit(bob, close: {}))
    connections.closed(bob)
    XCTAssertEqual(connections.count(uid: 502), 0)
    // Nobody waits for the list of a closed connection any more.
    let done = expectation(description: "answered")
    connections.handle(try Wire.encode(list), from: peers[1]) {
      XCTAssertEqual($0, Data())
      done.fulfill()
    }
    wait(for: [done], timeout: 5)
    connections.closeAll()
    XCTAssertEqual(closed.count, Connections.maximum + 1)
  }
}
