import Foundation
import VaultCore
import VaultTesting
import XCTest

@testable import VaultMac

/// The client's side on a Mac without a security chip.
final class NoChipLinkTests: XCTestCase {
  private let right = Data("a made-up passphrase".utf8)
  private var root: URL!
  private var service: Service!
  private var host: ServiceHost!

  override func setUpWithError() throws {
    root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let computer = PretendComputer()
    computer.hasChip = false
    computer.present = [getuid()]
    service = Service(vault: try Vault(root: root, sealing: true), computer: computer)
    host = ServiceHost(service: service, listener: .anonymous(), requirement: nil)
    host.start()
    let setup = client()
    guard case .proposed(let code) = try setup.send(.request(.propose(.create(right)))) else {
      return XCTFail("Not proposed")
    }
    let reply = service.handle(
      try Wire.encode(ClientMessage.confirm(uid: getuid(), code: code)),
      from: Peer(uid: 0, connection: UUID()))
    XCTAssertEqual(try Wire.decode(ServiceMessage.self, from: reply), .done)
  }
  override func tearDown() {
    host.stop()
    try? FileManager.default.removeItem(at: root)
  }

  private func client() -> ServiceClient {
    ServiceClient(
      connection: NSXPCConnection(listenerEndpoint: host.listener.endpoint), requirement: nil)
  }

  private let list = ClientMessage.request(.list(after: ""))
  private func isRefused(_ reply: ServiceMessage) -> Bool {
    if case .entries = reply { return false }
    return true
  }

  func testEveryCommandFirstAsksForThePassphrase() throws {
    let client = client()
    var notes: [String?] = []
    client.askPassphrase = { note in
      notes.append(note)
      return note == nil ? Data("a wrong passphrase".utf8) : self.right
    }
    XCTAssertFalse(isRefused(try client.send(list)))
    XCTAssertEqual(notes, [nil, "That was not the right passphrase."])
    XCTAssertFalse(isRefused(try client.send(list)))
    XCTAssertEqual(notes.count, 2, "once is enough")
  }

  /// One command asks the service several things.
  func testCancellingCountsForTheRestOfTheCommand() throws {
    let client = client()
    var windows = 0
    client.askPassphrase = { _ in
      windows += 1
      throw Denied("Authentication failed")
    }
    for _ in 0..<3 { XCTAssertThrowsError(try client.send(list)) { XCTAssertTrue($0 is Denied) } }
    XCTAssertEqual(windows, 1)
    // A server for agents keeps its connection, so it may ask again later.
    client.clock = { Service.clock() + 11 }
    XCTAssertThrowsError(try client.send(list))
    XCTAssertEqual(windows, 2)
  }

  func testNoWindowDuringAWait() throws {
    let client = client()
    var windows = 0
    client.askPassphrase = { _ in
      windows += 1
      return Data("a wrong passphrase".utf8)
    }
    for _ in 0..<3 { XCTAssertTrue(isRefused((try? client.send(list)) ?? .done)) }
    XCTAssertEqual(windows, 3, "in one command, until there is a wait")
    let other = self.client()
    other.askPassphrase = client.askPassphrase
    XCTAssertTrue(isRefused(try other.send(list)))
    XCTAssertEqual(windows, 3)
  }

  /// A program could start one command after the other.
  func testClosingItIsCountedForEveryCommand() throws {
    var windows = 0
    for _ in 0..<5 {
      let client = client()
      client.askPassphrase = { _ in
        windows += 1
        throw Denied("Authentication failed")
      }
      _ = try? client.send(list)
    }
    XCTAssertEqual(windows, 3)
  }

  func testWithoutADesktopNothingWasRefused() throws {
    for _ in 0..<5 {
      let client = client()
      client.askPassphrase = { _ in throw Denied(PassphraseWindow.noDesktop) }
      XCTAssertThrowsError(try client.send(list)) {
        XCTAssertEqual(($0 as? Denied)?.description, PassphraseWindow.noDesktop)
      }
    }
  }

  func testTabCompletionNeverOpensAWindow() throws {
    let client = client()
    client.asks = false
    client.askPassphrase = { _ in
      XCTFail("Asked")
      return self.right
    }
    XCTAssertThrowsError(try client.send(list))
  }

  func testTheClientOpensNothingItself() throws {
    XCTAssertEqual(try EnclaveKeys.unlock(Data(count: 65), handle: Data()), Data())
  }
}
