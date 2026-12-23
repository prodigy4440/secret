import Foundation
import XCTest

@testable import VaultCore
import VaultTesting

/// The approval for moving credentials from the login Keychain into the vault.
final class MoveInTests: ServiceTestCase {
  override var sealing: Bool { true }

  private let two = ServiceRequest.moveIn(names: ["app/key", "app/new"])

  /// What the client does to compare a copy that an interrupted move left.
  private func compare(_ value: String, from peer: Peer? = nil) throws -> ServiceMessage {
    let reply = try send(.request(.reopen(name: "app/key")), from: peer)
    guard case .lock(let lock, _) = reply else { return reply }
    return try send(.request(.verify(name: "app/key", value: value, key: keys.open(lock))), from: peer)
  }

  func testThePromptSaysHowMany() throws {
    XCTAssertEqual(
      try challenge(.moveIn(names: ["app/key"])).text, "move app/key from the login Keychain into the vault")
    _ = try send(.cancel)
    XCTAssertEqual(
      try challenge(two).text,
      "move 2 credentials from the login Keychain into the vault: app/key, app/new")
    _ = try send(.cancel)
    let many = (10..<74).map { "some/long/name/for/a/credential/\($0)" }
    XCTAssertEqual(
      try challenge(.moveIn(names: many)).text, "move 64 credentials from the login Keychain into the vault")
    assertFailed(
      try send(.request(.moveIn(names: many + ["more"])), from: Peer(uid: 501, connection: UUID())), "64")
  }

  func testItChangesNothingByItself() throws {
    XCTAssertEqual(try approve(two), .done)
    XCTAssertEqual(try names(), [])
    let history = String(decoding: try vault.history(uid: alice.uid), as: UTF8.self)
    for name in ["app/key", "app/new"] { XCTAssertTrue(history.contains("move-in \(name) success"), history) }
  }

  func testItComparesALeftoverCopyOnce() throws {
    try add("app/key")
    let later = Peer(uid: 501, connection: UUID())
    service.disconnected(alice)
    assertDenied(try compare("value-one"))
    for value in ["value-one", "value-two"] {
      XCTAssertEqual(try approve(two), .done)
      assertDenied(try compare("value-one", from: later))
      let reply = try compare(value)
      if value == "value-one" { XCTAssertEqual(reply, .done) } else { assertFailed(reply, "differ") }
      // Whatever the answer was, or a program could try many values.
      assertDenied(try compare("value-one"))
    }
    XCTAssertEqual(try approve(two), .done)
    XCTAssertEqual(try approve(.rotate(name: "app/key", value: "value-two")), .done)
    assertDenied(try compare("value-two"), "changed")
    XCTAssertEqual(try approve(two), .done)
    service.disconnected(alice)
    assertDenied(try compare("value-two"))
  }

  func testItNeverTouchesACodeOrADamagedCopy() throws {
    let code =
      "otpauth://totp/secret?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=30"
    try add("app/new", code, rule: "otp")
    assertDenied(try send(.request(two)), "authenticator code")
    try add("app/key")
    try Data("damaged".utf8).save(to: entryFile("app/key"))
    assertFailed(try send(.request(.moveIn(names: ["app/key"]))))
  }

  /// The first backup on a Mac with only a passphrase is made before anything is in the vault.
  func testAnEmptyVaultCanApproveABackup() throws {
    let request = ServiceRequest.export(login: 3, production: false, path: "/tmp/a")
    XCTAssertEqual(try challenge(request).text, "Export all 3 credentials to /tmp/a")
    _ = try send(.cancel)
    XCTAssertEqual(try approve(request), .done)
    assertFailed(try send(.request(.export(login: 0, production: false, path: "/tmp/a"))), "No ")
  }
}

final class PlainMoveInTests: ServiceTestCase {
  func testTheFilesOfTheOldVersionHaveNoSuchApproval() throws {
    assertFailed(try send(.request(.moveIn(names: ["app/key"]))), "encrypted vault")
    assertFailed(try send(.request(.export(login: 3, production: false, path: "/tmp/a"))), "No isolated")
  }
}
