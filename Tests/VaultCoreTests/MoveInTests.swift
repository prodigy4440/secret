import Foundation
import XCTest

@testable import VaultCore
import VaultTesting

/// The approval for moving credentials from the login Keychain into the vault.
final class MoveInTests: ServiceTestCase {
  override var sealing: Bool { true }

  private let two = ServiceRequest.moveIn(names: ["app/key", "app/new"], limits: [.strictest, .strictest])

  /// What the client does to compare a copy that an interrupted move left.
  private func compare(_ value: String, from peer: Peer? = nil) throws -> ServiceMessage {
    let reply = try send(.request(.reopen(name: "app/key")), from: peer)
    guard case .lock(let lock, _) = reply else { return reply }
    return try send(.request(.verify(name: "app/key", value: value, key: keys.open(lock))), from: peer)
  }

  func testThePromptSaysHowMany() throws {
    XCTAssertEqual(
      try challenge(.moveIn(names: ["app/key"], limits: [.strictest])).text,
      "move app/key from the login Keychain into the vault")
    _ = try send(.cancel)
    XCTAssertEqual(
      try challenge(two).text,
      "move 2 credentials from the login Keychain into the vault: app/key, app/new")
    _ = try send(.cancel)
    let many = (10..<74).map { "some/long/name/for/a/credential/\($0)" }
    XCTAssertEqual(
      try challenge(.moveIn(names: many, limits: many.map { _ in .strictest })).text,
      "move 64 credentials from the login Keychain into the vault")
    assertFailed(
      try send(
        .request(.moveIn(names: many + ["more"], limits: (0..<65).map { _ in .strictest })),
        from: Peer(uid: 501, connection: UUID())), "64")
  }

  func testThePromptSaysHowTheyWillOpen() throws {
    let session = Limits(mode: .session, minutes: 15)
    let open = Limits(mode: .open)
    XCTAssertEqual(try approve(.setDefault(open)), .done)
    func text(_ names: [String], _ limits: [Limits]) throws -> String {
      // Many refusals within a minute pause every prompt.
      defer {
        _ = try? send(.cancel)
        now += 60
      }
      return try challenge(.moveIn(names: names, limits: limits)).text
    }
    let start = "from the login Keychain into the vault, where"
    XCTAssertEqual(try text(["a"], [open]), "move a \(start) it will open without asking")
    XCTAssertEqual(
      try text(["a"], [session]), "move a \(start) it will ask once in each terminal for up to 15 minutes")
    XCTAssertEqual(
      try text(["a", "b", "c", "d"], [open, session, open, .strictest]),
      "move 4 credentials \(start) 2 of them will open without asking and 1 of them will ask once in each "
        + "terminal for up to 15 minutes: a, b, c, d")
    // The service decides, not the client.
    XCTAssertEqual(try text(["app/prod/a"], [open]), "move app/prod/a from the login Keychain into the vault")
    let long = (10..<74).map { "some/long/name/\($0)" }
    XCTAssertTrue(try text(long, long.map { _ in open }).hasSuffix("64 of them will open without asking"))
    XCTAssertEqual(try send(.request(.setDefault(session))), .done)
    XCTAssertEqual(
      try text(["a"], [open]), "move a \(start) it will ask once in each terminal for up to 15 minutes")
    for limits in [[], [open, open], [Limits(mode: .session)], [Limits(mode: .open, minutes: 5)]] {
      assertFailed(try send(.request(.moveIn(names: ["a"], limits: limits))))
    }
  }

  func testNothingIsAddedWithMoreThanWasApproved() throws {
    let open = Limits(mode: .open)
    XCTAssertEqual(try approve(.setDefault(open)), .done)
    XCTAssertEqual(try approve(.moveIn(names: ["a", "b"], limits: [.strictest, open])), .done)
    // The next group does not end what was said about this one.
    XCTAssertEqual(try approve(.moveIn(names: ["c"], limits: [open])), .done)
    for (name, limits) in [("a", open), ("b", open), ("c", nil)] {
      let new = ServiceRequest.add(
        name: name, value: "v", description: "", rule: "touch", limits: limits)
      XCTAssertEqual(try send(.request(new)), .done)
    }
    XCTAssertEqual(
      try ["a", "b", "c"].map { try vault.entry($0, uid: 501).limits.mode }, [.ask, .open, .open])
  }

  func testACopyThatOpensMoreFreelyIsNotEnough() throws {
    XCTAssertEqual(try approve(.setDefault(Limits(mode: .open))), .done)
    try add("app/key")
    XCTAssertEqual(try vault.entry("app/key", uid: 501).limits.mode, .open)
    XCTAssertEqual(try approve(two), .done)
    assertDenied(try compare("value-one"), "more freely")
    XCTAssertEqual(try approve(two), .done)
    XCTAssertEqual(try send(.request(.limit(name: "app/key", to: .strictest))), .done)
    XCTAssertEqual(try compare("value-one"), .done)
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
    assertFailed(try send(.request(.moveIn(names: ["app/key"], limits: [.strictest]))))
  }

  /// The first backup on a Mac with only a passphrase is made before anything is in the vault.
  func testAnEmptyVaultCanApproveABackup() throws {
    let request = ServiceRequest.export(login: 3, production: false, path: fullPath("/tmp/a"))
    XCTAssertEqual(try challenge(request).text, "Export all 3 credentials to \(fullPath("/tmp/a"))")
    _ = try send(.cancel)
    XCTAssertEqual(try approve(request), .done)
    assertFailed(try send(.request(.export(login: 0, production: false, path: fullPath("/tmp/a")))), "No ")
  }
}

final class PlainMoveInTests: ServiceTestCase {
  func testTheFilesOfTheOldVersionHaveNoSuchApproval() throws {
    assertFailed(try send(.request(.moveIn(names: ["app/key"], limits: [.strictest]))), "encrypted vault")
    assertFailed(
      try send(.request(.export(login: 3, production: false, path: fullPath("/tmp/a")))), "No isolated")
  }
}
