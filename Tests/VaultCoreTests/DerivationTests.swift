import Foundation
import XCTest

@testable import VaultCore

final class DerivationTests: XCTestCase {
  private func hex(_ key: Data) -> String { key.map { String(format: "%02x", $0) }.joined() }

  /// From RFC 7914, section 11, cut to the 32 bytes that backups use.
  func testPublishedValues() throws {
    for (password, salt, rounds, expected) in [
      ("passwd", "salt", 1, "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"),
      ("Password", "NaCl", 80000, "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56"),
    ] {
      let (password, salt) = (Array(password.utf8), Data(salt.utf8))
      XCTAssertEqual(hex(Derivation.portable(password, salt: salt, rounds: rounds)), expected)
      XCTAssertEqual(hex(try Derivation.key(password, salt: salt, rounds: rounds)), expected)
    }
  }

  func testClearingOverwritesEveryByte() {
    var password = Array("made-up password".utf8)
    let count = password.count
    Derivation.clear(&password)
    XCTAssertEqual(password, Array(repeating: 0, count: count))
  }

  func testBothVersionsAgree() throws {
    for length in [0, 1, 12, 63, 64, 65, 1024] {
      let password = (0..<length).map { UInt8($0 % 251) }
      let salt = Data((0..<16).map { UInt8($0 * 7) })
      XCTAssertEqual(
        Derivation.portable(password, salt: salt, rounds: 50),
        try Derivation.key(password, salt: salt, rounds: 50), "\(length)")
    }
  }
}
