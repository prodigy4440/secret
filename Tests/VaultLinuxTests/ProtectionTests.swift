import Foundation
import VaultCore
import XCTest

@testable import VaultLinux

final class ProtectionTests: XCTestCase {
  /// The real setting belongs to the whole computer, so tests give another file.
  func testRefusesASystemThatLetsDebuggersIn() throws {
    let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: file) }
    XCTAssertThrowsError(try Protection.check(file), "unknown is not safe")
    for (value, isSafe) in [("0\n", true), ("2\n", true), ("1\n", false), ("", false), ("3\n", false)] {
      try Data(value.utf8).write(to: file)
      if isSafe {
        XCTAssertNoThrow(try Protection.check(file), value)
      } else {
        XCTAssertThrowsError(try Protection.check(file), value)
      }
    }
  }

  func testThisComputer() throws {
    let value = try String(contentsOf: Protection.setting, encoding: .utf8)
    if value == "1\n" { XCTAssertThrowsError(try Protection.check()) } else { try Protection.check() }
  }
}
