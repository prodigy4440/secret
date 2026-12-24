import Foundation
import XCTest

@testable import VaultUnix

/// On Linux, `secret` clears its own variables, and the command still gets the caller's.
final class LaunchTests: XCTestCase {
  private func line(_ bytes: [UInt8]) -> [CChar] { bytes.map(CChar.init(bitPattern:)) + [0] }
  private func text(_ value: [CChar]?) -> String? { value.map { String(cString: $0) } }

  override func tearDown() { Launch.given = nil }

  func testWithoutThem() throws {
    XCTAssertEqual(text(Launch.value(of: "PATH")), ProcessInfo.processInfo.environment["PATH"])
    XCTAssertNil(Launch.value(of: "SECRET_TEST_MISSING"))
    XCTAssertTrue(Launch.variables.contains("PATH"))
  }

  func testWithThem() throws {
    let odd = line(Array("ODD=".utf8) + [0xFF, 0x3D, 0x41])
    Launch.given = [line(Array("A=1".utf8)), odd, line(Array("AB=2".utf8)), line(Array("A=3".utf8))]
    XCTAssertEqual(text(Launch.value(of: "A")), "1", "the first one, as for the C library")
    XCTAssertEqual(Launch.value(of: "ODD"), line([0xFF, 0x3D, 0x41]), "a value need not be text")
    XCTAssertNil(Launch.value(of: "PATH"))
    XCTAssertEqual(Launch.variables, ["A", "ODD", "AB", "A"])
    try Launch.set("A", to: "new")
    XCTAssertEqual(Launch.given, [odd, line(Array("AB=2".utf8)), line(Array("A=new".utf8))])
    XCTAssertNil(getenv("A"), "this program itself does not get it")
  }
}
