import Foundation
import XCTest

@testable import VaultCore
@testable import VaultMac
@testable import secret

final class ProjectTests: XCTestCase {
  func testFuzzyOrder() {
    let names = ["go/home", "work/gh", "GH", "gh/token", "other"]
    XCTAssertEqual(fuzzyMatches(names, query: "gh"), ["GH", "gh/token", "work/gh", "go/home"])
    XCTAssertEqual(fuzzyMatches(names, query: ""), names.sorted())
    XCTAssertEqual(fuzzyMatches(names, query: "hg"), [])
    XCTAssertEqual(fuzzyMatches(["github/token"], query: "GhTk"), ["github/token"])
  }

  func testInitDoesNotOverwrite() throws {
    let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: file) }
    try initProject(["dev", "--env", "KEY=project/dev/key"], at: file)
    XCTAssertThrowsError(try initProject([], at: file))
    let parsed = try mappings(["dev"]) { try String(contentsOf: file, encoding: .utf8) }
    XCTAssertEqual(parsed, ["KEY": "project/dev/key"])
  }

  func testInitRejectsInvalidInput() {
    let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    for args in [["dev]\n[other"], ["dev", "--env"], ["dev", "--env", "KEY=../bad"]] {
      XCTAssertThrowsError(try initProject(args, at: file))
      XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
    }
  }
}
