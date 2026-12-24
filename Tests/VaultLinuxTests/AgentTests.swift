import Foundation
import VaultCore
import XCTest

@testable import VaultLinux

/// Which agent seems to ask. Only its name says so, and any program can have that.
final class AgentTests: XCTestCase {
  private typealias Ancestor = Agent.Ancestor

  private func find(_ chain: [Int32: Ancestor], from process: Int32 = 9) throws -> Client {
    try Agent.find(from: process) { chain[$0] }
  }
  private func one(_ name: String, _ arguments: [String], parent: Int32, isOwn: Bool = true) -> Ancestor {
    Ancestor(name: name, arguments: arguments, parent: parent, isOwn: isOwn)
  }

  func testTheNearestNameCounts() throws {
    let shell = one("bash", ["-bash"], parent: 1)
    XCTAssertEqual(try find([9: one("claude", ["claude"], parent: 5), 5: shell]), .claude)
    XCTAssertEqual(
      try find([9: one("MainThread", ["node", "/home/a/.npm/bin/codex", "x"], parent: 5), 5: shell]), .codex)
    XCTAssertEqual(
      try find([
        9: one("sh", ["sh", "-c", "secret mcp"], parent: 8), 8: one("omp", ["/opt/omp"], parent: 7),
        7: one("claude", ["claude"], parent: 1),
      ]), .omp)
  }

  func testNobodyKnown() {
    let shell = one("bash", ["-bash", "claude-notes"], parent: 1)
    XCTAssertThrowsError(try find([9: shell])) { XCTAssertTrue($0 is Denied, "\($0)") }
    XCTAssertThrowsError(try find([:]))
    XCTAssertThrowsError(try find([9: one("claude", ["claude"], parent: 1, isOwn: false)]), "another user")
    // A word far behind is not the name of the program.
    XCTAssertThrowsError(try find([9: one("vim", ["vim", "-p", "codex"], parent: 1)]))
    XCTAssertThrowsError(try find([9: one("x", ["x"], parent: 9)]), "a circle")
  }

  func testARealProcess() throws {
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: folder) }
    let file = folder.appendingPathComponent("codex")
    try FileManager.default.copyItem(
      at: URL(fileURLWithPath: "/bin/sleep").resolvingSymlinksInPath(), to: file)
    let process = Process()
    process.executableURL = file
    process.arguments = ["30"]
    try process.run()
    defer { process.terminate() }
    XCTAssertEqual(try Platform.agent(process.processIdentifier), .codex)
    XCTAssertEqual(Agent.look(process.processIdentifier)?.isOwn, true)
    // The first process belongs to the administrator.
    XCTAssertEqual(Agent.look(1)?.isOwn, getuid() == 0)
  }

  func testNobodyCanBeVerified() {
    XCTAssertThrowsError(try Client.codex.verifyExecutable(URL(fileURLWithPath: "/bin/ls"))) {
      XCTAssertTrue("\($0)".contains("not verified"), "\($0)")
    }
  }
}
