import Foundation
import XCTest

@testable import VaultCore
@testable import VaultMac
@testable import secret

final class AgentTests: XCTestCase {
  private func sandbox(_ test: (Agents) throws -> Void) throws {
    let fm = FileManager.default
    let home = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let agents = Agents(home: home, path: home.path)
    try fm.createDirectory(at: agents.source, withIntermediateDirectories: true)
    defer { try? fm.removeItem(at: home) }
    try Data("guide".utf8).write(to: agents.source.appendingPathComponent("SKILL.md"))
    try test(agents)
  }

  func testDiscoveryAndInstall() throws {
    try sandbox { agents in
      try FileManager.default.createSymbolicLink(
        atPath: agents.home.path + "/omp", withDestinationPath: "/usr/bin/true")
      XCTAssertEqual(agents.status().filter(\.detected).map(\.name), ["omp"])
      try agents.run(["agents", "install"])
      try agents.install("omp")
      XCTAssertEqual(agents.status().filter { $0.skill == "present" }.map(\.name), ["omp"])
      XCTAssertEqual(agents.status().first { $0.name == "orca" }?.skill, "hosted")
    }
  }

  func testInvalidSelectionMakesNoChanges() throws {
    try sandbox { agents in
      XCTAssertThrowsError(try agents.run(["agents", "install", "codex", "../bad"]))
      XCTAssertThrowsError(try agents.install("orca"))
      XCTAssertFalse(agents.status().contains { $0.skill == "present" })
    }
  }

  func testExistingSkillPreserved() throws {
    try sandbox { agents in
      let target = try agents.destination("claude")
      try FileManager.default.createDirectory(at: target, withIntermediateDirectories: true)
      let guide = target.appendingPathComponent("SKILL.md")
      try Data("custom".utf8).write(to: guide)
      XCTAssertThrowsError(try agents.install("claude"))
      XCTAssertEqual(try String(contentsOf: guide, encoding: .utf8), "custom")
    }
  }

  func testBrokenLinkPreserved() throws {
    try sandbox { agents in
      let target = try agents.destination("codex")
      let fm = FileManager.default
      try fm.createDirectory(
        at: target.deletingLastPathComponent(), withIntermediateDirectories: true)
      try fm.createSymbolicLink(atPath: target.path, withDestinationPath: "absent")
      XCTAssertEqual(agents.status().first { $0.name == "codex" }?.skill, "conflict")
      XCTAssertThrowsError(try agents.install("codex"))
      XCTAssertEqual(try fm.destinationOfSymbolicLink(atPath: target.path), "absent")
    }
  }
}
