import Foundation
import XCTest

@testable import VaultCore
@testable import VaultLinux

/// With a stand-in for fprintd's tool. Integration/linux-approval/test.sh uses the real one.
final class FingerprintReaderTests: XCTestCase {
  private var folder: URL!

  override func setUpWithError() throws {
    folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
  }
  override func tearDownWithError() throws { try FileManager.default.removeItem(at: folder) }

  private func tool(_ name: String, _ script: String) throws -> SystemTool {
    let file = folder.appendingPathComponent(name)
    try "#!/bin/sh\n\(script)\n".write(to: file, atomically: true, encoding: .utf8)
    chmod(file.path, 0o755)
    return SystemTool(unchecked: file.path)
  }
  private func ask(
    _ verify: String, name: String = "echo alice", uid: UserID = 1000,
    isAtComputer: @escaping @Sendable (UserID) -> Bool = { _ in true },
    isWanted: @escaping @Sendable () -> Bool = { true }
  ) async throws -> Bool {
    let reader = FingerprintReader(
      verify: try tool("verify", verify), names: try tool("id", name), isAtComputer: isAtComputer)
    return try await reader.recognises(uid, isWanted: isWanted)
  }
  private func assertFails(_ text: String, line: UInt = #line, _ work: () async throws -> Bool) async {
    do {
      let answer = try await work()
      XCTFail("\(answer)", line: line)
    } catch { XCTAssertTrue("\(error)".contains(text), "\(error)", line: line) }
  }

  func testOnlyAClearMatchCounts() async throws {
    let match = "echo 'Verify started!'; echo 'Verify result: verify-match (done)'"
    let arguments = "[ \"$*\" = '-f any -- alice' ] || exit 9; "
    var answer = try await ask(arguments + match)
    XCTAssertTrue(answer)
    answer = try await ask("echo 'Verify result: verify-no-match (done)'; exit 1")
    XCTAssertFalse(answer)
    for wrong in [
      "exit 0", "echo 'Verify result: verify-match (done)'; exit 1",
      "echo 'Verify result: verify-match (done)'; echo more",
      "echo 'Verify result: verify-retry-scan (not done)'", "echo 'verify-match'",
      "echo 'Verify result: verify-disconnected (done)'; exit 1",
    ] {
      await assertFails("could not be used") { try await self.ask(wrong) }
    }
    await assertFails("no finger on this computer") {
      try await self.ask(
        "echo 'failed to claim device: net.reactivated.Fprint.Error.NoEnrolledPrints'; exit 1")
    }
  }

  func testOnlyForSomebodyAtTheComputer() async throws {
    let match = "echo 'Verify result: verify-match (done)'"
    let used = folder.appendingPathComponent("used").path
    await assertFails("only at the computer") {
      try await self.ask("touch '\(used)'; " + match, isAtComputer: { $0 != 1000 })
    }
    XCTAssertFalse(FileManager.default.fileExists(atPath: used))
    // The screen is locked while the reader waits.
    await assertFails("only at the computer") {
      try await self.ask(
        "touch '\(used)'; " + match, isAtComputer: { _ in !FileManager.default.fileExists(atPath: used) })
    }
  }

  func testItStopsWhenNobodyWantsItAnyMore() async throws {
    let start = Date()
    await assertFails("ended") {
      try await self.ask("exec sleep 30", isWanted: { Date() < start + 0.3 })
    }
    XCTAssertLessThan(Date().timeIntervalSince(start), 5)
  }

  func testNamesThatFprintdCouldMisunderstand() async throws {
    for name in ["true", "echo", "echo -- -x", "printf 'a\\033[2Jb'", "printf 'a\\nb'", "echo alice; exit 1"]
    {
      await assertFails("has no name") {
        try await self.ask("echo 'Verify result: verify-match (done)'", name: name)
      }
    }
    await assertFails("has no name") {
      try await self.ask("echo 'Verify result: verify-match (done)'", uid: 0)
    }
  }
}
