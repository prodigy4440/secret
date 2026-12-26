import XCTest

@testable import VaultCore

final class WordsTests: XCTestCase {
  func testOnlyAMacHasItsWords() {
    let words = [Words.computer, Words.approving, Words.asksFirst, Words.olderVersion, Words.check]
    #if os(macOS)
      XCTAssertEqual(
        words,
        ["Mac", "Touch ID", "Touch ID", "v0.7.0", "check that Touch ID works with isolated credentials"])
    #else
      for only in ["Mac", "Touch ID", "Keychain", "v0.7.0"] {
        XCTAssertFalse(words.contains { $0.contains(only) }, only)
      }
    #endif
    #if os(Windows)
      XCTAssertFalse(Words.enroll.contains("sudo"))
    #endif
  }

  func testAgentLabelMarksWhetherVerified() {
    #if os(macOS)
      XCTAssertEqual(Words.agent(.codex), "codex (verified)")
    #else
      XCTAssertEqual(Words.agent(.codex), "codex (unverified)")
    #endif
  }
}
