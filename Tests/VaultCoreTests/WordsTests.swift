import XCTest

@testable import VaultCore

final class WordsTests: XCTestCase {
  func testAMacKeepsItsWords() throws {
    #if os(macOS)
      XCTAssertEqual(Words.computer, "Mac")
      XCTAssertEqual(Words.approver, "Touch ID")
      XCTAssertEqual(Words.approverAtStart, "Touch ID")
      XCTAssertEqual(Words.approvalKey, "Touch ID key")
      XCTAssertEqual(Words.asksFirst, "Touch ID")
      XCTAssertEqual(Words.olderVersion, "v0.7.0")
    #else
      for word in [
        Words.computer, Words.approver, Words.approverAtStart, Words.approvalKey, Words.asksFirst,
        Words.olderVersion,
      ] {
        for only in ["Mac", "Touch ID", "Keychain", "macOS", "v0.7.0"] { XCTAssertFalse(word.contains(only)) }
      }
    #endif
  }
}
