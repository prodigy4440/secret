import XCTest

@testable import VaultCore

final class WordsTests: XCTestCase {
  func testOnlyAMacHasItsWords() {
    let words = [Words.computer, Words.approving, Words.asksFirst, Words.olderVersion]
    #if os(macOS)
      XCTAssertEqual(words, ["Mac", "Touch ID", "Touch ID", "v0.7.0"])
    #else
      for only in ["Mac", "Touch ID", "Keychain", "v0.7.0"] {
        XCTAssertFalse(words.contains { $0.contains(only) }, only)
      }
    #endif
  }
}
