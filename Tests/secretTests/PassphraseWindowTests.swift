import AppKit
import XCTest

@testable import VaultMac
import VaultCore

/// What the passphrase window accepts. Nothing here is shown.
@MainActor
final class PassphraseWindowTests: XCTestCase {
  private func key(_ code: CGKeyCode, _ text: String, from process: Int64 = 0) throws -> NSEvent {
    let event = try XCTUnwrap(CGEvent(keyboardEventSource: nil, virtualKey: code, keyDown: true))
    event.keyboardSetUnicodeString(stringLength: text.utf16.count, unicodeString: Array(text.utf16))
    event.setIntegerValueField(.eventSourceUnixProcessID, value: process)
    return try XCTUnwrap(NSEvent(cgEvent: event))
  }
  private func type(_ text: String, _ input: PassphraseInput) throws {
    for letter in text { XCTAssertEqual(input.handle(try key(7, String(letter))), .waiting) }
  }

  func testTypingIsAccepted() throws {
    let input = PassphraseInput(isNew: false, text: "show app/key", note: nil)
    try type("a made-up passphrase", input)
    XCTAssertEqual(input.handle(try key(36, "\r")), .done)
    XCTAssertEqual(try input.passphrase(), Data("a made-up passphrase".utf8))
  }

  func testKeysOfOtherProgramsAreIgnored() throws {
    let input = PassphraseInput(isNew: false, text: "show app/key", note: nil)
    try type("a made-up ", input)
    XCTAssertEqual(input.handle(try key(7, "x", from: 4242)), .waiting)
    XCTAssertEqual(input.handle(try key(36, "\r", from: 4242)), .waiting)
    XCTAssertEqual(input.handle(try key(53, "\u{1b}", from: 4242)), .waiting)
    try type("passphrase", input)
    XCTAssertEqual(try input.passphrase(), Data("a made-up passphrase".utf8))
  }

  func testTextThatWasNotTypedIsRefused() throws {
    let input = PassphraseInput(isNew: false, text: "show app/key", note: nil)
    try type("a made-up", input)
    input.fields[0].stringValue = "another passphrase"
    XCTAssertEqual(input.handle(try key(7, "x")), .changed)
    XCTAssertThrowsError(try input.passphrase())
    // Also without any typing, as with a click on the button.
    let other = PassphraseInput(isNew: false, text: "show app/key", note: nil)
    other.fields[0].stringValue = "another passphrase"
    XCTAssertThrowsError(try other.passphrase())
  }

  func testEscapeCancels() throws {
    let input = PassphraseInput(isNew: false, text: "show app/key", note: nil)
    XCTAssertEqual(input.handle(try key(53, "\u{1b}")), .cancelled)
  }

  func testANewOneIsTypedTwice() throws {
    let input = PassphraseInput(isNew: true, text: "", note: nil)
    XCTAssertEqual(input.fields.count, 2)
    try type("a made-up passphrase", input)
    XCTAssertThrowsError(try input.passphrase())
    XCTAssertEqual(input.handle(try key(48, "\t")), .waiting)
    try type("a made-up passphrase", input)
    XCTAssertEqual(try input.passphrase(), Data("a made-up passphrase".utf8))
    let short = PassphraseInput(isNew: true, text: "", note: nil)
    try type("short", short)
    XCTAssertEqual(short.handle(try key(48, "\t")), .waiting)
    try type("short", short)
    XCTAssertThrowsError(try short.passphrase())
  }

  func testTheWholePromptIsShown() {
    let text = "read " + (0..<64).map { "app/name-\($0)" }.joined(separator: ", ")
    for text in [text, "show app/key"] {
      let input = PassphraseInput(isNew: false, text: text, note: "That was not the right passphrase.")
      XCTAssertTrue(input.shownText.contains(text))
      XCTAssertTrue(input.shownText.contains("not the right passphrase"))
      XCTAssertEqual(input.alert.window.sharingType, .none)
      XCTAssertLessThan(input.alert.window.frame.height, 700)
    }
  }

  /// Other programs may read what a window tells VoiceOver.
  func testTheSuggestionIsNotReadable() throws {
    let input = PassphraseInput(isNew: true, text: "", note: nil)
    var found: [String] = []
    var shown: [String] = []
    func views(_ view: NSView) {
      if let field = view as? NSTextField { shown.append(field.stringValue) }
      view.subviews.forEach(views)
    }
    func walk(_ element: Any, _ depth: Int = 0) {
      guard depth < 30, let element = element as? NSAccessibilityProtocol else { return }
      if element.isAccessibilityElement() {
        found += [element.accessibilityValue() as? String, element.accessibilityLabel()].compactMap { $0 }
      }
      element.accessibilityChildren()?.forEach { walk($0, depth + 1) }
    }
    let content = try XCTUnwrap(input.alert.window.contentView)
    func button(_ view: NSView) -> NSButton? {
      (view as? NSButton).flatMap { $0.title == "Suggest one" ? $0 : nil }
        ?? view.subviews.lazy.compactMap(button).first
    }
    try XCTUnwrap(button(content)).performClick(nil)
    views(content)
    let suggestion = try XCTUnwrap(shown.first { $0.filter { $0 == "-" }.count >= 3 })
    walk(input.alert.window)
    XCTAssertTrue(found.contains { $0.contains("in a window like this one") }, "control")
    XCTAssertFalse(found.contains { $0.contains(suggestion) })
  }
}
