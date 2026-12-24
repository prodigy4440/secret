import Foundation
import VaultCore
import XCTest

@testable import VaultLinux

/// With a stand-in for the tools of the desktop.
final class ClipboardTests: XCTestCase {
  private var folder: URL!
  private var output: URL { folder.appendingPathComponent("output") }

  override func setUpWithError() throws {
    folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
  }
  override func tearDown() { try? FileManager.default.removeItem(at: folder) }

  /// It saves what it was given, and then does `rest`.
  private func clipboard(_ rest: String, _ environment: [String: String] = [:]) throws -> Clipboard {
    let file = folder.appendingPathComponent("tool")
    try "#!/bin/sh\n{ cat; echo \" $* $DISPLAY\"; } > '\(output.path)'\n\(rest)\n".write(
      to: file, atomically: true, encoding: .utf8)
    chmod(file.path, 0o755)
    return Clipboard(
      tool: SystemTool(unchecked: file.path), arguments: ["--stay"], environment: environment)
  }

  /// The program that offers the text to others ends, and then nobody has it any more.
  func testItIsClearedAfterAWhile() throws {
    let clipboard = try clipboard("echo $$ > '\(folder.path)/process'\nexec sleep 300", ["DISPLAY": ":7"])
    let began = Service.clock()
    XCTAssertNoThrow(try clipboard.offer("made-up-value", seconds: 4) { false })
    XCTAssertGreaterThan(Service.clock() - began, 3.9)
    XCTAssertLessThan(Service.clock() - began, 200)
    XCTAssertEqual(try String(contentsOf: output, encoding: .utf8), "made-up-value --stay :7\n")
    let text = try String(contentsOf: folder.appendingPathComponent("process"), encoding: .utf8)
    let process = try XCTUnwrap(Int32(text.trimmingCharacters(in: .newlines)))
    XCTAssertEqual(kill(process, 0), -1)
  }

  func testTheUserCanEndIt() throws {
    let began = Service.clock()
    XCTAssertNoThrow(try clipboard("exec sleep 300").offer("made-up-value", seconds: 300) { true })
    XCTAssertLessThan(Service.clock() - began, 200)
  }

  func testSomethingElseWasCopied() throws {
    XCTAssertNoThrow(try clipboard("exit 0").offer("made-up-value", seconds: 300) { false })
  }

  func testAProblemIsReported() throws {
    XCTAssertThrowsError(try clipboard("exit 1").offer("made-up-value", seconds: 300) { false })
  }

  func testWhichTool() {
    func found(_ variables: [String], _ tools: [String]) -> String? {
      Clipboard.choose(has: { variables.contains($0) }, tool: { tools.contains($0) ? $0 : nil })
    }
    let wayland = "/usr/bin/wl-copy", x11 = "/usr/bin/xclip"
    XCTAssertEqual(found(["WAYLAND_DISPLAY", "DISPLAY"], [wayland, x11]), wayland)
    XCTAssertEqual(found(["WAYLAND_DISPLAY", "DISPLAY"], [x11]), x11)
    XCTAssertEqual(found(["DISPLAY"], [wayland, x11]), x11)
    XCTAssertNil(found(["WAYLAND_DISPLAY"], [x11]))
    XCTAssertNil(found([], [wayland, x11]))
  }
}
