import Foundation
import XCTest

@testable import VaultCore
@testable import VaultLinux

/// Which program `secret run` is about to start.
final class ProgramCheckTests: XCTestCase {
  private var folder: URL!

  override func setUpWithError() throws {
    // The name of the temporary folder itself can lead through a link.
    let made = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: made, withIntermediateDirectories: true)
    folder = made.resolvingSymlinksInPath()
  }
  override func tearDown() { try? FileManager.default.removeItem(at: folder) }

  private func real(_ path: String) throws -> String {
    let found = try XCTUnwrap(realpath(path, nil))
    defer { free(found) }
    return String(cString: found)
  }
  private func copy(_ name: String, of path: String = "/bin/ls") throws -> String {
    let file = folder.appendingPathComponent(name).path
    try FileManager.default.copyItem(atPath: real(path), toPath: file)
    return file
  }
  private func link(_ name: String, to path: String) throws -> String {
    let file = folder.appendingPathComponent(name).path
    try? FileManager.default.removeItem(atPath: file)
    try FileManager.default.createSymbolicLink(atPath: file, withDestinationPath: path)
    return file
  }
  private func identity(_ command: String, search: String = "") throws -> String {
    try ProgramCheck(command, search: search).program.identity
  }

  func testAProgramOfTheSystemStaysAllowedAfterUpdates() throws {
    let program = try ProgramCheck("/bin/ls").program
    XCTAssertEqual(program.path, "/bin/ls")
    XCTAssertEqual(program.identity, "root ls \(try real("/bin/ls"))")
    XCTAssertTrue(program.survivesUpdates)
    XCTAssertEqual(try identity("ls", search: "/does-not-exist:/usr/bin"), program.identity)
    XCTAssertNoThrow(try program.check())
  }

  func testAProgramOfTheUserIsAllowedOnlyAsItIs() throws {
    let path = try copy("tool")
    let check = try ProgramCheck(path)
    let hash = check.program.identity.split(separator: " ")
    XCTAssertEqual(hash[0], "sha256")
    XCTAssertEqual(hash[1].count, 64)
    XCTAssertEqual(hash.dropFirst(2).joined(separator: " "), "tool \(path)")
    XCTAssertFalse(check.program.survivesUpdates)
    XCTAssertNoThrow(try check.repeatCheck())
    // The same content elsewhere is another program, because it could load other files there.
    XCTAssertNotEqual(try identity(try copy("other")), check.program.identity)
    let file = try XCTUnwrap(FileHandle(forWritingAtPath: path))
    try file.seekToEnd()
    try file.write(contentsOf: Data([0]))
    try file.close()
    XCTAssertThrowsError(try check.repeatCheck()) { XCTAssertTrue($0 is Denied, "\($0)") }
    try FileManager.default.removeItem(atPath: path)
    XCTAssertThrowsError(try check.repeatCheck())
  }

  /// What a name leads to counts, and also the name, because one file can be several programs.
  func testLinks() throws {
    let path = try link("tool", to: "/bin/ls")
    let check = try ProgramCheck(path)
    XCTAssertEqual(check.program.path, path)
    XCTAssertEqual(check.program.identity, "root tool \(try real("/bin/ls"))")
    XCTAssertNotEqual(try identity(link("sh", to: "/bin/ls")), check.program.identity)
    _ = try link("tool", to: "/bin/cat")
    XCTAssertThrowsError(try check.repeatCheck())
  }

  func testWhatRunsOthersIsKnownByEachOfItsNames() throws {
    XCTAssertTrue(try ProgramCheck(link("tool", to: "/bin/sh")).program.runsOthers)
    XCTAssertTrue(try ProgramCheck(copy("env", of: "/bin/ls")).program.runsOthers)
    XCTAssertFalse(try ProgramCheck(copy("other")).program.runsOthers)
    for name in ["busybox", "ld-linux-x86-64.so.2", "setsid", "systemd-run"] {
      XCTAssertTrue(Program(path: "/usr/bin/\(name)", identity: "root x /x").runsOthers, name)
    }
    XCTAssertTrue(Program(path: "/a", identity: "root a /usr/bin/python3.12").runsOthers)
    XCTAssertTrue(
      Program(path: "/a", identity: "sha256 \(String(repeating: "0", count: 64)) a /b/node").runsOthers)
  }

  func testWhatCannotBeChecked() throws {
    let script = folder.appendingPathComponent("script").path
    try "#!/bin/sh\n".write(toFile: script, atomically: true, encoding: .utf8)
    XCTAssertThrowsError(try ProgramCheck(script), "not executable")
    chmod(script, 0o755)
    XCTAssertThrowsError(try ProgramCheck(script)) {
      XCTAssertTrue("\($0)".contains("is a script"), "\($0)")
    }
    for command in ["", "does-not-exist", "/usr/bin", "/dev/null"] {
      XCTAssertThrowsError(try ProgramCheck(command, search: "/usr/bin"), command)
    }
    let unreadable = try copy("unreadable")
    chmod(unreadable, 0o111)
    if getuid() != 0 { XCTAssertThrowsError(try ProgramCheck(unreadable)) }
  }

  /// A line break or an invisible letter in a name could change what a prompt seems to say.
  func testAnUnusualNameIsWrittenInPlainLetters() throws {
    let program = try ProgramCheck(copy("a b\u{202E}c")).program
    XCTAssertTrue(program.identity.contains(" a+20b+202Ec /"), program.identity)
    XCTAssertThrowsError(try program.check(), "the service refuses its path")
  }
}
