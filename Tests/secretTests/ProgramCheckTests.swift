import XCTest

@testable import VaultCore
@testable import VaultMac

/// What tells one program from another.
final class ProgramCheckTests: XCTestCase {
  private var folder: URL!

  override func setUpWithError() throws {
    folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
  }
  override func tearDown() { try? FileManager.default.removeItem(at: folder) }

  // MARK: Helpers

  private func path(_ name: String) -> String { folder.appendingPathComponent(name).path }
  @discardableResult
  private func build(_ name: String, _ number: Int, _ options: [String] = [], identifier: String? = nil)
    throws -> String
  {
    let source = path(name + ".c")
    try Data("int main(void) { return \(number); }".utf8).write(to: URL(fileURLWithPath: source))
    try Command.check("/usr/bin/xcrun", ["clang", source, "-o", path(name)] + options)
    if let identifier { try sign(path(name), ["--identifier", identifier]) }
    return path(name)
  }
  private func sign(_ path: String, _ options: [String] = []) throws {
    try Command.check("/usr/bin/codesign", ["--force", "--sign", "-"] + options + [path], quiet: true)
  }
  private func identity(_ path: String) throws -> String { try ProgramCheck(path).program.identity }
  private func assertRefused(_ path: String, _ text: String, line: UInt = #line) {
    XCTAssertThrowsError(try ProgramCheck(path), path, line: line) {
      XCTAssertTrue("\($0)".contains(text), "\($0)", line: line)
    }
  }

  // MARK: Identities

  func testAppleAndDevelopersKeepTheirIdentityAfterAnUpdate() throws {
    XCTAssertEqual(try identity("/bin/sh"), "identifier \"com.apple.sh\" and anchor apple")
    XCTAssertEqual(try identity("/bin/ls"), "identifier \"com.apple.ls\" and anchor apple")
    XCTAssertTrue(try ProgramCheck("/bin/ls").program.survivesUpdates)
    // A copy is the same program.
    try FileManager.default.copyItem(atPath: "/bin/ls", toPath: path("copy"))
    XCTAssertEqual(try identity(path("copy")), try identity("/bin/ls"))
  }

  func testADeveloperIsRecognised() throws {
    let known = [
      "/usr/local/bin/docker", "/usr/local/bin/node",
      "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    ]
    guard let found = known.first(where: { access($0, X_OK) == 0 }) else {
      throw XCTSkip("No program from a known developer")
    }
    let identity = try identity(found)
    XCTAssertNotNil(
      identity.wholeMatch(
        of:
          #/identifier "[^"]+" and anchor apple generic and certificate leaf\[subject.OU\] = "[A-Z0-9]{10}" and certificate leaf\[field.1.2.840.113635.100.6.1.13\] exists/#
      ), identity)
    XCTAssertFalse(identity.hasPrefix("cdhash"))
  }

  func testAProgramWithoutADeveloperIsMatchedExactly() throws {
    // Anybody can write any name into such a signature.
    let first = try identity(build("a", 1, identifier: "com.apple.ls"))
    XCTAssertNotNil(first.wholeMatch(of: #/cdhash H"[0-9a-f]{40}"/#), first)
    XCTAssertFalse(try ProgramCheck(path("a")).program.survivesUpdates)
    XCTAssertEqual(try identity(path("a")), first)
    XCTAssertNotEqual(try identity(build("a", 2, identifier: "com.apple.ls")), first)
  }

  func testItsOwnRequirementIsNotBelieved() throws {
    let program = try build("a", 1)
    try sign(program, ["-r=designated => anchor apple"])
    XCTAssertTrue(try identity(program).hasPrefix("cdhash "))
  }

  func testEveryPartOfAUniversalProgramCounts() throws {
    let both = ["-arch", "arm64", "-arch", "x86_64"]
    let first = try identity(build("a", 1, both, identifier: "a"))
    XCTAssertNotNil(first.wholeMatch(of: #/cdhash H"[0-9a-f]{40}" or cdhash H"[0-9a-f]{40}"/#), first)
    // Apple's part and somebody else's, in either order.
    for (apple, other) in [("arm64e", "x86_64"), ("x86_64", "arm64")] {
      try build("other", 1, ["-arch", other], identifier: "com.apple.ls")
      try Command.check("/usr/bin/lipo", ["/bin/ls", "-thin", apple, "-output", path("apple")])
      XCTAssertTrue(try identity(path("apple")).contains("anchor"))
      try Command.check(
        "/usr/bin/lipo", ["-create", path("apple"), path("other"), "-output", path("mixed")])
      XCTAssertFalse(try identity(path("mixed")).contains("anchor"))
    }
    // One part without a signature.
    try Command.check("/usr/bin/codesign", ["--remove-signature", path("other")])
    try Command.check(
      "/usr/bin/lipo", ["-create", path("apple"), path("other"), "-output", path("half")])
    assertRefused(path("half"), "signature")
  }

  // MARK: Refused

  func testUnsignedAndAlteredProgramsAreRefused() throws {
    let program = try build("a", 1, identifier: "a")
    try Command.check("/usr/bin/codesign", ["--remove-signature", program])
    assertRefused(program, "signature")
    try build("b", 1, identifier: "b")
    let file = try XCTUnwrap(FileHandle(forUpdatingAtPath: path("b")))
    try file.seek(toOffset: 600)
    try file.write(contentsOf: Data(repeating: 1, count: 64))
    try file.close()
    assertRefused(path("b"), "signature")
  }

  func testScriptsAreRefusedEvenIfSigned() throws {
    let script = path("script")
    try Data("#!/bin/sh\necho\n".utf8).write(to: URL(fileURLWithPath: script))
    chmod(script, 0o755)
    assertRefused(script, "script")
    try sign(script)
    assertRefused(script, "script")
  }

  func testWhatIsNoProgramIsRefused() throws {
    assertRefused(path("missing"), "find")
    assertRefused(folder.path, "find")
    try Data("x".utf8).write(to: URL(fileURLWithPath: path("text")))
    assertRefused(path("text"), "find")
    try FileManager.default.createSymbolicLink(atPath: path("loop"), withDestinationPath: path("loop"))
    assertRefused(path("loop"), "find")
    XCTAssertEqual(mkfifo(path("pipe"), 0o755), 0)
    assertRefused(path("pipe"), "find")
  }

  /// Dozens of commands share one identity there, so allowing one would allow all of them.
  func testApplesStandInsAreRefused() throws {
    for name in ["/usr/bin/git", "/usr/bin/python3", "/usr/bin/java", "/usr/bin/jar"] {
      assertRefused(name, "starts another program")
    }
  }

  // MARK: Finding and starting

  func testACommandIsFoundAsTheShellWould() throws {
    let tool = try build("tool", 1)
    XCTAssertEqual(try ProgramCheck("tool", search: "/nowhere::\(folder.path)").program.path, tool)
    XCTAssertEqual(try ProgramCheck("ls", search: "\(folder.path):/bin").program.path, "/bin/ls")
    assertRefused("tool-that-is-nowhere", "find")
    // Not executable here, so the next one counts.
    try Data("x".utf8).write(to: URL(fileURLWithPath: path("ls")))
    XCTAssertEqual(try ProgramCheck("ls", search: "\(folder.path):/bin").program.path, "/bin/ls")
    XCTAssertTrue(try ProgramCheck("../../../../../../../../../../../../bin/ls").program.path.hasPrefix("/"))
  }

  func testALinkLeadsToItsProgram() throws {
    let link = path("link")
    try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: "/bin/ls")
    let check = try ProgramCheck(link)
    XCTAssertEqual(check.program, Program(path: link, identity: try identity("/bin/ls")))
    XCTAssertNoThrow(try check.repeatCheck())
    try FileManager.default.removeItem(atPath: link)
    try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: "/bin/cat")
    XCTAssertThrowsError(try check.repeatCheck()) { XCTAssertTrue("\($0)".contains("changed")) }
  }

  func testAProgramReplacedAfterTheFirstCheckIsNoticed() throws {
    let check = try ProgramCheck(build("a", 1, identifier: "a"))
    XCTAssertNoThrow(try check.repeatCheck())
    try build("a", 2, identifier: "a")
    XCTAssertThrowsError(try check.repeatCheck()) { XCTAssertTrue("\($0)".contains("changed")) }
    try FileManager.default.removeItem(atPath: path("a"))
    XCTAssertThrowsError(try check.repeatCheck())
  }
}
