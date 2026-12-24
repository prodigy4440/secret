import Foundation
import XCTest

@testable import VaultCore
@testable import VaultLinux

final class SystemToolTests: XCTestCase {
  private var folder = URL(fileURLWithPath: "/")
  private let shell = SystemTool(unchecked: "/bin/sh")

  override func setUpWithError() throws {
    folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
  }
  override func tearDownWithError() throws { try FileManager.default.removeItem(at: folder) }

  func testOnlyWhatRootAloneCanChange() throws {
    let real = try XCTUnwrap(SystemTool("/bin/sh"))
    XCTAssertTrue(real.path.hasPrefix("/usr/bin/"), "the file itself, not a link to it")
    XCTAssertNil(try SystemTool("/usr/bin/does-not-exist"))
    XCTAssertFalse(SystemTool.isProtected("/usr/bin"))
    XCTAssertFalse(SystemTool.isProtected("sh"))
    // Also if root made it, because others can replace what is in this folder.
    let copy = folder.appendingPathComponent("sh")
    try FileManager.default.copyItem(atPath: real.path, toPath: copy.path)
    XCTAssertThrowsError(try SystemTool(copy.path))
    let link = folder.appendingPathComponent("link")
    try FileManager.default.createSymbolicLink(at: link, withDestinationURL: copy)
    XCTAssertThrowsError(try SystemTool(link.path))
  }

  func testInputOutputAndNoVariables() throws {
    setenv("LD_PRELOAD_TEST", "x", 1)
    defer { unsetenv("LD_PRELOAD_TEST") }
    let result = try shell.run(
      ["-c", "cat; /usr/bin/env >&2; exit 3"], input: Data("hello".utf8), seconds: 10)
    XCTAssertEqual(result.status, 3)
    XCTAssertEqual(result.output, Data("hello".utf8))
    let names = Set(result.errors.split(separator: "\n").map { $0.prefix { $0 != "=" } })
    XCTAssertEqual(names.subtracting(["PWD", "SHLVL", "_", "OLDPWD"]), ["PATH", "LC_ALL"])
    XCTAssertEqual(try shell.run(["-c", "kill -9 $$"], seconds: 10).status, -1)
  }

  func testAProgramThatReadsNothing() throws {
    XCTAssertEqual(
      try shell.run(["-c", "exec 0<&-; exit 0"], input: Data(count: 5000), seconds: 10).status, 0)
  }

  func testTooLongOrTooMuch() throws {
    let start = Date()
    XCTAssertThrowsError(try shell.run(["-c", "exec sleep 20"], seconds: 0.2)) {
      XCTAssertTrue($0 is SystemTool.TimedOut)
      XCTAssertEqual("\($0)", "A program of the system did not answer in time")
    }
    // It closes its output, but does not end.
    XCTAssertThrowsError(try shell.run(["-c", "exec sleep 20 >&- 2>&-"], seconds: 0.2)) {
      XCTAssertTrue($0 is SystemTool.TimedOut)
    }
    for output in ["", " >&2"] {
      XCTAssertThrowsError(try shell.run(["-c", "exec cat /dev/zero\(output)"], seconds: 10)) {
        XCTAssertEqual("\($0)", "/bin/sh wrote too much")
      }
    }
    XCTAssertLessThan(Date().timeIntervalSince(start), 8)
  }

  func testItIsStopped() throws {
    let file = folder.appendingPathComponent("number")
    var calls = 0
    XCTAssertThrowsError(
      try shell.run(["-c", "echo $$ > '\(file.path)'; exec sleep 20"], seconds: 20) {
        calls += 1
        if calls > 1, (try? Data(contentsOf: file))?.last == 10 { throw Denied("Cancelled") }
      }
    ) { XCTAssertEqual("\($0)", "Cancelled") }
    let number = try XCTUnwrap(Int32(String(contentsOf: file, encoding: .utf8).dropLast()))
    XCTAssertNotEqual(kill(number, 0), 0, "it still runs")
  }

  /// Another program must not get the connection to the service, or the terminal by another number.
  func testItGetsNoOtherFiles() throws {
    let result = try shell.run(["-c", "ls /proc/self/fd | wc -l"], seconds: 10)
    // The usual three, and the folder that is being read.
    XCTAssertEqual(String(decoding: result.output, as: UTF8.self), "4\n")
  }

  /// The same for what the caller of `secret` left open, which does not close itself.
  func testItGetsNothingFromTheCaller() throws {
    let file = open("/dev/null", O_RDONLY)
    defer { close(file) }
    XCTAssertEqual(fcntl(file, F_GETFD) & FD_CLOEXEC, 0)
    let result = try shell.run(["-c", "ls /proc/self/fd | wc -l; pwd"], seconds: 10)
    XCTAssertEqual(String(decoding: result.output, as: UTF8.self), "4\n/\n")
  }

  func testNotWithTheGroupOfTheService() throws {
    XCTAssertNoThrow(try SystemTool.checkGroupIsGone("a-group-that-does-not-exist"))
    let own = try XCTUnwrap(getgrgid(getegid())).pointee.gr_name!
    XCTAssertThrowsError(try SystemTool.checkGroupIsGone(String(cString: own)))
  }

  /// Integration/linux-approval/test.sh runs this as root, once more with the group as an additional one.
  func testNoToolRunsWithAnotherGroup() throws {
    guard let kind = ProcessInfo.processInfo.environment["SECRET_TEST_GROUP"] else {
      throw XCTSkip("Not prepared")
    }
    func assertRefused(_ what: String) {
      XCTAssertThrowsError(try shell.run(["-c", "exit 0"], seconds: 10), what) {
        XCTAssertTrue("\($0)".contains("group"), "\($0)")
      }
    }
    if kind == "additional" { return assertRefused(kind) }
    XCTAssertEqual(try shell.run(["-c", "exit 0"], seconds: 10).status, 0)
    let group = try XCTUnwrap(getgrnam("secret-client")).pointee.gr_gid
    XCTAssertEqual(setegid(group), 0)
    assertRefused("effective")
    // Given up, but it could be taken back.
    XCTAssertEqual(setegid(0), 0)
    XCTAssertEqual(setregid(gid_t.max, group), 0)
    XCTAssertEqual(setegid(0), 0)
    assertRefused("saved")
  }
}
