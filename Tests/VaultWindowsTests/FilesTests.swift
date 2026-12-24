import Foundation
import VaultCore
import XCTest

@testable import VaultWindows

final class FilesTests: XCTestCase {
  private var files: WindowsFiles!
  private var root: URL!
  private var outside: URL!
  private let old = Data("old".utf8), new = Data("new".utf8)

  override func setUpWithError() throws {
    files = try WindowsFiles()
    files.tries = 4
    root = temporaryFolder()
    outside = temporaryFolder()
    try files.makeFolder(root)
    try files.makeFolder(outside)
  }
  override func tearDown() {
    for folder in [root!, outside!] { try? FileManager.default.removeItem(at: folder) }
  }

  private func file(_ name: String) -> URL { root.appendingPathComponent(name) }
  private func write(_ data: Data, _ file: URL, replacing: Bool = true) throws {
    try files.write(data, to: file, replacing: replacing) { _ in }
  }
  private func read(_ file: URL) throws -> Data { try files.read(file, limit: 1000) }
  private func assertDamaged<T>(_ work: @autoclosure () throws -> T, _ note: String = "", line: UInt = #line)
  {
    XCTAssertThrowsError(try work(), note, line: line) {
      XCTAssertTrue($0 is Damaged, "\(note) \($0)", line: line)
    }
  }
  private func assertFailure<T>(_ work: @autoclosure () throws -> T, _ note: String = "", line: UInt = #line)
  {
    XCTAssertThrowsError(try work(), note, line: line) {
      XCTAssertTrue($0 is Failure, "\(note) \($0)", line: line)
    }
  }

  // MARK: Normal use

  func testFilesCanBeSavedReadAndDeleted() throws {
    let one = file("one"), log = file("log"), folder = file("folder")
    XCTAssertNil(files.state(one))
    XCTAssertThrowsError(try read(one))
    try write(old, one, replacing: false)
    let before = try XCTUnwrap(files.state(one))
    XCTAssertEqual(before.size, 3)
    XCTAssertLessThan(abs(Double(before.modified[0]) - Date().timeIntervalSince1970), 60)
    XCTAssertThrowsError(try write(new, one, replacing: false)) {
      XCTAssertEqual("\($0)", "That name already exists")
    }
    XCTAssertEqual(try read(one), old)
    try write(new, one)
    XCTAssertEqual(try read(one), new)
    XCTAssertNotEqual(files.state(one), before)
    assertDamaged(try files.read(one, limit: 2))
    XCTAssertEqual(files.salvage(one, limit: 2), Data("ne".utf8))

    try files.append(old, to: log)
    try files.append(new, to: log)
    XCTAssertEqual(try read(log), old + new)
    try files.place(Data("x".utf8), to: log)
    XCTAssertEqual(try read(log), Data("x".utf8))
    try files.place(Data(), to: file("empty"))
    XCTAssertEqual(try read(file("empty")), Data())

    try files.makeFolder(folder)
    try files.makeFolder(folder)
    try write(old, folder.appendingPathComponent("a"))
    try files.sync(root)
    try files.rename(folder, to: file("moved"))
    XCTAssertEqual(try read(file("moved").appendingPathComponent("a")), old)
    XCTAssertThrowsError(try files.removeFolder(file("moved")))
    try files.delete(file("moved").appendingPathComponent("a"))
    try files.removeFolder(file("moved"))
    try files.rename(log, to: one)
    XCTAssertEqual(try files.list(root).sorted(), ["empty", "one"])
    try files.delete(one)
    try files.flush(root)
    XCTAssertNil(files.state(one))
    XCTAssertThrowsError(try files.delete(one))
  }

  func testACrashLeavesTheOldOrTheNewContent() throws {
    struct Stop: Error {}
    let one = file("one")
    try write(old, one)
    for (stop, expected) in [(SaveStep.written, old), (.placed, new)] {
      XCTAssertThrowsError(try files.write(new, to: one, replacing: true) { if $0 == stop { throw Stop() } })
      XCTAssertEqual(try read(one), expected)
      XCTAssertEqual(try files.list(root), ["one"])
    }
  }

  // MARK: Names

  func testNamesWithAMeaningOfTheirOwnAreRefused() throws {
    for name in [
      "CON", "con", "nul.json", "COM1", "lpt9.txt", "com¹", "aux .x", "CONIN$", "a:b", "a.", "a ", "", "..",
      ".", "a\\b", "a/b", "a*", "a?", "a\u{1}", "\"", "a|b", "<a>",
    ] {
      XCTAssertFalse(WindowsFiles.isAllowed(name), name)
    }
    for name in ["keys.json", ".tmp-1", "COM", "COM10", "console", "vault.new", "history.log.old"] {
      XCTAssertTrue(WindowsFiles.isAllowed(name), name)
    }
    for name in ["nul", "one:hidden", "com1.json", "one."] {
      XCTAssertThrowsError(try write(old, file(name)), name)
      XCTAssertNil(files.state(file(name)), name)
    }
    XCTAssertEqual(try files.list(root), [])
    XCTAssertThrowsError(try WindowsFiles.path(URL(fileURLWithPath: "\\\\localhost\\C$\\Windows")))
  }

  func testUpperAndLowerCaseAreDifferentNames() throws {
    let lower = file("one.json"), upper = file("ONE.json")
    try write(old, lower)
    XCTAssertNil(files.state(upper))
    assertDamaged(try read(upper))
    assertDamaged(try files.append(new, to: upper))
    assertDamaged(try files.place(new, to: upper))
    XCTAssertThrowsError(try write(new, upper))
    XCTAssertThrowsError(try write(new, upper, replacing: false))
    XCTAssertThrowsError(try files.delete(upper))
    XCTAssertThrowsError(try files.checkFolder(URL(fileURLWithPath: native(root).uppercased() + "x")))
    XCTAssertEqual(try read(lower), old)
    XCTAssertEqual(try files.list(root), ["one.json"])
  }

  // MARK: Links

  /// Nothing may read, change or empty what a link leads to.
  private func checkRefused(_ link: URL, _ target: URL, _ note: String) throws {
    assertDamaged(try read(link), note)
    assertDamaged(try files.append(new, to: link), note)
    assertDamaged(try files.place(new, to: link), note)
    XCTAssertEqual(try Data(contentsOf: target), old, note)
  }

  func testHardLinksAreRefused() throws {
    let target = outside.appendingPathComponent("target"), link = file("link")
    try write(old, target)
    try windows("cmd", "/c", "mklink", "/H", native(link), native(target))
    XCTAssertEqual(files.state(link)?.links, 2)
    try checkRefused(link, target, "hard link")
    // Replacing takes away the name and leaves the other file alone.
    try write(new, link)
    XCTAssertEqual(try read(link), new)
    XCTAssertEqual(try read(target), old)
  }

  func testSymbolicLinksAndJunctionsAreRefused() throws {
    let target = outside.appendingPathComponent("target"), link = file("link")
    try write(old, target)
    try windows("cmd", "/c", "mklink", native(link), native(target))
    try checkRefused(link, target, "symbolic link")
    XCTAssertEqual(files.salvage(link, limit: 100), Data())
    XCTAssertNotEqual(files.state(link)?.size, 3)
    try write(new, link)
    XCTAssertEqual(try read(link), new)
    XCTAssertEqual(try read(target), old)

    for kind in ["/J", "/D"] {
      let folder = file("folder")
      try windows("cmd", "/c", "mklink", kind, native(folder), native(outside))
      assertFailure(try files.checkFolder(folder), kind)
      assertFailure(try files.makeFolder(folder), kind)
      XCTAssertThrowsError(try files.list(folder), kind)
      XCTAssertThrowsError(try files.flush(folder), kind)
      assertDamaged(try read(folder), kind)
      // Only the link goes, not what is behind it.
      try files.removeFolder(folder)
      XCTAssertEqual(try read(target), old, kind)
    }
  }

  // MARK: Permissions

  func testFilesOfOthersAreRefused() throws {
    let one = file("one")
    try write(old, one)
    for who in ["*S-1-1-0", "*S-1-5-11", "*S-1-5-32-545"] {
      try windows("icacls", native(one), "/grant", "\(who):R")
      assertDamaged(try read(one), who)
      assertDamaged(try files.append(new, to: one), who)
      try windows("icacls", native(one), "/remove", who)
      XCTAssertEqual(try read(one), old)
    }
    try windows("icacls", native(one), "/setowner", "*S-1-5-32-545")
    assertDamaged(try read(one), "another owner")
    XCTAssertEqual(files.salvage(one, limit: 100), old)

    try windows("icacls", native(root), "/grant", "*S-1-5-32-545:R")
    assertFailure(try files.checkFolder(root))
    assertFailure(try files.makeFolder(root))
  }

  func testAFileThatNobodyMayOpenIsStillThere() throws {
    let one = file("one")
    try write(old, one)
    let before = try XCTUnwrap(files.state(one))
    try windows("icacls", native(one), "/reset")
    try windows("icacls", native(one), "/inheritance:r")
    let now = try XCTUnwrap(files.state(one))
    XCTAssertEqual(now.file, before.file)
    XCTAssertEqual(now.size, before.size)
    XCTAssertEqual(now.modified, before.modified)
    XCTAssertNil(files.state(file("ONE")))
    XCTAssertThrowsError(try files.delete(file("ONE")))
    assertFailure(try read(one), "it may be good")
    try files.delete(one)
    XCTAssertNil(files.state(one))
  }

  func testNewFilesAreOnlyForTheService() throws {
    let open = temporaryFolder()
    try FileManager.default.createDirectory(at: open, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: open) }
    try windows("icacls", native(open), "/grant", "*S-1-1-0:(OI)(CI)F")
    let one = open.appendingPathComponent("one"), folder = open.appendingPathComponent("folder")
    try write(old, one)
    XCTAssertEqual(try read(one), old)
    try files.makeFolder(folder)
    try files.checkFolder(folder)
  }

  // MARK: Other programs

  func testAnotherProgramOnlyDelaysASave() throws {
    let one = file("one")
    try write(old, one)
    files.tries = 100
    nonisolated(unsafe) let open = try hold(one)
    DispatchQueue.global().asyncAfter(deadline: .now() + 0.3) { letGo(open) }
    try write(new, one)
    XCTAssertEqual(try read(one), new)
  }

  func testTheOldFileStaysIfAnotherProgramKeepsIt() throws {
    let one = file("one")
    try write(old, one)
    // Nothing, and only reading.
    for sharing in [Int32(0), 1] {
      let open = try hold(one, sharing: sharing)
      assertFailure(try write(new, one))
      assertFailure(try files.delete(one))
      if sharing == 1 {
        XCTAssertEqual(try read(one), old)
      } else {
        print(
          "LOOK", (try? hold(one, sharing: 7)).map { _ in "also open" } ?? "exclusive",
          (try? read(one)) as Any)
        assertFailure(try read(one))
      }
      letGo(open)
      XCTAssertEqual(try read(one), old)
      XCTAssertEqual(try files.list(root), ["one"])
    }
    // One that lets others delete, as antivirus programs should, delays nothing.
    let open = try hold(one, sharing: 7)
    try write(new, one)
    XCTAssertEqual(try read(one), new)
    letGo(open)
    let again = try hold(one, sharing: 7)
    try files.delete(one)
    XCTAssertNil(files.state(one))
    try write(old, one, replacing: false)
    letGo(again)
    XCTAssertEqual(try read(one), old)
  }
}
