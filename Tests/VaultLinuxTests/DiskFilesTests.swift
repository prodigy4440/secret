import Foundation
import VaultCore
import XCTest

@testable import VaultLinux

/// What the shared tests of the vault do not check about the real files.
final class DiskFilesTests: XCTestCase {
  private let files = DiskFiles()
  private var root: URL!

  override func setUpWithError() throws {
    root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try files.makeFolder(root)
  }
  override func tearDown() { try? FileManager.default.removeItem(at: root) }

  private func file(_ name: String) -> URL { root.appendingPathComponent(name) }
  private func save(_ text: String, _ name: String, replacing: Bool = false) throws {
    try files.write(Data(text.utf8), to: file(name), replacing: replacing) { _ in }
  }
  private func assertDamaged(_ name: String, line: UInt = #line) {
    XCTAssertThrowsError(try files.read(file(name), limit: 100), line: line) {
      XCTAssertTrue($0 is Damaged, "\($0)", line: line)
    }
  }

  func testNewFilesAndFoldersAreOnlyForTheirOwner() throws {
    let old = umask(0)
    defer { umask(old) }
    try files.makeFolder(file("folder"))
    try save("a", "a")
    try files.place(Data("b".utf8), to: file("b"))
    try files.append(Data("c".utf8), to: file("c"))
    XCTAssertEqual(files.state(file("folder")).map { $0.mode & 0o7777 }, 0o700)
    for name in ["a", "b", "c"] {
      XCTAssertEqual(files.state(file(name)).map { $0.mode & 0o7777 }, 0o600, name)
    }
    XCTAssertEqual(try files.list(root).sorted(), ["a", "b", "c", "folder"], "no temporary file stays")
  }

  func testNothingIsReplacedUnlessAsked() throws {
    try save("old", "a")
    XCTAssertThrowsError(try save("new", "a")) { XCTAssertEqual("\($0)", "That name already exists") }
    XCTAssertEqual(try files.read(file("a"), limit: 100), Data("old".utf8))
    try save("new", "a", replacing: true)
    XCTAssertEqual(try files.read(file("a"), limit: 100), Data("new".utf8))
    XCTAssertEqual(try files.list(root), ["a"])
  }

  func testLinksAreNeverFollowed() throws {
    try save("content", "real")
    try FileManager.default.createSymbolicLink(at: file("link"), withDestinationURL: file("real"))
    assertDamaged("link")
    XCTAssertEqual(files.salvage(file("link"), limit: 100), Data())
    XCTAssertThrowsError(try files.append(Data("x".utf8), to: file("link")))
    XCTAssertThrowsError(try files.place(Data("x".utf8), to: file("link")))
    XCTAssertThrowsError(try files.flush(file("link")))
    try files.makeFolder(file("folder"))
    try FileManager.default.createSymbolicLink(at: file("other"), withDestinationURL: file("folder"))
    XCTAssertThrowsError(try files.checkFolder(file("other")))
    XCTAssertThrowsError(try files.makeFolder(file("other")))
    // A second name could be in a folder that others can read.
    XCTAssertEqual(link(file("real").path, file("second").path), 0)
    assertDamaged("real")
    XCTAssertThrowsError(try files.append(Data("x".utf8), to: file("real")))
    XCTAssertEqual(try Data(contentsOf: file("real")), Data("content".utf8))
  }

  func testOthersMustNotHaveAccess() throws {
    try save("content", "a")
    for mode in [0o640, 0o604, 0o620, 0o602] as [mode_t] {
      XCTAssertEqual(chmod(file("a").path, mode), 0)
      assertDamaged("a")
      XCTAssertThrowsError(try files.append(Data("x".utf8), to: file("a")))
    }
    XCTAssertEqual(chmod(file("a").path, 0o600), 0)
    XCTAssertEqual(try files.read(file("a"), limit: 100), Data("content".utf8))
    XCTAssertEqual(chmod(root.path, 0o750), 0)
    XCTAssertThrowsError(try files.checkFolder(root))
  }

  func testFilesOfAnotherAccountAreRefused() throws {
    try save("content", "a")
    let other = DiskFiles(owner: geteuid() + 1)
    XCTAssertThrowsError(try other.read(file("a"), limit: 100)) { XCTAssertTrue($0 is Damaged) }
    XCTAssertThrowsError(try other.checkFolder(root))
    XCTAssertThrowsError(try other.append(Data("x".utf8), to: file("a")))
    XCTAssertEqual(try DiskFiles(owner: nil).read(file("a"), limit: 100), Data("content".utf8))
  }

  func testOnlyOrdinaryFilesUpToTheLimit() throws {
    try save("12345", "a")
    XCTAssertThrowsError(try files.read(file("a"), limit: 4)) { XCTAssertTrue($0 is Damaged) }
    XCTAssertEqual(try files.read(file("a"), limit: 5).count, 5)
    XCTAssertEqual(files.salvage(file("a"), limit: 2).count, 2)
    // Reading this would otherwise wait for ever.
    XCTAssertEqual(mkfifo(file("pipe").path, 0o600), 0)
    assertDamaged("pipe")
    XCTAssertEqual(files.salvage(file("pipe"), limit: 5), Data())
    XCTAssertThrowsError(try files.read(file("missing"), limit: 5)) { XCTAssertFalse($0 is Damaged) }
  }

  func testAFailureLeavesNothingBehind() throws {
    struct Stop: Error {}
    try save("old", "a")
    XCTAssertThrowsError(
      try files.write(Data("new".utf8), to: file("a"), replacing: true) {
        if $0 == .written { throw Stop() }
      })
    XCTAssertEqual(try files.read(file("a"), limit: 100), Data("old".utf8))
    XCTAssertEqual(try files.list(root), ["a"])
  }
}
