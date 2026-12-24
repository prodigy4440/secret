import Foundation
import XCTest

@testable import VaultCore
@testable import VaultUnix

/// What macOS and Linux do with different system calls.
final class FileTests: XCTestCase {
  private var folder = URL(fileURLWithPath: "/")

  override func setUpWithError() throws {
    folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
  }
  override func tearDownWithError() throws { try FileManager.default.removeItem(at: folder) }

  func testABackupNeverReplacesAFile() throws {
    let target = folder.appendingPathComponent("backup")
    try Backup.write(Data("new".utf8), to: target) { $0 == Data("new".utf8) }
    XCTAssertEqual(try Data(contentsOf: target), Data("new".utf8))
    let mode = try FileManager.default.attributesOfItem(atPath: target.path)[.posixPermissions] as? Int
    XCTAssertEqual(mode, 0o600)
    XCTAssertThrowsError(try Backup.write(Data("other".utf8), to: target) { _ in true })
    XCTAssertEqual(try Data(contentsOf: target), Data("new".utf8))
    XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: folder.path), ["backup"])
  }

  func testFilesAndFolders() throws {
    let file = folder.appendingPathComponent("file").path
    XCTAssertTrue(UserFiles.isMissing(file))
    try Data(count: 10).write(to: URL(fileURLWithPath: file))
    XCTAssertFalse(UserFiles.isMissing(file))
    XCTAssertTrue(UserFiles.isRegular(file, upTo: 10))
    XCTAssertFalse(UserFiles.isRegular(file, upTo: 9))
    XCTAssertFalse(UserFiles.isRegular("/dev/null", upTo: 10))
    XCTAssertFalse(UserFiles.remove(folder.path), "a folder is not a file")
    XCTAssertTrue(UserFiles.remove(file))
  }

  func testAFolderIsRecognised() throws {
    let link = folder.appendingPathComponent("link").path
    let real = folder.appendingPathComponent("real")
    try FileManager.default.createDirectory(at: real, withIntermediateDirectories: false)
    try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: real.path)
    let workspace = Workspace(named: link)
    XCTAssertTrue(workspace.path.hasSuffix("/real"))
    XCTAssertEqual(Workspace.State(workspace), .present)
    XCTAssertEqual(
      Workspace.State(Workspace(path: workspace.path, device: 0, inode: workspace.inode + 1)), .replaced)
    try FileManager.default.removeItem(at: real)
    XCTAssertEqual(Workspace.State(workspace), .gone)
  }
}
