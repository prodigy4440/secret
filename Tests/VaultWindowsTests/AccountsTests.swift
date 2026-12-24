import Foundation
import VaultCore
import XCTest

@testable import VaultWindows

final class AccountsTests: XCTestCase {
  private var files: WindowsFiles!
  private var root: URL!
  private let a = "S-1-5-21-1-2-3-1001", b = "S-1-5-21-9-9-9-1001"

  override func setUpWithError() throws {
    files = try WindowsFiles()
    root = temporaryFolder()
  }
  override func tearDown() { try? FileManager.default.removeItem(at: root) }

  func testEveryUserKeepsOneNumber() throws {
    let accounts = try Accounts(root: root, files: files)
    XCTAssertEqual(try accounts.number(for: a), 1000)
    XCTAssertEqual(try accounts.number(for: b), 1001)
    XCTAssertEqual(try accounts.number(for: a), 1000)
    let again = try Accounts(root: root, files: files)
    XCTAssertEqual(try again.number(for: b), 1001)
    XCTAssertEqual(try again.number(for: "S-1-5-18"), 1002)
  }

  func testNobodyGetsAnotherUsersVault() throws {
    _ = try Accounts(root: root, files: files).number(for: a)
    try files.makeFolder(root.appendingPathComponent("users"))
    try files.makeFolder(root.appendingPathComponent("users/1000"))
    let list = root.appendingPathComponent("accounts.json")
    for text in ["", "{", #"{"S-1":1000,"S-2":1000}"#, #"{"S-1":0}"#] {
      try files.write(Data(text.utf8), to: list, replacing: true) { _ in }
      XCTAssertThrowsError(try Accounts(root: root, files: files), text)
    }
    try files.delete(list)
    XCTAssertThrowsError(try Accounts(root: root, files: files), "missing")
  }

  func testTheAccountOfTheServiceIsTheOneWindowsMakes() throws {
    XCTAssertTrue(try windows("sc", "showsid", ServiceAccount.name).contains(ServiceAccount.sid))
    // This program is not the service.
    XCTAssertThrowsError(try ServiceAccount.check())
  }
}
