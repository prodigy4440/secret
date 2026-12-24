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

  func testADamagedUserFileStopsEverything() throws {
    _ = try Accounts(root: root, files: files).number(for: a)
    let one = root.appendingPathComponent("users/1000.account")
    let two = root.appendingPathComponent("users/1001.account")
    func check(_ text: String, _ file: URL, _ reason: String) throws {
      try files.write(Data(text.utf8), to: file, replacing: true) { _ in }
      XCTAssertThrowsError(try Accounts(root: root, files: files), text) {
        XCTAssertTrue("\($0)".contains(reason), "\($0)")
      }
    }
    for text in ["", "{}", String(repeating: "S-1-", count: 100)] { try check(text, one, "1000.account is") }
    try files.write(Data(a.utf8), to: one, replacing: true) { _ in }
    try check(a, two, ".account is damaged")
    try files.delete(two)
    for name in ["7", "x", "", "-1"] {
      let file = root.appendingPathComponent("users/\(name).account")
      try check(b, file, "\(name).account is damaged")
      try files.delete(file)
    }
    XCTAssertEqual(try Accounts(root: root, files: files).number(for: a), 1000)
  }

  /// For example after somebody put back only some of the files from a backup.
  func testNobodyGetsTheNumberOfAVaultWhoseUserIsNotKnown() throws {
    let accounts = try Accounts(root: root, files: files)
    for (user, number) in [(a, 1000), (b, 1001)] {
      XCTAssertEqual(try accounts.number(for: user), UserID(number))
      try files.makeFolder(root.appendingPathComponent("users/\(number)"))
    }
    try files.delete(root.appendingPathComponent("users/1001.account"))
    XCTAssertThrowsError(try Accounts(root: root, files: files).number(for: "S-1-5-21-7-7-7-1001")) {
      XCTAssertTrue("\($0)".hasPrefix("It is not known whose vault"), "\($0)")
    }
  }

  func testTheAccountOfTheServiceIsTheOneWindowsMakes() throws {
    XCTAssertTrue(try windows("sc", "showsid", ServiceAccount.name).contains(ServiceAccount.sid))
    // This program is not the service.
    XCTAssertThrowsError(try ServiceAccount.check())
  }
}
