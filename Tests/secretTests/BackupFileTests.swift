import Security
import XCTest

@testable import VaultCore
@testable import VaultMac

final class BackupFileTests: XCTestCase {
  func testWriteNeverReplacesOrLeavesFiles() throws {
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: folder) }
    let target = folder.appendingPathComponent("all.backup")
    let files = { try FileManager.default.contentsOfDirectory(atPath: folder.path) }
    let data = Data("new".utf8)
    XCTAssertThrowsError(try Backup.write(data, to: target) { _ in false })
    XCTAssertEqual(try files(), [])
    XCTAssertThrowsError(try Backup.write(data, to: target) { _ in throw Failure("Damaged") })
    XCTAssertEqual(try files(), [])
    // Another program creates the file while the backup is being checked.
    XCTAssertThrowsError(
      try Backup.write(data, to: target) { _ in
        try Data("theirs".utf8).write(to: target)
        return true
      })
    XCTAssertEqual(try files(), ["all.backup"])
    XCTAssertEqual(try Data(contentsOf: target), Data("theirs".utf8))
    try FileManager.default.removeItem(at: target)
    XCTAssertNoThrow(try Backup.write(data, to: target) { $0 == data })
    XCTAssertEqual(try files(), ["all.backup"])
  }

  func testRuleIsWrittenWithTheValue() throws {
    let entries = [
      BackupEntry(name: "app/dev/key", value: "plain-välue", description: "", rule: ""),
      BackupEntry(name: "app/prod/key", value: "p", description: "Note ✓", rule: ""),
      BackupEntry(name: "bank", value: "two words", description: "", rule: "touch"),
    ]
    let attributes = try Store().attributes(for: entries[2])
    XCTAssertEqual(attributes[kSecAttrAccount as String] as? String, "bank")
    XCTAssertEqual(attributes[kSecAttrGeneric as String] as? Data, Data("touch".utf8))
    XCTAssertEqual(attributes[kSecValueData as String] as? Data, Data("two words".utf8))
    XCTAssertNil(attributes[kSecAttrComment as String])
    XCTAssertNil(try Store().attributes(for: entries[0])[kSecAttrGeneric as String])
    XCTAssertEqual(
      try Store().attributes(for: entries[1])[kSecAttrComment as String] as? String, "Note ✓")
  }
}
