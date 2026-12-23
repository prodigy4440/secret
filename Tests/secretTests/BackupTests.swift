import Security
import XCTest

@testable import VaultCore
@testable import VaultMac
@testable import secret

final class BackupTests: XCTestCase {
  static let passphrase = "correct horse battery"
  static let entries = [
    BackupEntry(name: "app/dev/key", value: "plain-välue", description: "", rule: ""),
    BackupEntry(name: "app/prod/key", value: "p", description: "Note ✓", rule: ""),
    BackupEntry(name: "bank", value: "two words", description: "", rule: "touch"),
    BackupEntry(name: "github/token", value: "tok_123", description: "", rule: "https://a.example/me"),
  ]

  static let stored =
    "otpauth://totp/secret?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=30"

  func message(_ body: () throws -> Void) -> String {
    do { try body() } catch { return "\(error)" }
    return "accepted"
  }

  /// Encrypts any JSON, to test what happens after a file decrypts correctly.
  func sealed(_ json: Any) throws -> Data {
    try Backup.encrypt(
      JSONSerialization.data(withJSONObject: json), passphrase: Self.passphrase, rounds: 600_000)
  }

  func testPublishedKeyVector() throws {
    // RFC 7914, section 11, first 32 bytes.
    XCTAssertEqual(
      try Backup.key("passwd", salt: Data("salt".utf8), rounds: 1).map { String(format: "%02x", $0) }
        .joined(), "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc")
  }

  func testRoundTrip() throws {
    let first = try Backup.seal(Self.entries, passphrase: Self.passphrase)
    let second = try Backup.seal(Self.entries, passphrase: Self.passphrase)
    XCTAssertEqual(try Backup.open(first, passphrase: Self.passphrase), Self.entries)
    XCTAssertNotEqual(first.dropFirst(120), second.dropFirst(120))
    for text in Self.entries.flatMap({ [$0.name, $0.value, $0.rule] }) where text.count > 3 {
      XCTAssertNil(first.range(of: Data(text.utf8)), text)
    }
  }

  func testIsolatedEntriesNeedVersion2() throws {
    func header(_ file: Data) -> String { String(decoding: file.prefix { $0 != 10 }, as: UTF8.self) }
    // v0.5.1 can still read a backup without isolated entries.
    XCTAssertTrue(
      header(try Backup.seal(Self.entries, passphrase: Self.passphrase)).contains(#""version":1"#))
    let both =
      Self.entries + [
        BackupEntry(name: "iso/a", value: "v", description: "n", rule: "touch", isolated: true),
        BackupEntry(name: "iso/b", value: "t", description: "", rule: "https://a.example/", isolated: true),
      ]
    let file = try Backup.seal(both, passphrase: Self.passphrase)
    XCTAssertTrue(header(file).contains(#""version":2"#))
    XCTAssertEqual(try Backup.open(file, passphrase: Self.passphrase), both)
    // Isolated entries always need approval.
    XCTAssertThrowsError(
      try Backup.seal(
        [BackupEntry(name: "a", value: "v", description: "", rule: "", isolated: true)],
        passphrase: Self.passphrase))
  }

  func testUsernamesAndCodesNeedVersion3() throws {
    let plain = BackupEntry(name: "a/password", value: "v", description: "", rule: "touch", isolated: true)
    var named = plain
    named.username = "zoé \"z\""
    let code = BackupEntry(name: "a/otp", value: Self.stored, description: "n", rule: "otp", isolated: true)
    for (entries, version) in [([plain], 2), ([named], 3), ([code], 3), ([named, code] + Self.entries, 3)] {
      let file = try Backup.seal(entries, passphrase: Self.passphrase)
      let header = String(decoding: file.prefix { $0 != 10 }, as: UTF8.self)
      XCTAssertTrue(header.contains("\"version\":\(version)"), header)
      let opened = try Backup.open(file, passphrase: Self.passphrase)
      XCTAssertEqual(opened, entries)
      XCTAssertEqual(opened[0].username.map { Data($0.utf8) }, entries[0].username.map { Data($0.utf8) })
      XCTAssertNil(file.range(of: Data("GEZDGNBV".utf8)))
    }
    var damaged = code
    damaged = BackupEntry(name: "a/otp", value: "hunter2", description: "", rule: "otp", isolated: true)
    let text = message { _ = try Backup.seal([damaged], passphrase: Self.passphrase) }
    XCTAssertTrue(text != "accepted" && !text.contains("hunter2"), text)
  }

  func testPlaceMustMatchTheVersion() throws {
    let old = ["name": "a", "value": "v", "description": "", "rule": "touch"]
    func opens(_ row: [String: String], version: Int) throws -> Bool {
      let file = try Backup.encrypt(
        JSONSerialization.data(withJSONObject: ["entries": [row]]), passphrase: Self.passphrase,
        rounds: 600_000, version: version)
      return (try? Backup.open(file, passphrase: Self.passphrase)) != nil
    }
    func placed(_ place: String) -> [String: String] { old.merging(["place": place]) { $1 } }
    XCTAssertTrue(try opens(old, version: 1))
    XCTAssertTrue(try opens(placed("service"), version: 2))
    XCTAssertTrue(try opens(placed("login"), version: 2))
    XCTAssertFalse(try opens(old, version: 2))
    XCTAssertFalse(try opens(placed("service"), version: 1))
    XCTAssertFalse(try opens(placed("other"), version: 2))
    XCTAssertTrue(try opens(placed("service"), version: 3))
    XCTAssertTrue(try opens(placed("login"), version: 3))
    XCTAssertFalse(try opens(old, version: 3))
    XCTAssertFalse(try opens(placed("service"), version: 4))
    // Usernames and codes are new in version 3.
    let named = placed("service").merging(["username": "me"]) { $1 }
    let code = placed("service").merging(["rule": "otp", "value": Self.stored]) { $1 }
    for (version, works) in [(1, false), (2, false), (3, true)] {
      XCTAssertEqual(try opens(named, version: version), works)
      XCTAssertEqual(try opens(code, version: version), works)
    }
    XCTAssertFalse(try opens(old.merging(["rule": "otp", "value": Self.stored]) { $1 }, version: 1))
    let wrong: [[String: String]] = [
      ["username": ""], ["username": "a\nb"], ["username": String(repeating: "u", count: 1025)],
      ["username": "me", "place": "login"],
      ["username": "me", "rule": "https://a.example/me"],
      ["username": "me", "rule": "otp", "value": Self.stored],
      ["rule": "otp", "value": Self.stored, "place": "login"],
      ["rule": "otp", "value": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"],
      ["rule": "otp", "value": Self.stored + "&issuer=a"], ["user": "me"],
    ]
    for change in wrong {
      XCTAssertFalse(try opens(placed("service").merging(change) { $1 }, version: 3), "\(change)")
    }
  }

  func testInvisibleFirstCharacterSurvives() throws {
    let entries = [
      BackupEntry(name: "a", value: "\u{FEFF}value", description: "\u{FEFF}note", rule: ""),
      BackupEntry(name: "b", value: "\u{FEFF}", description: "", rule: ""),
    ]
    let opened = try Backup.open(
      Backup.seal(entries, passphrase: Self.passphrase), passphrase: Self.passphrase)
    XCTAssertEqual(opened.map { Data($0.value.utf8) }, entries.map { Data($0.value.utf8) })
    XCTAssertEqual(opened.map { Data($0.description.utf8) }, entries.map { Data($0.description.utf8) })
  }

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

  func testEquivalentTypingOpensTheFile() throws {
    let file = try Backup.seal(Self.entries, passphrase: "caf\u{E9} au lait 12")
    XCTAssertNoThrow(try Backup.open(file, passphrase: "cafe\u{301} au lait 12"))
  }

  func testPassphraseLimits() {
    XCTAssertNoThrow(try Backup.check(passphrase: String(repeating: "a", count: 12)))
    XCTAssertThrowsError(try Backup.check(passphrase: String(repeating: "a", count: 11)))
    XCTAssertNoThrow(try Backup.check(passphrase: String(repeating: "a", count: 1024)))
    XCTAssertThrowsError(try Backup.check(passphrase: String(repeating: "a", count: 1025)))
  }

  func testWrongPassphraseAndDamageLookTheSame() throws {
    let file = try Backup.seal(Self.entries, passphrase: Self.passphrase)
    let start = file.firstIndex(of: 10)! + 1
    let expected = "Wrong passphrase or damaged backup"
    XCTAssertEqual(message { _ = try Backup.open(file, passphrase: "another passphrase") }, expected)
    for index in [start, start + 12, start + 40, file.count - 1] {
      var changed = file
      changed[index] ^= 1
      XCTAssertEqual(message { _ = try Backup.open(changed, passphrase: Self.passphrase) }, expected)
    }
    for length in [start, start + 5, file.count - 1] {
      XCTAssertEqual(
        message { _ = try Backup.open(file.prefix(length), passphrase: Self.passphrase) }, expected)
    }
    let header = String(decoding: file[..<start], as: UTF8.self)
    let changedRounds = header.replacingOccurrences(of: "600000", with: "600001")
    XCTAssertNotEqual(header, changedRounds)
    XCTAssertEqual(
      message {
        _ = try Backup.open(Data(changedRounds.utf8) + file[start...], passphrase: Self.passphrase)
      }, expected)
  }

  func testUnsupportedHeadersAreRefusedBeforeDerivingAKey() throws {
    let salt = Data(repeating: 1, count: 16).base64EncodedString()
    let good: [String: Any] = [
      "format": "secret-backup", "version": 1, "rounds": 600_000, "salt": salt,
    ]
    func file(_ change: (inout [String: Any]) -> Void) throws -> Data {
      var header = good
      change(&header)
      return try JSONSerialization.data(withJSONObject: header) + Data([10])
        + Data(repeating: 0, count: 64)
    }
    let refused = "Not a supported secret backup"
    XCTAssertEqual(
      message { _ = try Backup.open(file { _ in }, passphrase: Self.passphrase) },
      "Wrong passphrase or damaged backup")
    for change: (inout [String: Any]) -> Void in [
      { $0["rounds"] = 599_999 }, { $0["rounds"] = 10_000_001 }, { $0["rounds"] = -1 },
      { $0["rounds"] = 600000.5 }, { $0["rounds"] = true }, { $0["version"] = 4 },
      { $0["version"] = nil }, { $0["format"] = "other" }, { $0["extra"] = 1 },
      { $0["salt"] = "AAAA" }, { $0["salt"] = 1 },
      { $0["salt"] = String(repeating: "A", count: 1100) },
    ] {
      XCTAssertEqual(message { _ = try Backup.open(file(change), passphrase: Self.passphrase) }, refused)
    }
    // Both files are valid apart from their size.
    let header = try JSONSerialization.data(withJSONObject: good)
    let body = Data([10]) + Data(repeating: 0, count: 64)
    let padded = header + Data(repeating: 32, count: 1100) + body
    XCTAssertEqual(message { _ = try Backup.open(padded, passphrase: Self.passphrase) }, refused)
    let large = header + body + Data(count: Backup.maximumSize)
    XCTAssertEqual(message { _ = try Backup.open(large, passphrase: Self.passphrase) }, refused)
    XCTAssertEqual(message { _ = try Backup.open(Data(), passphrase: Self.passphrase) }, refused)
  }

  func testInvalidContentIsRefused() throws {
    let good = ["name": "a", "value": "v", "description": "", "rule": ""]
    XCTAssertNoThrow(try Backup.open(sealed(["entries": [good]]), passphrase: Self.passphrase))
    var bad: [Any] = [["entries": [good, good]], ["entries": [good], "more": 1], ["entries": 1], [good]]
    for (key, value) in [
      ("name", "../a"), ("name", ""), ("value", ""), ("value", "a\0b"),
      ("value", String(repeating: "a", count: 8193)), ("rule", "other"),
      ("rule", "http://a.example/"), ("extra", "x"),
    ] {
      bad.append(["entries": [good.merging([key: value]) { $1 }]])
    }
    bad.append(["entries": [good.merging(["rule": "https://a.example/", "value": "two words"]) { $1 }]])
    bad.append(["entries": [good.filter { $0.key != "rule" }]])
    for json in bad {
      XCTAssertThrowsError(
        try Backup.open(sealed(json), passphrase: Self.passphrase), "\(json)".prefix(80).description)
    }
  }

  func testRuleIsWrittenWithTheValue() throws {
    let attributes = try Store().attributes(for: Self.entries[2])
    XCTAssertEqual(attributes[kSecAttrAccount as String] as? String, "bank")
    XCTAssertEqual(attributes[kSecAttrGeneric as String] as? Data, Data("touch".utf8))
    XCTAssertEqual(attributes[kSecValueData as String] as? Data, Data("two words".utf8))
    XCTAssertNil(attributes[kSecAttrComment as String])
    XCTAssertNil(try Store().attributes(for: Self.entries[0])[kSecAttrGeneric as String])
    XCTAssertEqual(
      try Store().attributes(for: Self.entries[1])[kSecAttrComment as String] as? String, "Note ✓")
  }
}
