#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
import Argon2
import Foundation
import XCTest

@testable import VaultCore

final class BackupTests: XCTestCase {
  private static let sites: [String: Any] = [
    "start": "https://a.example/", "signIn": ["https://sso.example/realms/staff/"],
  ]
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

  // MARK: Version 4

  private static let cost = SavedPassphrase.Cost(memory: 65_536, passes: 3)
  private static let identity = Program(path: "/bin/made-up", identity: "made up")
  private static let odd = Program(path: #"/opt/a "b": \é"#, identity: #"identifier "b" and anchor apple"#)

  private func isolated(
    _ name: String, _ limits: Limits? = .strictest, value: String = "v", rule: String = "touch",
    expires: String? = nil
  ) -> BackupEntry {
    var entry = BackupEntry(name: name, value: value, description: "n", rule: rule, isolated: true)
    (entry.limits, entry.expires) = (limits, expires)
    return entry
  }

  private func seal4(_ entries: [BackupEntry]) throws -> Data {
    try Backup.seal(entries, passphrase: Self.passphrase, cost: Self.cost)
  }

  func testVersion4KeepsHowEachOneIsOpened() throws {
    var named = isolated("site/password", Limits(mode: .session, minutes: 5), expires: "2027-03-01")
    named.username = "zoé"
    let entries =
      Self.entries + [
        isolated("iso/open", Limits(mode: .open)), named,
        isolated("iso/token", Limits(mode: .session, minutes: 480), rule: "https://a.example/me"),
        isolated("site/otp", value: Self.stored, rule: "otp", expires: "2028-02-29"),
        isolated("iso/limited", Limits(mode: .session, minutes: 15, programs: [Self.identity, Self.odd])),
        isolated("iso/both", Limits(mode: .ask, programs: [Self.odd]), rule: "https://a.example/me"),
      ]
    let file = try seal4(entries)
    let header = String(decoding: file.prefix { $0 != 10 }, as: UTF8.self)
    XCTAssertNotNil(
      header.wholeMatch(
        of: #/{"format":"secret-backup","memory":65536,"passes":3,"salt":"[A-Za-z0-9+/]{22}==","version":4}/#),
      header)
    XCTAssertEqual(try Backup.open(file, passphrase: Self.passphrase), entries)
    for text in ["2027-03-01", "session", "iso/open", "zoé", "/bin/made-up"] {
      XCTAssertNil(file.range(of: Data(text.utf8)), text)
    }
    // Always version 4, also when an older one could hold everything.
    XCTAssertEqual(try Backup.open(seal4(Self.entries), passphrase: Self.passphrase), Self.entries)
    let expected = "Wrong passphrase or damaged backup"
    XCTAssertEqual(message { _ = try Backup.open(file, passphrase: "another passphrase") }, expected)
    // The first line is protected too.
    let changed = Data(header.replacingOccurrences(of: #""passes":3"#, with: #""passes":4"#).utf8)
    XCTAssertEqual(
      message { _ = try Backup.open(changed + file[header.utf8.count...], passphrase: Self.passphrase) },
      expected)
  }

  /// The key is what the documentation says, worked out in another way.
  func testKeyOfVersion4() throws {
    let salt = Data(repeating: 2, count: 16)
    let key = try Backup.key("caf\u{E9} au lait 12", salt: salt, cost: Self.cost)
    XCTAssertEqual(key, try Backup.key("cafe\u{301} au lait 12", salt: salt, cost: Self.cost))
    var result = [UInt8](repeating: 0, count: 32)
    let password = Array("caf\u{E9} au lait 12".utf8)
    XCTAssertEqual(
      argon2id_hash_raw(3, 65_536, 1, password, password.count, [UInt8](salt), 16, &result, 32), 0)
    let expected = HKDF<SHA256>.deriveKey(
      inputKeyMaterial: SymmetricKey(data: result), info: Data("local.secret.backup.v4".utf8),
      outputByteCount: 32)
    XCTAssertEqual(key, expected.withUnsafeBytes { Data($0) })
    // Never the value that a vault stores for the same passphrase.
    XCTAssertNotEqual(key, Data(result))
  }

  func testOlderVersionsRefuseWhatTheyCannotKeep() throws {
    for entry in [
      isolated("app/a"), isolated("app/a", nil, expires: "2027-03-01"),
      isolated("app/a", Limits(mode: .ask, programs: [Self.identity])),
    ] {
      XCTAssertEqual(
        message { _ = try Backup.seal([entry], passphrase: Self.passphrase) },
        "app/a needs a newer version of secret")
    }
  }

  func testAReaderOfVersion3RefusesVersion4() throws {
    let file = try seal4([isolated("app/a")])
    XCTAssertEqual(
      message { _ = try Backup.open(file, passphrase: Self.passphrase, newest: 3) },
      "Not a supported secret backup")
  }

  func testCostsAreCheckedBeforeTheyAreUsed() throws {
    let salt = Data(repeating: 1, count: 16).base64EncodedString()
    func opened(_ change: [String: Any?]) throws -> String {
      var header: [String: Any] = [
        "format": "secret-backup", "version": 4, "memory": 65_536, "passes": 3, "salt": salt,
      ]
      for (key, value) in change { header[key] = value }
      let file = try JSONSerialization.data(withJSONObject: header) + Data([10]) + Data(count: 64)
      return message { _ = try Backup.open(file, passphrase: Self.passphrase) }
    }
    XCTAssertEqual(try opened([:]), "Wrong passphrase or damaged backup")
    let none: Any? = nil
    for change: [String: Any?] in [
      ["memory": 65_535], ["memory": 524_289], ["memory": Int.max], ["memory": -1], ["memory": true],
      ["memory": 65536.5], ["memory": "65536"], ["memory": none], ["passes": 2], ["passes": 17],
      ["passes": 4_294_967_299], ["passes": none], ["rounds": 600_000], ["version": 5], ["version": 3],
      ["salt": "AAAA"], ["lanes": 1],
    ] {
      XCTAssertEqual(try opened(change), "Not a supported secret backup", "\(change)")
    }
  }

  func testContentOfVersion4() throws {
    let good: [String: Any] = [
      "name": "app/a", "value": "v", "description": "", "rule": "touch", "place": "service",
      "kind": "password", "mode": "ask",
    ]
    func opened(_ change: [String: Any?]) throws -> String {
      var row = good
      for (key, value) in change { row[key] = value }
      let file = try Backup.encrypt(
        JSONSerialization.data(withJSONObject: ["entries": [row]]), passphrase: Self.passphrase,
        cost: Self.cost)
      return message { _ = try Backup.open(file, passphrase: Self.passphrase) }
    }
    let none: Any? = nil
    let program = ["path": "/bin/a", "identity": "a"]
    let login: [String: Any?] = ["place": "login", "mode": none]
    for change: [String: Any?] in [
      [:], ["mode": "session", "minutes": 15], ["mode": "open"], ["expires": "2027-03-01"], login,
      ["username": "me"], ["programs": [program]], ["programs": Array(repeating: program, count: 20)],
      ["kind": "decoy"], ["kind": "decoy", "mode": "open", "username": "me", "programs": [program]],
      ["kind": "decoy", "rule": "https://a.example/me", "value": "token"], ["sites": Self.sites],
    ] {
      XCTAssertEqual(try opened(change), "accepted", "\(change)")
    }
    // Known to a later version, or to none yet. Never left out without a word.
    for change: [String: Any?] in [
      ["programs": [program.merging(["hash": "b"]) { $1 }]], ["kind": "ssh-key"],
      ["mode": "never"], ["color": "red"], ["sites": Self.sites.merging(["other": "x"]) { $1 }],
    ] {
      XCTAssertEqual(try opened(change), "app/a needs a newer version of secret", "\(change)")
    }
    for change: [String: Any?] in [
      ["mode": none], ["mode": 1], ["mode": NSNull()], ["kind": none], ["kind": "code"], ["kind": 1],
      ["kind": "decoy", "rule": "otp"], login.merging(["kind": "decoy"]) { $1 },
      ["minutes": 15], ["mode": "session"], ["mode": "session", "minutes": 4],
      ["mode": "session", "minutes": 481], ["mode": "session", "minutes": "15"],
      ["mode": "session", "minutes": true], ["expires": "2027-02-29"], ["expires": ""], ["expires": 1],
      ["place": none], ["place": "other"], ["place": "login"], ["rule": ""], ["name": "../a"],
      login.merging(["minutes": 15]) { $1 }, login.merging(["expires": "2027-03-01"]) { $1 },
      login.merging(["username": "me"]) { $1 }, login.merging(["programs": [program]]) { $1 },
      ["programs": []], ["programs": NSNull()], ["programs": program], ["programs": ["/bin/a"]],
      ["programs": Array(repeating: program, count: 21)], ["programs": [["path": "/bin/a"]]],
      ["programs": [["identity": "a"]]], ["programs": [["path": "/bin/a", "identity": 1]]],
      ["programs": [["path": "bin/a", "identity": "a"]]], ["programs": [["path": "/bin/a", "identity": ""]]],
      ["programs": [["path": "/bin/a\nb", "identity": "a"]]],
      ["programs": [program], "kind": "code", "rule": "otp", "value": Self.stored],
      ["programs": [["path": "/bin/\u{202E}a", "identity": "a"]]],
      ["programs": [["path": "/" + String(repeating: "a", count: 1024), "identity": "a"]]],
      ["programs": [["path": "/bin/a", "identity": String(repeating: "a", count: 2049)]]],
      ["sites": ["a.example"]], ["sites": ["start": "https://a.example/"]],
      login.merging(["sites": Self.sites]) { $1 },
      ["sites": Self.sites.merging(["signIn": [String]()]) { $1 }],
      ["sites": Self.sites.merging(["signIn": ["http://a.example/"]]) { $1 }],
      ["sites": Self.sites, "kind": "code", "rule": "otp", "value": Self.stored],
      ["sites": Self.sites, "kind": "broker", "rule": "https://a.example/me", "value": "token"],
    ] {
      let text = try opened(change)
      XCTAssertFalse(text == "accepted" || text.contains("newer"), "\(change): \(text)")
    }
  }

  /// Two readers of JSON can choose different ones.
  func testRepeatedFieldsHideNothing() throws {
    func opened(_ content: String) throws -> String {
      let file = try Backup.encrypt(Data(content.utf8), passphrase: Self.passphrase, cost: Self.cost)
      return message { _ = try Backup.open(file, passphrase: Self.passphrase) }
    }
    func row(_ more: String) -> String {
      #"{"name":"app/a","value":"v","description":"","rule":"touch","place":"service""# + more + "}"
    }
    let good = row(#","kind":"password","mode":"ask""#)
    let decoy = row(#","kind":"decoy","mode":"ask""#)
    XCTAssertEqual(try opened(#"{"entries":[\#(good)]}"#), "accepted")
    for content in [
      #"{"entries":[\#(row(#","kind":"password","kind":"decoy","mode":"ask""#))]}"#,
      #"{"entries":[\#(row(#","kind":"decoy","kind":"password","mode":"ask""#))]}"#,
      #"{"entries":[\#(row(#","kind":"password","mode":"open","mode":"ask""#))]}"#,
      #"{"entries":[\#(row(#","kind":"password","mode":"open","\u006dode":"ask""#))]}"#,
      #"{"entries":[\#(row(#","kind":"password","mode":"ask","programs":[{"path":"/a","path":"/b","identity":"i"}]"#))]}"#,
      #"{"entries":[\#(good)],"entries":[\#(decoy)]}"#, #"{"entries":[\#(decoy)],"entries":[\#(good)]}"#,
      #"{"entries":[\#(good)],"entries":[]}"#,
    ] {
      XCTAssertNotEqual(try opened(content), "accepted", content)
    }
    // In other encodings, a part of a character can look like a quotation mark.
    let hidden = row(#","kind":"password","kind":"decoy","mode":"open""#)
      .replacingOccurrences(of: #""description":"""#, with: #""description":"\#u{2200}::::""#)
    for encoding in [String.Encoding.utf16LittleEndian, .utf16BigEndian, .utf32LittleEndian] {
      let content = try XCTUnwrap(#"{"entries":[\#(hidden)]}"#.data(using: encoding))
      let file = try Backup.encrypt(content, passphrase: Self.passphrase, cost: Self.cost)
      XCTAssertTrue(
        message { _ = try Backup.open(file, passphrase: Self.passphrase) }.contains("Not a supported"))
    }
    // Text that only looks like a field is fine.
    let text = good.replacingOccurrences(of: #""description":"""#, with: #""description":"\",\"kind\":\"x""#)
    XCTAssertEqual(try opened(#"{"entries":[\#(text)]}"#), "accepted")
  }

  func testDecoysStayDecoys() throws {
    var decoy = isolated("app/a", Limits(mode: .open))
    decoy.isDecoy = true
    var broker = isolated("app/b", rule: "https://a.example/me")
    broker.isDecoy = true
    let all = [decoy, broker, isolated("app/c")]
    let file = try seal4(all)
    let opened = try Backup.open(file, passphrase: Self.passphrase)
    XCTAssertEqual(opened, all)
    XCTAssertEqual(opened.map(\.isDecoy), [true, true, false])
    XCTAssertTrue(decoy.inVault(normal: .strictest).isDecoy)
    XCTAssertEqual(decoy.protection(), " (isolated, decoy, open, without any approval)")
    XCTAssertEqual(broker.protection(), " (isolated, decoy, broker only, ask)")
    // An older version cannot restore it as a real one, and no older format can hold it.
    XCTAssertEqual(
      message { _ = try Backup.open(file, passphrase: Self.passphrase, newest: 3) },
      "Not a supported secret backup")
    decoy.limits = nil
    XCTAssertEqual(
      message { _ = try Backup.seal([decoy], passphrase: Self.passphrase) },
      "app/a needs a newer version of secret")
    decoy.limits = .strictest
    decoy.isolated = false
    XCTAssertNotEqual(message { try decoy.check() }, "accepted")
  }

  func testAnInvisibleFirstCharacterSurvivesInVersion4() throws {
    let entry = isolated("app/a", value: "\u{FEFF}value")
    let opened = try Backup.open(seal4([entry]), passphrase: Self.passphrase)
    XCTAssertEqual(opened.map { Data($0.value.utf8) }, [Data(entry.value.utf8)])
  }

  func testWhatThisVersionCannotKeepIsNotSaved() throws {
    // An empty list allows nothing. Without it, everything would be allowed.
    let code = isolated(
      "app/a", Limits(mode: .ask, programs: [Self.identity]), value: Self.stored, rule: "otp")
    XCTAssertTrue(message { _ = try seal4([code]) }.contains("code"))
    for bad in [[], [Program(path: "a", identity: "a")]] {
      XCTAssertNotEqual(
        message { _ = try seal4([isolated("app/a", Limits(mode: .ask, programs: bad))]) }, "accepted")
    }
    // How it is opened must be known.
    XCTAssertNotEqual(message { _ = try seal4([isolated("app/a", nil)]) }, "accepted")
    // The login Keychain has no modes.
    var login = Self.entries[0]
    login.limits = .strictest
    XCTAssertNotEqual(message { _ = try seal4([login]) }, "accepted")
  }

  func testNothingBecomesEasierToUseInTheVault() {
    let session = Limits(mode: .session, minutes: 15), open = Limits(mode: .open)
    for normal in [.strictest, session, open] {
      func limits(_ entry: BackupEntry) -> Limits? { entry.inVault(normal: normal).limits }
      // From older files, and from the login Keychain.
      XCTAssertEqual(limits(Self.entries[0]), normal)
      XCTAssertEqual(limits(Self.entries[1]), .strictest, "production")
      XCTAssertEqual(limits(Self.entries[2]), .strictest, "protected")
      XCTAssertEqual(limits(Self.entries[3]), .strictest, "broker only")
      XCTAssertEqual(limits(isolated("app/a", nil)), .strictest, "isolated")
      // As it was, whatever the default is now.
      for saved in [.strictest, session, open] {
        XCTAssertEqual(limits(isolated("app/a", saved)), saved)
        XCTAssertEqual(limits(isolated("app/prod/a", saved)), .strictest)
        XCTAssertEqual(limits(isolated("a/otp", saved, value: Self.stored, rule: "otp")), .strictest)
        // The programs always stay.
        var limited = saved
        limited.programs = [Self.identity]
        XCTAssertEqual(limits(isolated("app/a", limited)), limited)
        let strict = Limits(mode: .ask, programs: [Self.identity])
        XCTAssertEqual(limits(isolated("app/prod/a", limited)), strict)
      }
    }
    let moved = Self.entries[0].inVault(normal: session)
    XCTAssertEqual(moved.rule, "touch")
    XCTAssertTrue(moved.isolated)
    XCTAssertEqual(moved.value, Self.entries[0].value)
    XCTAssertEqual(Self.entries[3].inVault(normal: session).rule, Self.entries[3].rule)
  }

  func testThePreviewSaysHowEachOneOpens() {
    XCTAssertEqual(isolated("a", nil).protection(), " (isolated)")
    XCTAssertEqual(isolated("a").protection(), " (isolated, ask)")
    XCTAssertEqual(
      isolated("a", Limits(mode: .open), expires: "2027-03-01").protection(),
      " (isolated, open, without any approval, expires 2027-03-01)")
    XCTAssertEqual(
      isolated("a", Limits(mode: .session, minutes: 5), rule: "https://a.example/me").protection(),
      " (isolated, broker only, session, 5 minutes)")
    XCTAssertEqual(isolated("a", Limits(mode: .open)).protection(toLogin: true), " (\(Words.asksFirst))")
    XCTAssertEqual(
      isolated("a", Limits(mode: .ask, programs: [Self.identity, Self.odd]), expires: "2027-03-01")
        .protection(),
      #" (isolated, ask, only with "/bin/made-up", "/opt/a \"b\": \\\u{E9}", expires 2027-03-01)"#)
    // The login Keychain has no place for them.
    let copy = Program(path: "/usr/bin/made-up", identity: "another")
    let limits = Limits(mode: .ask, programs: [Self.identity, copy, Self.odd])
    #if os(Windows)
      let odd = "+E9"  // There, "\\" also separates folders.
    #else
      let odd = "a+20+22b+22+3A+20+5C+E9"
    #endif
    let lost = "without its limit to made-up, \(odd)"
    XCTAssertEqual(isolated("a", limits).protection(toLogin: true), " (\(Words.asksFirst), \(lost))")
    XCTAssertEqual(
      isolated("a", limits, rule: "https://a.example/me").protection(toLogin: true),
      " (broker only, \(lost))")
    var login = isolated("a", limits)
    login.username = "me"
    XCTAssertEqual(login.protection(toLogin: true), " (\(Words.asksFirst), without its username, \(lost))")
  }
}
