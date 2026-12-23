import VaultTesting
import XCTest

@testable import VaultCore

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

final class SealedVaultTests: XCTestCase {
  private var root: URL!
  private let keys = SoftwareKeys()
  private let uid: UserID = 501

  override func setUpWithError() throws {
    root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try Disk.system.makeFolder(root)
  }
  override func tearDownWithError() throws { try Disk.remove(root) }

  private var folder: URL { root.appendingPathComponent("vault") }
  private func file(_ name: String) -> URL { folder.appendingPathComponent(name) }
  private var recipient: Data { keys.record.unlocking }

  private func locked(_ files: (any Files)? = nil) -> SealedVault {
    SealedVault(folder: folder, files: files ?? Disk.system, uid: uid)
  }
  private func create(_ files: (any Files)? = nil) throws -> SealedVault {
    let vault = locked(files)
    try vault.create(
      unlocking: recipient, handle: keys.record.unlockingHandle,
      settings: Settings(
        signing: keys.record.signing, signingHandle: keys.record.signingHandle,
        limits: Limits(mode: .session, minutes: 15)))
    return vault
  }
  private func derive(_ lock: Data, _ purpose: Lock.Purpose) throws -> Data {
    try Lock.key(keys.unlocking.publicKey, lock: lock, for: purpose) {
      try keys.unlocking.sharedSecretFromKeyAgreement(with: $0)
    }
  }
  /// Like the service after a restart.
  private func reopen(_ files: (any Files)? = nil) throws -> SealedVault {
    let vault = locked(files)
    var last: Error = Damaged()
    for lock in try vault.locks() {
      do {
        try vault.unlock(lock, with: derive(lock.lock, .index))
        return vault
      } catch { last = error }
    }
    throw last
  }
  private func details(
    _ name: String, rule: String = "", limits: Limits? = nil
  ) -> StoredEntry.Details {
    StoredEntry.Details(
      uid: uid, name: name, description: "made-up note", rule: rule, created: 1000, modified: 1000,
      revision: UUID(), kind: Kind(rule: rule), limits: limits)
  }
  private func value(_ entry: SealedVault.Credential) throws -> String {
    try entry.stored.open(with: derive(entry.stored.lock, .entry))
  }
  private let session = Limits(mode: .session, minutes: 60)

  // MARK: Saving

  func testACredentialComesBackAfterARestart() throws {
    let vault = try create()
    let wanted = Limits(
      mode: .session, minutes: 60, programs: [Program(path: "/bin/made", identity: "made")])
    let id = try vault.add("välue", details: details("app/dev/key", limits: wanted), for: recipient)
    let again = try reopen()
    let found = try again.credential("app/dev/key")
    XCTAssertEqual(found.id, id)
    XCTAssertEqual(try value(found), "välue")
    XCTAssertEqual(found.limits, wanted)
    XCTAssertEqual(found.details.description, "made-up note")
    XCTAssertEqual(try again.settings().limits, Limits(mode: .session, minutes: 15))
    XCTAssertEqual(try again.all().items.map(\.details.name), ["app/dev/key"])
    XCTAssertThrowsError(try again.credential("app/dev/other"))
  }

  func testNothingWorksWhileLocked() throws {
    let vault = try create()
    let id = try vault.add("one", details: details("a"), for: recipient)
    vault.lock()
    XCTAssertFalse(vault.isUnlocked)
    XCTAssertThrowsError(try vault.all())
    XCTAssertThrowsError(try vault.credential(id: id))
    XCTAssertThrowsError(try vault.add("two", details: details("b"), for: recipient))
    XCTAssertThrowsError(try vault.history())
    XCTAssertThrowsError(try vault.settings())
    XCTAssertThrowsError(try vault.grants())
  }

  func testNoFileOrFileNameTellsAnything() throws {
    let vault = try create()
    let entry = details("secretname/key", rule: "https://secretsite.example/")
    let id = try vault.add("secretvalue", details: entry, for: recipient)
    try vault.save(Samples().grant(), credential: id)
    try vault.remember("secretattempt")
    try vault.record(["secretline"])
    let words = [
      "secretname", "secretsite", "secretvalue", "secretattempt", "secretline", "made-up", "app/dev",
      Vault.id("secretname/key"),
    ]
    let all = Disk.files(under: folder)
    XCTAssertEqual(all.count, 9)
    for file in all {
      let data = try Disk.read(file)
      for word in words {
        XCTAssertNil(data.range(of: Data(word.utf8)), "\(word) in \(file.lastPathComponent)")
        XCTAssertFalse(file.path.contains(word))
      }
    }
  }

  func testAnExistingVaultIsNeverReplaced() throws {
    let vault = try create()
    try vault.add("one", details: details("a"), for: recipient)
    XCTAssertThrowsError(try create())
    // Not even without its keys, because a copy of them could still be found.
    try Disk.remove(file("key"))
    try Disk.remove(file("key.copy"))
    try Disk.remove(file("settings"))
    XCTAssertThrowsError(try create())
    XCTAssertThrowsError(try locked().locks())
  }

  func testAnInterruptedStartCanBeRepeated() throws {
    let count = FailingFiles(Disk.system)
    _ = try create(count)
    for left in 0..<count.changes {
      try Disk.remove(folder)
      XCTAssertThrowsError(try create(FailingFiles(Disk.system, left: left)))
      if Disk.exists(file("key")) {
        // Only the settings can be missing, and enrolling again makes them.
        let vault = try reopen()
        try vault.save(Settings(signing: Data([1]), signingHandle: Data([2])))
        XCTAssertEqual(try reopen().settings().signing, Data([1]))
      } else {
        XCTAssertNoThrow(try create())
      }
    }
  }

  // MARK: Keys

  func testADamagedCopyOfTheKeyIsReplaced() throws {
    for (name, other) in [("key", "key.copy"), ("key.copy", "key")] {
      for change in 0..<3 {
        try? Disk.remove(folder)
        try create().add("one", details: details("a"), for: recipient)
        var data = try Disk.read(file(name))
        switch change {
        case 0: data[3] ^= 1
        case 1: data[data.count - 1] ^= 1
        default: data = Data()
        }
        try Disk.write(data, to: file(name))
        XCTAssertEqual(try value(reopen().credential("a")), "one")
        XCTAssertEqual(try Disk.read(file(name)), try Disk.read(file(other)))
      }
    }
  }

  func testAnotherKeyIsNeverOverwritten() throws {
    try create().add("one", details: details("a"), for: recipient)
    let foreign = try IndexKey.create(unlocking: recipient, handle: Data()).file
    try Disk.write(foreign, to: file("key.copy"))
    let vault = locked()
    let lock = try vault.locks()[0]
    try vault.unlock(lock, with: derive(lock.lock, .index))
    XCTAssertEqual(try Disk.read(file("key.copy")), foreign)
    // A copy from a later version stays too.
    let newer = Data(#"{"format":"secret-vault","id":"x","minimum":2,"type":"key","version":2}"#.utf8) + [10]
    try Disk.write(newer, to: file("key.copy"))
    XCTAssertEqual(try value(reopen().credential("a")), "one")
    XCTAssertEqual(try Disk.read(file("key.copy")), newer)
    try Disk.write(newer, to: file("key"))
    XCTAssertThrowsError(try locked().locks()) { XCTAssertTrue($0 is NeedsNewerVersion) }
  }

  func testAnEntryKeyDoesNotOpenTheIndex() throws {
    let vault = try create()
    let lock = try vault.locks()[0]
    XCTAssertThrowsError(try locked().unlock(lock, with: derive(lock.lock, .entry)))
    XCTAssertThrowsError(try locked().unlock(lock, with: Data(repeating: 0, count: 32)))
  }

  // MARK: Damage

  func testEveryDamagedByteIsNoticed() throws {
    let vault = try create()
    let id = try vault.add("one", details: details("a", limits: session), for: recipient)
    let grant = try vault.save(Samples().grant(), credential: id)
    let record = try Disk.read(file("records/\(id)"))
    for index in record.indices {
      var data = record
      data[index] ^= 1
      XCTAssertThrowsError(try Record.open(data, .credential, id: id, key: key(vault)), "\(index)")
    }
    for length in stride(from: 0, to: record.count, by: 7) {
      XCTAssertThrowsError(
        try Record.open(record.prefix(length), .credential, id: id, key: key(vault)))
    }
    // The others by samples, through the vault.
    for name in ["records/\(id)", "notes/\(id)", "records/\(grant)", "settings"] {
      let good = try Disk.read(file(name))
      for index in stride(from: 0, to: good.count, by: 23) {
        var data = good
        data[index] ^= 1
        try Disk.write(data, to: file(name))
        let vault = try reopen()
        switch name {
        case "settings": XCTAssertThrowsError(try vault.settings())
        case "notes/\(id)": XCTAssertEqual(try vault.credential("a").limits, .strictest)
        case "records/\(grant)":
          XCTAssertTrue(try vault.grants().grants.isEmpty)
          XCTAssertEqual(try value(vault.credential("a")), "one")
        default:
          XCTAssertThrowsError(try vault.credential("a"))
          XCTAssertEqual(try vault.all().problems.map(\.name), ["a"])
        }
      }
      try Disk.write(good, to: file(name))
    }
  }
  private func key(_ vault: SealedVault) throws -> SymmetricKey {
    let lock = try vault.locks()[0]
    return try lock.open(with: derive(lock.lock, .index))
  }

  func testOneDamagedRecordLeavesTheOthersAndKeepsItsName() throws {
    let vault = try create()
    let bad = try vault.add("one", details: details("bad"), for: recipient)
    try vault.add("two", details: details("good"), for: recipient)
    try Disk.write(Data("x".utf8), to: file("records/\(bad)"))
    XCTAssertEqual(try value(vault.credential("good")), "two")
    XCTAssertEqual(
      try vault.all().problems, [SealedVault.Problem(id: bad, name: "bad", reason: .damaged)])
    XCTAssertThrowsError(try vault.add("three", details: details("bad"), for: recipient))
    XCTAssertThrowsError(try vault.credential("bad")) { XCTAssertEqual("\($0)", "bad is damaged") }
  }

  func testCopiedRecordsAndNotesAreNoticed() throws {
    let vault = try create()
    let strict = try vault.add("one", details: details("strict"), for: recipient)
    let loose = try vault.add("two", details: details("loose", limits: Limits(mode: .open)), for: recipient)
    // A note that allows everything, from another credential.
    try Disk.write(Disk.read(file("notes/\(loose)")), to: file("notes/\(strict)"))
    XCTAssertEqual(try vault.credential("strict").limits, .strictest)
    XCTAssertNil(try vault.credential("strict").note)
    try Disk.write(Disk.read(file("records/\(loose)")), to: file("records/\(strict)"))
    XCTAssertThrowsError(try vault.credential("strict"))
    XCTAssertEqual(try value(vault.credential("loose")), "two")
  }

  func testTwoRecordsWithOneNameAreBothRefused() throws {
    let vault = try create()
    try vault.add("one", details: details("a"), for: recipient)
    let other = try vault.add("two", details: details("b"), for: recipient)
    let entry = try StoredEntry("two", details: details("a"), for: recipient)
    try Disk.write(
      Record.seal(Record.encode(entry), .credential, id: other, key: key(vault)),
      to: file("records/\(other)"))
    XCTAssertTrue(try vault.all().items.isEmpty)
    XCTAssertEqual(try vault.all().problems.map(\.reason), [.repeated, .repeated])
    XCTAssertThrowsError(try vault.credential("a"))
    XCTAssertThrowsError(try vault.add("three", details: details("a"), for: recipient))
  }

  // MARK: Later versions

  func testWhatALaterVersionWroteIsRefusedAndKept() throws {
    let vault = try create()
    let id = try vault.add("one", details: details("a"), for: recipient)
    let key = try key(vault)
    let entry =
      try JSONSerialization.jsonObject(
        with: Record.open(Disk.read(file("records/\(id)")), .credential, id: id, key: key)) as! [String: Any]
    func changed(_ change: (inout [String: Any]) -> Void) throws -> Data {
      var details =
        try JSONSerialization.jsonObject(with: Data(base64Encoded: entry["details"] as! String)!)
        as! [String: Any]
      change(&details)
      var entry = entry
      entry["details"] = try JSONSerialization.data(withJSONObject: details).base64EncodedString()
      return try JSONSerialization.data(withJSONObject: entry)
    }
    var more = entry
    more["new"] = 1
    var later = entry
    later["version"] = 2
    let contents = try [
      changed { $0["new"] = "x" }, changed { $0["kind"] = "ssh-key" }, changed { $0["mode"] = "new" },
      changed { $0["programs"] = [["path": "/a", "identity": "b", "new": 1] as [String: Any]] },
      JSONSerialization.data(withJSONObject: more), JSONSerialization.data(withJSONObject: later),
    ]
    for (index, content) in contents.enumerated() {
      let file = try Record.seal(content, .credential, id: id, key: key)
      try Disk.write(file, to: self.file("records/\(id)"))
      let vault = try reopen()
      XCTAssertEqual(
        try vault.all().problems, [SealedVault.Problem(id: id, name: "a", reason: .newer)], "\(index)")
      XCTAssertThrowsError(try vault.credential("a")) {
        XCTAssertEqual("\($0)", "a needs a newer version of secret")
      }
      XCTAssertThrowsError(try vault.replace(id, value: "x", details: details("a"), for: recipient))
      XCTAssertThrowsError(try vault.add("x", details: details("a"), for: recipient))
      XCTAssertEqual(try Disk.read(self.file("records/\(id)")), file)
    }
    // A readable first line that asks for more.
    let line = #"{"format":"secret-vault","id":"\#(id)","minimum":2,"type":"credential","version":2}"#
    try Disk.write(Data(line.utf8) + [10, 1, 2, 3], to: file("records/\(id)"))
    XCTAssertEqual(try reopen().all().problems.map(\.reason), [.newer])
  }

  func testAnEntryWithoutTheNewDetailsAsks() throws {
    let vault = try create()
    let old = StoredEntry.Details(
      uid: uid, name: "old", description: "", rule: "touch", created: 1, modified: 1, revision: UUID())
    let text = String(decoding: try JSONEncoder().encode(old), as: UTF8.self)
    for word in ["mode", "minutes", "kind", "programs"] { XCTAssertFalse(text.contains(word)) }
    try vault.add("one", details: old, for: recipient)
    XCTAssertEqual(try vault.credential("old").limits, .strictest)
  }

  // MARK: Limits

  func testTheStricterOfRecordAndNoteApplies() throws {
    let vault = try create()
    let id = try vault.add("one", details: details("a", limits: session), for: recipient)
    var note = try vault.note(id)
    note.limits = Limits(mode: .session, minutes: 5)
    try vault.save(note, id: id)
    XCTAssertEqual(try vault.credential("a").limits.minutes, 5)
    note.limits = Limits(mode: .open)
    try vault.save(note, id: id)
    XCTAssertEqual(try vault.credential("a").limits, session)
    XCTAssertEqual(try vault.all().items[0].limits, session)
    note.limits = .strictest
    try vault.save(note, id: id)
    XCTAssertEqual(try vault.all().items[0].limits, .strictest)
    try Disk.remove(file("notes/\(id)"))
    XCTAssertEqual(try vault.credential("a").limits, .strictest)
    XCTAssertNil(try vault.credential("a").note)
  }

  func testProductionAndCodesAlwaysAsk() throws {
    let vault = try create()
    let code = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ"
    try vault.add("one", details: details("app/prod/key", limits: Limits(mode: .open)), for: recipient)
    try vault.add(code, details: details("site/otp", rule: "otp", limits: session), for: recipient)
    XCTAssertEqual(try vault.all().items.map(\.limits), [.strictest, .strictest])
  }

  // MARK: Changing

  func testReplacingKeepsTheRestOfTheNote() throws {
    let vault = try create()
    let id = try vault.add("one", details: details("a"), for: recipient)
    var note = try vault.note(id)
    note.expires = "2027-03-01"
    note.used = 5
    note.use = "run"
    try vault.save(note, id: id)
    try vault.replace(id, value: "two", details: details("b", limits: session), for: recipient)
    let found = try vault.credential("b")
    XCTAssertEqual(try value(found), "two")
    XCTAssertEqual(found.limits, session)
    XCTAssertEqual(found.note?.name, "b")
    XCTAssertEqual(found.note?.expires, "2027-03-01")
    XCTAssertEqual(found.note?.used, 5)
    XCTAssertThrowsError(try vault.credential("a"))
    try vault.add("three", details: details("a"), for: recipient)
    XCTAssertThrowsError(try vault.replace(id, value: "x", details: details("a"), for: recipient))
  }

  func testDeletingEndsItsAccessOnly() throws {
    let vault = try create()
    let one = try vault.add("one", details: details("a"), for: recipient)
    let two = try vault.add("two", details: details("b"), for: recipient)
    let rule = try Samples().grant()
    try vault.save(rule, credential: one)
    let kept = try vault.save(rule, credential: two)
    try vault.delete(one)
    XCTAssertEqual(try vault.grants().grants.map(\.id), [kept])
    XCTAssertEqual(try vault.grants().grants.map(\.rule), [rule])
    XCTAssertFalse(Disk.exists(file("notes/\(one)")))
    let new = try vault.add("new", details: details("a"), for: recipient)
    XCTAssertNotEqual(new, one)
    XCTAssertEqual(try vault.grants().grants.map(\.credential), [two])
    try vault.deleteGrant(kept)
    XCTAssertTrue(try vault.grants().grants.isEmpty)
  }

  /// Whatever fails, the old or the new credential is there, and never opens more easily than the
  /// stricter of both.
  func testAnInterruptionLosesAndLoosensNothing() throws {
    let open = Limits(mode: .open)
    for (before, after) in [(Limits.strictest, open), (open, .strictest), (open, session)] {
      for left in 0..<3 {
        try? Disk.remove(folder)
        let id = try create().add("old", details: details("a", limits: before), for: recipient)
        let vault = try reopen(FailingFiles(Disk.system, left: left))
        let done =
          (try? vault.replace(id, value: "new", details: details("b", limits: after), for: recipient)) != nil
        let again = try reopen()
        let found = try again.credential(id: id)
        XCTAssertEqual(found.details.name, try value(found) == "new" ? "b" : "a")
        XCTAssertEqual(
          found.limits, done ? after : (left == 0 ? before : before.stricter(after)), "\(left)")
        XCTAssertEqual(try again.all().items.count, 1)
      }
    }
    for left in 0..<4 {
      try? Disk.remove(folder)
      let id = try create().add("old", details: details("a", limits: open), for: recipient)
      try reopen().save(Samples().grant(), credential: id)
      let vault = try reopen(FailingFiles(Disk.system, left: left))
      try? vault.delete(id)
      let again = try reopen()
      try again.clean()
      let gone = try again.all().items.isEmpty
      XCTAssertEqual(gone, left > 1)
      if gone {
        XCTAssertTrue(try again.grants().grants.isEmpty)
        XCTAssertTrue(try Disk.list(file("notes")).isEmpty)
      }
    }
    for left in 0..<3 {
      try? Disk.remove(folder)
      _ = try create()
      let vault = try reopen(FailingFiles(Disk.system, left: left))
      _ = try? vault.add("new", details: details("a", limits: open), for: recipient)
      let found = try reopen().all().items
      XCTAssertEqual(found.map(\.limits), left == 0 ? [] : [left == 1 ? .strictest : open])
    }
  }

  func testCleaningKeepsEverythingElse() throws {
    let vault = try create()
    let id = try vault.add("one", details: details("a"), for: recipient)
    try vault.record(["line"])
    let before = Set(Disk.files(under: folder).map(\.lastPathComponent))
    for name in [".tmp-1", "records/.tmp-1", "notes/.tmp-1", "history/.tmp-1", "notes/\(Record.newID())"] {
      try Disk.write(Data(), to: file(name))
    }
    // The note of a damaged record holds the only copy of its name.
    try Disk.write(Data(), to: file("records/\(id)"))
    try vault.clean()
    XCTAssertEqual(Set(Disk.files(under: folder).map(\.lastPathComponent)), before)
    XCTAssertEqual(try vault.all().problems.map(\.name), ["a"])
  }

  // MARK: Changes with an unknown result

  func testWarningsAreKeptInOrderAndLimited() throws {
    let vault = try create()
    XCTAssertEqual(vault.maximumUnresolved, 1000)
    vault.maximumUnresolved = 20
    for number in 0..<20 { try vault.remember("n\(number)", created: number) }
    XCTAssertEqual(try vault.remember("last", created: 5000), ["n0"])
    var found = try reopen().unresolved()
    XCTAssertEqual(found.attempts.count, 20)
    XCTAssertEqual(found.attempts.first, "n1")
    XCTAssertEqual(found.attempts.last, "last")
    try vault.forget(["n1", "n2"])
    found = try vault.unresolved()
    XCTAssertEqual(found.attempts.first, "n3")
    XCTAssertTrue(found.damaged.isEmpty)
  }

  func testADamagedWarningIsReported() throws {
    let vault = try create()
    try vault.remember("one")
    let name = try Disk.list(file("records"))[0]
    var data = try Disk.read(file("records/\(name)"))
    data[data.count - 1] ^= 1
    try Disk.write(data, to: file("records/\(name)"))
    XCTAssertEqual(try vault.unresolved().damaged, [name])
  }

  // MARK: Speed and history

  func testListingReadsOnlyWhatChanged() throws {
    let vault = try create()
    let ids = try (0..<5).map { try vault.add("x", details: details("n\($0)"), for: recipient) }
    _ = try vault.all()
    let before = vault.recordsRead
    _ = try vault.all()
    XCTAssertEqual(vault.recordsRead, before)
    var note = try vault.note(ids[2])
    note.used = 1
    try vault.save(note, id: ids[2])
    XCTAssertEqual(try vault.all().items[2].note?.used, 1)
    XCTAssertEqual(vault.recordsRead, before + 1)
  }

  func testHistoryTellsWhatIsMissing() throws {
    let vault = try create()
    try vault.record(["one", "two"])
    XCTAssertEqual(try reopen().history().lines, ["one", "two"])
    XCTAssertTrue(try vault.history().warnings.isEmpty)
    try Disk.remove(file("history/last"))
    XCTAssertEqual(try vault.history().warnings, ["the newest lines may be missing"])
  }
}
