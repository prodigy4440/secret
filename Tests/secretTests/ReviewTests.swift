import XCTest

@testable import VaultCore
@testable import VaultMac
@testable import secret

final class ReviewTests: XCTestCase {
  /// 2026-12-24, 12:00 in Greenwich.
  let noon = Date(timeIntervalSince1970: 1_798_113_600)
  let day = 86400.0

  func review(at now: Date? = nil, _ zone: String = "GMT") -> Review {
    var calendar = Calendar(identifier: .gregorian)
    calendar.timeZone = TimeZone(identifier: zone)!
    return Review(now: now ?? noon, calendar: calendar)
  }

  func entry(
    _ name: String = "app/key", expires: String? = nil, changed: Double = 200, since: Double? = 200,
    used: Double? = nil
  ) -> IsolatedEntry {
    func ago(_ days: Double) -> Int { Int((noon.timeIntervalSince1970 - days * day) * 1000) }
    var entry = IsolatedEntry(name: name, description: "", rule: "", modified: ago(changed), username: nil)
    entry.mode = .ask
    entry.expires = expires
    entry.since = since.map(ago)
    entry.used = used.map(ago)
    return entry
  }

  func rule(
    _ name: String = "app/key", folder: String = "/work/app", ends: Double? = 1
  ) -> AccessRule {
    AccessRule(
      id: UUID(uuidString: "1544995E-EC78-4EE5-8E7C-05DDF49CB1AC")!, agent: .claude,
      workspace: Workspace(path: folder, device: 1, inode: 2), name: name, url: nil, minutes: 0,
      created: ends.map { noon.addingTimeInterval(($0 - 30) * day) },
      expires: ends.map { noon.addingTimeInterval($0 * day) })
  }

  func testLastDayAndTheNext() {
    let review = review()
    XCTAssertEqual(review.days(until: "2026-12-23"), -1)
    XCTAssertEqual(review.days(until: "2026-12-24"), 0)
    XCTAssertEqual(review.days(until: "2027-01-23"), 30)
    XCTAssertEqual(review.days(until: "2027-01-24"), 31)
    for bad in [
      "", "none", "2026-02-29", "2026-13-01", "2026-1-01", "+026-01-01", "2026-12-24\n", "2026-12-2４",
    ] {
      XCTAssertNil(review.days(until: bad), bad)
    }
  }

  func testExpiryDates() {
    var found = review()
    found.add([
      entry("app/passed", expires: "2026-12-23", since: 1),
      entry("app/today", expires: "2026-12-24", since: 1),
      entry("app/tomorrow", expires: "2026-12-25", since: 1),
      entry("app/edge", expires: "2027-01-23", since: 1),
      entry("app/later", expires: "2027-01-24", since: 1), entry("app/none", since: 1),
    ])
    XCTAssertEqual(found.dates.map(\.name), ["app/passed", "app/today", "app/tomorrow", "app/edge"])
    XCTAssertEqual(found.dates.map(\.expired), [true, false, false, false])
    XCTAssertEqual(
      Array(found.lines(home: "/Users/me").prefix(5)),
      [
        "Expiry dates", "  Expired         app/passed    2026-12-23",
        "  Soon            app/today     2026-12-24, today",
        "  Soon            app/tomorrow  2026-12-25, in 1 day",
        "  Soon            app/edge      2027-01-23, in 30 days",
      ])
    XCTAssertTrue(found.unreadable.isEmpty)
    // Nobody knows what such a date means.
    found.add([entry("app/odd", expires: "someday")])
    XCTAssertEqual(found.unreadable.count, 1)
  }

  /// At this moment, it is the 24th in Greenwich, the 25th in Kiritimati and the 23rd in Honolulu.
  func testTimeZones() {
    let early = noon.addingTimeInterval(-3 * 3600)
    XCTAssertEqual(review(at: early, "Pacific/Kiritimati").days(until: "2026-12-24"), 0)
    XCTAssertEqual(review(at: noon, "Pacific/Kiritimati").days(until: "2026-12-24"), -1)
    XCTAssertEqual(review(at: early, "Pacific/Honolulu").days(until: "2026-12-24"), 1)
    // A day with 23 hours, in a zone that skips midnight.
    let santiago = Date(timeIntervalSince1970: 1_788_667_200)  // 2026-09-06, 04:00 in Greenwich
    XCTAssertEqual(review(at: santiago, "America/Santiago").days(until: "2026-09-07"), 1)
  }

  func testLeapDay() {
    let leap = Date(timeIntervalSince1970: 1_835_438_400)  // 2028-02-29, 12:00
    XCTAssertEqual(review(at: leap).days(until: "2028-02-29"), 0)
    XCTAssertEqual(review(at: leap.addingTimeInterval(day)).days(until: "2028-02-29"), -1)
    XCTAssertEqual(review(at: leap.addingTimeInterval(-day)).days(until: "2028-03-01"), 2)
  }

  func testUnusedNeedsAllThree() {
    let review = review()
    XCTAssertTrue(review.isUnused(entry(changed: 91, since: 91)))
    XCTAssertTrue(review.isUnused(entry(changed: 91, since: 91, used: 91)))
    XCTAssertFalse(review.isUnused(entry(changed: 90, since: 91, used: 91)))
    XCTAssertFalse(review.isUnused(entry(changed: 91, since: 90, used: 91)))
    XCTAssertFalse(review.isUnused(entry(changed: 91, since: 91, used: 90)))
    XCTAssertFalse(review.isUnused(entry(since: nil)))
  }

  func testUnusedLines() {
    var found = review()
    found.add([entry("b/unused"), entry("a/used", used: 100), entry("c/recent", used: 3)])
    XCTAssertEqual(
      found.lines(home: "/Users/me"),
      [
        "Not used for 90 days", "  b/unused  no use recorded since 2026-06-07",
        "  a/used    last used 2026-09-15",
      ])
  }

  func testYoungRecording() {
    for (oldest, known) in [(90.0, true), (91.0, false)] {
      var found = review()
      found.add([entry(changed: 1, since: 5), entry(changed: 1, since: oldest)])
      XCTAssertEqual(found.recordedSince != nil, known)
      XCTAssertEqual(
        found.lines(home: "/"),
        ["Nothing needs attention"] + (known ? ["", "Last use is known only since 2026-09-25"] : []))
    }
  }

  func testLastBackupTimeFromHistory() {
    let history = Data(
      """
      2026-12-20T10:00:00Z backup app/one attempt
      2026-12-20T10:00:01Z backup app/one success
      2026-12-22T09:30:00Z backup app/two success
      2026-12-23T08:00:00Z use app/two success
      """.utf8)
    XCTAssertEqual(
      Review.lastBackupTime(in: history), ISO8601DateFormatter().date(from: "2026-12-22T09:30:00Z"))
    // An attempt that never succeeded, and a non-backup action, do not count.
    XCTAssertNil(Review.lastBackupTime(in: Data("2026-12-20T10:00:00Z backup app/x attempt".utf8)))
    XCTAssertNil(Review.lastBackupTime(in: Data("2026-12-23T08:00:00Z use app/x success".utf8)))
    XCTAssertNil(Review.lastBackupTime(in: Data()))
  }

  func testLastBackupTimeFromMergedHistory() {
    // When the isolated service is present, history() merges the two logs and appends a source marker
    // to every line, so the result token is no longer last. The latest backup must still be found.
    let merged = mergeHistory(
      Data("2026-12-20T10:00:00Z backup app/one success\n".utf8),
      Data("2026-12-21T11:00:00Z backup app/two success\n".utf8))
    XCTAssertEqual(
      Review.lastBackupTime(in: merged), ISO8601DateFormatter().date(from: "2026-12-21T11:00:00Z"))
    // The exact marker strings, in case merging changes.
    for marker in [" (your account)", " (service)"] {
      let line = "2026-12-22T09:30:00Z backup app/one success" + marker
      XCTAssertEqual(
        Review.lastBackupTime(in: Data(line.utf8)),
        ISO8601DateFormatter().date(from: "2026-12-22T09:30:00Z"), marker)
    }
  }

  func testBackupLine() {
    var noBackup = review()
    noBackup.hasCredentials = true
    XCTAssertTrue(
      noBackup.lines(home: "/").contains("No backup recorded. Run secret backup to make one."),
      noBackup.lines(home: "/").joined(separator: "|"))

    var found = review()
    found.hasCredentials = true
    found.noteBackup(
      noon.addingTimeInterval(-10 * day), changedAmong: [entry(changed: 5), entry(changed: 50)])
    let lines = found.lines(home: "/")
    XCTAssertTrue(
      lines.contains { $0.hasPrefix("Last backup on ") && $0.contains("1 credential changed since") },
      lines.joined(separator: "|"))

    // No credentials: nothing to say about backups.
    var empty = review()
    empty.noteBackup(nil, changedAmong: [])
    XCTAssertFalse(empty.lines(home: "/").contains { $0.contains("backup") })
  }

  func testDamagedSettingsAreNamed() {
    var found = review()
    found.add([entry(since: nil)])
    XCTAssertEqual(found.unreadable.count, 1)
    let text = found.lines(home: "/").joined(separator: "\n")
    XCTAssertTrue(text.contains("secret edit app/key --"), text)
    XCTAssertFalse(text.contains("Nothing needs attention"))
    // Only a safe name goes into a command.
    var odd = review()
    odd.add([entry("a;touch x\u{1B}[2J", since: nil)])
    let shown = odd.lines(home: "/").joined()
    XCTAssertFalse(shown.contains("\u{1B}") || shown.contains("edit a"), shown)
  }

  func reasons(_ rule: AccessRule, _ folder: Review.Folder = .present, _ names: Set<String>? = ["app/key"])
    -> [Review.Reason]
  {
    var found = review()
    found.add([rule], isolated: false, names: names) { _ in folder }
    return found.access.first?.reasons ?? []
  }

  func testAccess() {
    XCTAssertEqual(reasons(rule()), [])
    // It ends at that moment, not after it.
    XCTAssertEqual(reasons(rule(ends: 0)), [.expired])
    XCTAssertEqual(reasons(rule(ends: 1 / day)), [])
    XCTAssertEqual(reasons(rule(ends: nil)), [.noEnd])
    XCTAssertEqual(reasons(rule(), .gone), [.noFolder])
    XCTAssertEqual(reasons(rule(), .replaced), [.noFolder])
    XCTAssertEqual(reasons(rule(), .present, []), [.noCredential])
    XCTAssertEqual(reasons(rule(ends: -1), .gone, []), [.expired, .noFolder, .noCredential])
    // Unknown is not missing.
    XCTAssertEqual(reasons(rule(), .present, nil), [])
    XCTAssertEqual(reasons(rule(), .unknown), [])
    var found = review()
    found.add([rule()], isolated: true, names: nil) { _ in .unknown }
    XCTAssertEqual(found.unreadable.count, 1)
  }

  func testFolders() throws {
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: folder) }
    var info = stat()
    XCTAssertEqual(stat(folder.path, &info), 0)
    func state(_ path: String, inode: UInt64? = nil) -> Review.Folder {
      Review.Folder(Workspace(path: path, device: 0, inode: inode ?? info.st_ino))
    }
    XCTAssertEqual(state(folder.path), .present)
    XCTAssertEqual(state(folder.path, inode: 1), .replaced)
    XCTAssertEqual(state(folder.path + "/none"), .gone)
    // Never about another folder than the one that is shown.
    XCTAssertEqual(state(folder.path + "\0/none"), .gone)
    XCTAssertEqual(state("."), .gone)
    let file = folder.appendingPathComponent("file")
    try Data().write(to: file)
    XCTAssertEqual(state(file.path + "/below"), .gone)
    let locked = folder.appendingPathComponent("locked")
    try FileManager.default.createDirectory(
      at: locked, withIntermediateDirectories: true, attributes: [.posixPermissions: 0])
    XCTAssertEqual(state(locked.path + "/below"), .unknown)
  }

  func testAccessLines() {
    var found = review()
    found.add([rule(folder: "/Users/me/app", ends: -2)], isolated: true, names: ["app/key"]) { _ in .present }
    found.add([rule(folder: "/Users/meadow")], isolated: false, names: []) { _ in .replaced }
    XCTAssertEqual(
      found.lines(home: "/Users/me"),
      [
        "Agent access",
        "  Expired                   claude  app/key  ~/app          since 2026-12-22",
        "                            secret access revoke 1544995E-EC78-4EE5-8E7C-05DDF49CB1AC",
        "  No folder, no credential  claude  app/key  /Users/meadow  something else is there now",
        "                            secret access revoke 1544995E-EC78-4EE5-8E7C-05DDF49CB1AC",
      ])
  }

  func testHiddenTextIsShownPlainly() {
    var found = review()
    let folder = "/work/\u{1B}[2J\u{202E}\n  Expired  $(touch x) `x` é"
    found.add([rule(folder: folder, ends: nil)], isolated: false, names: ["app/key"]) { _ in .present }
    let lines = found.lines(home: "/")
    XCTAssertEqual(lines.count, 3)
    XCTAssertTrue(lines.joined().utf8.allSatisfy { (0x20...0x7E).contains($0) }, "\(lines)")
    XCTAssertTrue(lines[1].contains(#""/work/\u{1B}[2J\u{202E}\u{A}  Expired"#), lines[1])
    XCTAssertEqual(
      lines[2].trimmingCharacters(in: .whitespaces),
      "secret access revoke 1544995E-EC78-4EE5-8E7C-05DDF49CB1AC")
    // One long name must not push the others out of sight.
    found.add([rule(String(repeating: "n", count: 5000), ends: nil)], isolated: false, names: nil) { _ in
      .present
    }
    XCTAssertTrue(found.lines(home: "/").allSatisfy { $0.count < 600 })
  }

  func testLoginKeychainAndNoVault() {
    var found = review()
    found.loginCredentials = 1
    XCTAssertEqual(
      found.lines(home: "/"),
      [
        "Nothing needs attention", "",
        "1 credential is in the login Keychain, which records no dates or use.",
        "To move it, run secret vault import",
      ])
    // Nothing can move into a vault that does not answer.
    found.vault = .unreadable
    XCTAssertEqual(
      found.lines(home: "/").last, "1 credential is in the login Keychain, which records no dates or use.")
    found.loginCredentials = 3
    found.vault = .missing
    XCTAssertEqual(
      Array(found.lines(home: "/").suffix(2)),
      [
        "3 credentials are in the login Keychain, which records no dates or use.",
        "Expiry dates and last use need the vault. To set it up, run secret service install",
      ])
  }

  /// Nothing may tell which one is a decoy, and the service does not say so either.
  func testJSON() throws {
    var found = review()
    found.add([entry("app/key", expires: "2026-12-20", used: 100)])
    found.add([rule(ends: -2)], isolated: true, names: ["app/key"]) { _ in .present }
    found.loginCredentials = 2
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    XCTAssertEqual(
      String(decoding: try encoder.encode(found), as: UTF8.self),
      #"{"access":[{"agent":"claude","expires":"2026-12-22T12:00:00Z","folder":"/work/app","#
        + #""id":"1544995E-EC78-4EE5-8E7C-05DDF49CB1AC","isolated":true,"kind":"metadata","name":"app/key","#
        + #""reasons":["expired"]}],"dates":[{"expired":true,"expires":"2026-12-20","name":"app/key"}],"#
        + #""loginCredentials":2,"unreadable":[],"#
        + #""unused":[{"lastUsed":"2026-09-15T12:00:00Z","name":"app/key","since":"2026-06-07T12:00:00Z"}],"#
        + #""vault":"ready"}"#)
  }
}
