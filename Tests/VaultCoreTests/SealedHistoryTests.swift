import XCTest

@testable import VaultCore

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

final class SealedHistoryTests: XCTestCase {
  private var root: URL!
  private let key = SymmetricKey(size: .bits256)

  override func setUpWithError() throws {
    root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try Disk.system.makeFolder(root)
  }
  override func tearDownWithError() throws { try Disk.remove(root) }

  private var folder: URL { root.appendingPathComponent("history") }
  private func file(_ name: String) -> URL { folder.appendingPathComponent(name) }
  private func history(limit: Int = 4_194_304, files: (any Files)? = nil) -> SealedHistory {
    SealedHistory(folder: folder, files: files ?? Disk.system, key: key, partLimit: limit)
  }
  /// The first line of a part, then its encrypted lines.
  private func rows(_ part: String) throws -> [Data] {
    try Disk.read(file(part)).split(separator: 10).map { Data($0) }
  }
  private func save(_ rows: [Data], _ part: String) throws {
    try Disk.write(rows.reduce(into: Data()) { $0 += $1 + [10] }, to: file(part))
  }
  private func parts() throws -> [String] {
    try Disk.list(folder).filter { Int($0) != nil }.sorted { Int($0)! < Int($1)! }
  }

  func testLinesComeBackInOrderAndAreNotReadable() throws {
    XCTAssertEqual(try history().read(), SealedHistory.Report())
    try history().add(["one made-up"])
    try history().add(["two made-up", "three with  spaces "])
    let report = try history().read()
    XCTAssertEqual(report.lines, ["one made-up", "two made-up", "three with  spaces "])
    XCTAssertTrue(report.isComplete)
    XCTAssertEqual(try parts(), ["1"])
    for file in Disk.files(under: root) {
      XCTAssertNil(try Disk.read(file).range(of: Data("made-up".utf8)))
    }
    XCTAssertThrowsError(try history().add(["a\nb"]))
  }

  func testMissingLinesAreNoticed() throws {
    try history().add(["1", "2", "3", "4", "5"])
    let all = try rows("1")
    // From the middle, from the start and from the end.
    for (removed, missing) in [(2..<4, 2), (1..<2, 1), (4..<6, 2)] {
      var rows = all
      rows.removeSubrange(removed)
      try save(rows, "1")
      let report = try history().read()
      XCTAssertEqual(report.missing, missing, "\(removed)")
      XCTAssertEqual(report.damaged, 0, "\(removed)")
      XCTAssertEqual(report.lines.count, 5 - missing)
    }
    // Still noticed after more lines were added.
    try save(Array(all.dropLast(2)), "1")
    try history().add(["6"])
    let report = try history().read()
    XCTAssertEqual(report.lines, ["1", "2", "3", "6"])
    XCTAssertEqual(report.missing, 2)
  }

  func testChangedAndExchangedLinesAreNoticed() throws {
    try history().add(["1", "2", "3"])
    let all = try rows("1")
    var rows = all
    rows[2][20] ^= 1
    try save(rows, "1")
    var report = try history().read()
    XCTAssertEqual(report.lines, ["1", "3"])
    XCTAssertEqual(report.damaged, 1)
    XCTAssertEqual(report.missing, 0)

    rows = all
    rows.swapAt(1, 2)
    try save(rows, "1")
    XCTAssertFalse(try history().read().isComplete)

    try save(all + [all[1]], "1")
    XCTAssertFalse(try history().read().isComplete)

    // A line of another history that has the same number.
    try save(all, "1")
    let other = SealedHistory(folder: root.appendingPathComponent("other"), files: Disk.system, key: key)
    try other.add(["1", "x"])
    let foreign = try Disk.read(root.appendingPathComponent("other/1")).split(separator: 10)
    rows = all
    rows[2] = Data(foreign[2])
    try save(rows, "1")
    report = try history().read()
    XCTAssertEqual(report.lines, ["1", "x", "3"])
    XCTAssertEqual(report.damaged, 1)
  }

  func testAMissingPartOrEndIsNoticed() throws {
    try history().add(["1", "2"])
    try Disk.remove(file("last"))
    XCTAssertTrue(try history().read().unknownEnd)
    XCTAssertEqual(try history().read().lines, ["1", "2"])
    // Going on does not hide it.
    try history().add(["3"])
    var report = try history().read()
    XCTAssertEqual(report.lines, ["1", "2", "3"])
    XCTAssertFalse(report.isComplete)

    try Disk.remove(file("1"))
    XCTAssertGreaterThan(try history().read().missing, 0)
    try history().add(["4"])
    report = try history().read()
    XCTAssertEqual(report.lines, ["4"])
    XCTAssertGreaterThan(report.missing, 0)
  }

  func testOldPartsAreRemovedAndTheRestIsComplete() throws {
    let text = String(repeating: "x", count: 100)
    for number in 1...60 { try history(limit: 2000).add(["\(number) \(text)"]) }
    let parts = try parts()
    XCTAssertEqual(parts.count, 2)
    XCTAssertGreaterThan(Int(parts[0])!, 2)
    let report = try history(limit: 2000).read()
    XCTAssertTrue(report.isComplete, "\(report)")
    XCTAssertEqual(report.lines.last, "60 \(text)")
    for part in parts { XCTAssertLessThan(try Disk.read(file(part)).count, 2000) }
    // Removing the older of the two is noticed.
    try Disk.remove(file(parts[0]))
    XCTAssertGreaterThan(try history(limit: 2000).read().missing, 0)
  }

  func testADamagedPartIsReportedAndANewOneStarts() throws {
    try history().add(["1", "2"])
    var data = try Disk.read(file("1"))
    data[5] ^= 1
    try Disk.write(data, to: file("1"))
    try history().add(["3"])
    let report = try history().read()
    XCTAssertEqual(report.lines, ["3"])
    XCTAssertFalse(report.isComplete)
    XCTAssertEqual(try parts(), ["1", "2"])
  }

  /// A line counts only if `add` returned. What came before must stay, whatever fails.
  func testAFullDiskLosesNoEarlierLine() throws {
    let text = String(repeating: "x", count: 100)
    for limit in [600, 4_194_304] {
      for left in 0..<4 {
        try? Disk.remove(folder)
        for number in 1...3 { try history(limit: limit).add(["\(number) \(text)"]) }
        let before = try history(limit: limit).read().lines
        let failed =
          (try? history(limit: limit, files: FailingFiles(Disk.system, left: left)).add(["4 \(text)"])) == nil
        var report = try history(limit: limit).read()
        XCTAssertTrue(report.lines.starts(with: before), "\(limit) \(left)")
        XCTAssertEqual(report.missing, 0, "\(limit) \(left)")
        if !failed { XCTAssertTrue(report.lines.contains("4 \(text)")) }
        try history(limit: limit).add(["5 \(text)"])
        report = try history(limit: limit).read()
        XCTAssertEqual(report.lines.last, "5 \(text)")
        XCTAssertEqual(report.missing, 0, "\(limit) \(left)")
      }
    }
  }
}
