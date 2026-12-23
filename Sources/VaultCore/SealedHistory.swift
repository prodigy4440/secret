#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
import Foundation

/// The encrypted history of one user. Lines are added at the end of the newest part. Every line has a
/// number and a check over the line before it, and the latest number is also kept outside the parts,
/// so missing, exchanged and changed lines are noticed.
struct SealedHistory {
  /// What was found when reading.
  struct Report: Equatable {
    var lines: [String] = []
    /// Lines that cannot be opened.
    var damaged = 0
    /// Lines that are gone, including whole parts.
    var missing = 0
    /// The file that tells where the history ends is gone or damaged.
    var unknownEnd = false
    var isComplete: Bool { damaged == 0 && missing == 0 && !unknownEnd }
  }
  /// Where the history ends. `part` and `start` tell where it begins, because old parts are removed.
  private struct End: Codable {
    var part: Int
    var start: Int
    var number: Int
    var check: String

    static let fields: Set = ["check", "number", "part", "start"]
  }
  private struct Entry {
    let number: Int, check: String, text: String
    /// What the next line has to contain.
    let next: String
  }

  /// The same for every vault, because there is one such file.
  private static let endID = String(repeating: "0", count: 32)
  static let noCheck = String(repeating: "0", count: 32)

  let folder: URL
  let files: any Files
  let key: SymmetricKey
  /// Small, because every use reads the newest part. All parts together hold about 8 MB of text, which
  /// takes three times as much space when it is encrypted line by line.
  var partLimit = 1_048_576
  static let maximumParts = 24

  private var endFile: URL { folder.appendingPathComponent("last") }
  private func part(_ number: Int) -> URL { folder.appendingPathComponent("\(number)") }
  private static func id(_ part: Int) -> String {
    let digits = String(part)
    return String(repeating: "0", count: max(0, 32 - digits.count)) + digits
  }
  private static func line(_ part: Int) -> Data {
    Record.line(Record.Line(kind: .history, id: id(part)))
  }

  // MARK: Adding

  /// Returns only after the lines are safely on disk.
  func add(_ texts: [String]) throws {
    guard !texts.isEmpty else { return }
    // Bytes, because Swift treats some pairs that contain a newline as one other character.
    guard
      texts.allSatisfy({ $0.utf8.count <= 65_536 && !$0.utf8.contains(10) && !$0.utf8.contains(0) })
    else { throw Failure("Not a line for the history") }
    try files.makeFolder(folder)
    var parts = try parts()
    var end = try continued(parts)
    var rest = texts[...]
    while !rest.isEmpty {
      // Nothing in a part whose first line is damaged can be opened, so do not add to it.
      if let current = parts.last, let old = try content(current), old.starts(with: Self.line(current)) {
        let data = try lines(&rest, part: current, size: old.count, &end)
        if old.last != 10 {
          // The computer stopped while a line was written, which therefore never counted.
          let whole = old[...(old.lastIndex(of: 10) ?? old.startIndex)]
          try files.write(whole + data, to: part(current), replacing: true) { _ in }
        } else if !data.isEmpty {
          try files.append(data, to: part(current))
          try files.flush(part(current))
        }
      }
      if !rest.isEmpty {
        let new = max((parts.last ?? 0) + 1, end.part)
        let line = Self.line(new)
        let data = try lines(&rest, part: new, size: line.count, &end)
        try files.write(line + data, to: part(new), replacing: false) { _ in }
        parts.append(new)
      }
    }
    if parts.count > Self.maximumParts {
      end.part = parts[parts.count - Self.maximumParts]
      end.start = try first(end.part) ?? end.start
    }
    try save(end)
    for old in parts where old < end.part { try? files.delete(part(old)) }
  }

  /// Encrypts as many lines as fit in a part, and removes them from `rest`. A new part takes at least
  /// one.
  private func lines(_ rest: inout ArraySlice<String>, part: Int, size: Int, _ end: inout End) throws
    -> Data
  {
    var data = Data()
    let line = Self.line(part)
    while let text = rest.first {
      let content = Data("\(end.number + 1) \(end.check) \(text)".utf8)
      let row = try Record.seal(content, line: line, key: key).base64EncodedData() + [10]
      guard size + data.count + row.count < partLimit || (size == line.count && data.isEmpty) else {
        break
      }
      data += row
      end.number += 1
      end.check = Self.check(content)
      rest.removeFirst()
    }
    return data
  }

  private func save(_ end: End) throws {
    try files.write(
      Record.seal(Record.encode(end), .last, id: Self.endID, key: key), to: endFile, replacing: true
    ) { _ in }
  }

  /// Where to go on. If the end was cut off or is not known, a gap stays in the numbers, so that it is
  /// still noticed later.
  private func continued(_ parts: [Int]) throws -> End {
    let saved: End?
    do { saved = try end() } catch is Damaged { saved = nil }
    var last: Entry?
    for part in parts.reversed() where last == nil {
      last = try rows(part)?.reversed().lazy.compactMap { entry($0, in: part) }.first
    }
    guard let saved else {
      guard let first = parts.first else {
        // Saved before the first line, so that a crash in between does not look like a loss.
        let new = End(part: 1, start: 1, number: 0, check: Self.noCheck)
        try save(new)
        return new
      }
      return End(
        part: first, start: try self.first(first) ?? 1, number: (last?.number ?? 0) + 1,
        check: last?.next ?? Self.noCheck)
    }
    guard let last, last.number > saved.number else { return saved }
    return End(part: saved.part, start: saved.start, number: last.number, check: last.next)
  }

  // MARK: Reading

  func read() throws -> Report {
    var report = Report()
    guard files.exists(folder) else { return report }
    try files.checkFolder(folder)
    let parts = try parts()
    let end: End?
    do { end = try self.end() } catch is Damaged { end = nil }
    guard end != nil || !parts.isEmpty else { return report }
    report.unknownEnd = end == nil
    var expected = end?.start
    var check: String?
    /// Damaged lines since the last good one. They explain a gap in the numbers.
    var unread = 0
    for part in parts where part >= end?.part ?? 0 {
      let rows = try rows(part)
      for row in rows ?? [] {
        guard let entry = entry(row, in: part) else {
          unread += 1
          continue
        }
        if let expected, entry.number != expected {
          report.missing += max(0, entry.number - expected - unread)
          if entry.number < expected { report.damaged += 1 }
        } else if let check, unread == 0, entry.check != check {
          report.damaged += 1
        }
        report.damaged += unread
        unread = 0
        report.lines.append(entry.text)
        expected = max(entry.number + 1, expected ?? 0)
        check = entry.next
      }
      if rows == nil { report.damaged += 1 }
    }
    report.damaged += unread
    // The newest line is the only one without another line that proves it.
    if let end, let expected, end.number + 1 == expected, unread == 0, let check, check != end.check {
      report.damaged += 1
    }
    if let end, let expected { report.missing += max(0, end.number + 1 - expected - unread) }
    return report
  }

  private func parts() throws -> [Int] {
    guard files.exists(folder) else { return [] }
    return try files.list(folder).compactMap { name in
      Int(name).flatMap { $0 > 0 && String($0) == name ? $0 : nil }
    }.sorted()
  }

  private func end() throws -> End {
    guard files.exists(endFile) else { throw Damaged() }
    let content = try Record.open(
      files.read(endFile, limit: Wire.limit), .last, id: Self.endID, key: key)
    let end = try Record.decode(End.self, from: content, fields: End.fields)
    guard end.part > 0, end.start > 0, end.number >= end.start - 1 else { throw Damaged() }
    return end
  }

  private func first(_ part: Int) throws -> Int? {
    try rows(part)?.lazy.compactMap { entry($0, in: part) }.first?.number
  }

  /// The encrypted lines. Nil if none can be opened, because the first line of the part is wrong.
  private func rows(_ part: Int) throws -> [Data]? {
    let line = Self.line(part)
    guard let data = try content(part), data.starts(with: line) else { return nil }
    var lines = data.dropFirst(line.count).split(separator: 10)
    // Not finished, so it never counted. If it did, the saved end tells.
    if data.last != 10 { lines.removeLast() }
    return lines
  }

  /// Nil if the file itself is damaged.
  private func content(_ part: Int) throws -> Data? {
    // One long line can exceed the limit.
    do { return try files.read(self.part(part), limit: partLimit + 262_144) } catch is Damaged {
      return nil
    }
  }

  private func entry(_ row: Data, in part: Int) -> Entry? {
    guard let box = Data(base64Encoded: Data(row)),
      let content = try? Record.open(box, line: Self.line(part), key: key)
    else { return nil }
    let fields = content.split(separator: 32, maxSplits: 2, omittingEmptySubsequences: false)
    guard fields.count == 3, let number = Int(String(decoding: fields[0], as: UTF8.self)) else {
      return nil
    }
    return Entry(
      number: number, check: String(decoding: fields[1], as: UTF8.self),
      text: String(decoding: fields[2], as: UTF8.self), next: Self.check(content))
  }

  private static func check(_ content: Data) -> String {
    SHA256.hash(data: content).prefix(16).map { String(format: "%02x", $0) }.joined()
  }
}
