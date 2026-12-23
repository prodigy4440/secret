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
  /// Two parts of this size keep recent history without filling the disk.
  var partLimit = 4_194_304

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
    guard texts.allSatisfy({ !$0.contains("\n") && !$0.contains("\0") }) else {
      throw Failure("Not a line for the history")
    }
    try files.makeFolder(folder)
    let parts = try parts()
    var (end, isNew) = try continued(parts)
    var current = max(parts.last ?? 0, end.part)
    var data = Data()
    func lines(for part: Int, _ end: inout End) throws -> Data {
      try texts.reduce(into: Data()) { data, text in
        end.number += 1
        let content = Data("\(end.number) \(end.check) \(text)".utf8)
        end.check = Self.check(content)
        data += try Record.seal(content, line: Self.line(part), key: key).base64EncodedData() + [10]
      }
    }
    var next = end
    if current > 0 { data = try lines(for: current, &next) }
    // Nothing in a part whose first line is damaged can be opened, so do not add to it.
    let isUsable = try parts.last == current && rows(current) != nil
    if isUsable, let size = files.state(part(current))?.size, size + Int64(data.count) < partLimit {
      // A line that a crash cut short must not swallow the next one.
      try files.append(Data([10]) + data, to: part(current))
      try files.flush(part(current))
      end = next
    } else {
      current += 1
      let start = end.number + 1
      data = try lines(for: current, &end)
      try files.write(Self.line(current) + data, to: part(current), replacing: false) { _ in }
      if isNew {
        (end.part, end.start) = (current, start)
      } else if parts.count > 1 {
        (end.part, end.start) = (parts[parts.count - 1], try first(parts[parts.count - 1]) ?? start)
      }
    }
    try files.write(
      Record.seal(Record.encode(end), .last, id: Self.endID, key: key), to: endFile, replacing: true
    ) { _ in }
    for old in parts where old < end.part { try? files.delete(part(old)) }
  }

  /// Where to go on. If the end was cut off or is not known, a gap stays in the numbers, so that it is
  /// still noticed later.
  private func continued(_ parts: [Int]) throws -> (end: End, isNew: Bool) {
    let saved: End?
    do { saved = try end() } catch is Damaged { saved = nil }
    var last: Entry?
    for part in parts.reversed() where last == nil {
      last = try rows(part)?.reversed().lazy.compactMap { entry($0, in: part) }.first
    }
    guard let saved else {
      guard let first = parts.first else {
        return (End(part: 0, start: 1, number: 0, check: Self.noCheck), true)
      }
      let number = last?.number ?? 0
      return (
        End(
          part: first, start: try self.first(first) ?? 1, number: number + 1,
          check: last?.next ?? Self.noCheck), false
      )
    }
    guard let last, last.number > saved.number else { return (saved, false) }
    return (
      End(part: saved.part, start: saved.start, number: last.number, check: last.next), false
    )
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
    let data: Data
    // A little more than the limit, because the last lines are added before the size is known.
    do { data = try files.read(self.part(part), limit: partLimit + Wire.limit) } catch is Damaged {
      return nil
    }
    let line = Self.line(part)
    guard data.starts(with: line) else { return nil }
    return data.dropFirst(line.count).split(separator: 10)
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
