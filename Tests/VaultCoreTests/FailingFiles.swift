import Foundation

@testable import VaultCore

/// Files on a disk that is full, or a computer that stops, after some changes.
final class FailingFiles: Files, @unchecked Sendable {
  struct Full: Error {}

  let files: any Files
  /// How many changes still work. Nil for no limit.
  var left: Int?
  private(set) var changes = 0
  private(set) var flushed: [String] = []
  /// Files that exist but cannot be read now.
  var unreadable: Set<String> = []

  init(_ files: any Files, left: Int? = nil) {
    self.files = files
    self.left = left
  }

  private func change() throws {
    if left == 0 { throw Full() }
    left = left.map { $0 - 1 }
    changes += 1
  }

  func makeFolder(_ folder: URL) throws {
    if files.state(folder) == nil { try change() }
    try files.makeFolder(folder)
  }
  func checkFolder(_ folder: URL) throws { try files.checkFolder(folder) }
  func list(_ folder: URL) throws -> [String] { try files.list(folder) }
  func state(_ file: URL) -> FileState? { files.state(file) }
  func read(_ file: URL, limit: Int) throws -> Data {
    if unreadable.contains(file.lastPathComponent) { throw Failure("Cannot read a service file") }
    return try files.read(file, limit: limit)
  }
  func write(
    _ data: Data, to file: URL, replacing: Bool, reached: (SaveStep) throws -> Void
  ) throws {
    try change()
    try files.write(data, to: file, replacing: replacing, reached: reached)
  }
  func place(_ data: Data, to file: URL) throws {
    try change()
    try files.place(data, to: file)
  }
  func sync(_ folder: URL) throws {
    try change()
    try files.sync(folder)
  }
  func salvage(_ file: URL, limit: Int) -> Data { files.salvage(file, limit: limit) }
  func removeFolder(_ folder: URL) throws {
    try change()
    try files.removeFolder(folder)
  }
  func append(_ data: Data, to file: URL) throws {
    // A full disk can take a part of it.
    if left == 0 { try? files.append(data.prefix(data.count / 2), to: file) }
    try change()
    try files.append(data, to: file)
  }
  func rename(_ file: URL, to new: URL) throws {
    try change()
    try files.rename(file, to: new)
  }
  func delete(_ file: URL) throws {
    try change()
    try files.delete(file)
  }
  func flush(_ item: URL) throws {
    try files.flush(item)
    flushed.append(item.lastPathComponent)
  }
}
