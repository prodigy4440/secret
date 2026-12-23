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
  /// Files that exist but cannot be read now, with or without their folder.
  var unreadable: Set<String> = []
  /// How many reads of those still fail. Nil for all.
  var failures: Int?
  /// Nothing can be written to a folder with this name.
  var closed: String?
  /// Everything written to a folder with this name is changed on the way.
  var spoiled: String?

  /// Files with these names are never written. Saves time in tests with thousands of requests, because
  /// each one is flushed.
  var ignored: Set<String> = []

  private func spoil(_ data: Data, _ file: URL) -> Data {
    guard file.deletingLastPathComponent().lastPathComponent == spoiled, let last = data.last else {
      return data
    }
    return data.dropLast() + [last ^ 1]
  }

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
    let folder = file.deletingLastPathComponent().lastPathComponent
    if unreadable.contains(file.lastPathComponent)
      || unreadable.contains(folder + "/" + file.lastPathComponent), failures != 0
    {
      failures = failures.map { $0 - 1 }
      throw Failure("Cannot read a service file")
    }
    return try files.read(file, limit: limit)
  }
  func write(
    _ data: Data, to file: URL, replacing: Bool, reached: (SaveStep) throws -> Void
  ) throws {
    if ignored.contains(file.lastPathComponent) { return }
    try change()
    if file.deletingLastPathComponent().lastPathComponent == closed { throw Full() }
    try files.write(spoil(data, file), to: file, replacing: replacing, reached: reached)
  }
  func place(_ data: Data, to file: URL) throws {
    try change()
    try files.place(spoil(data, file), to: file)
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
    try files.append(spoil(data, file), to: file)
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
