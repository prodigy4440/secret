import Foundation

// Not `@testable`, which the release build cannot compile.
import VaultCore

/// Files and folders in memory, with the owner's and other users' permissions. It keeps the rules
/// that `Files` describes, so the same tests can run without any of a system's file calls.
final class MemoryFiles: Files, @unchecked Sendable {
  static let shared = MemoryFiles()

  private struct Item {
    /// Nil for a folder.
    var data: Data?
    var mode: UInt32
    let number: UInt64
    var modified: [Int]
    var changed: [Int]
  }
  private let lock = NSLock()
  private var items: [String: Item] = [:]
  private var ticks = 0

  private func path(_ file: URL) -> String { file.standardizedFileURL.path }
  private func parent(_ path: String) -> String {
    String(path[..<(path.lastIndex(of: "/") ?? path.startIndex)])
  }
  /// Counts up, so that every change can be seen.
  private func now() -> [Int] {
    ticks += 1
    return [Int(Date().timeIntervalSince1970), ticks]
  }
  private func new(_ data: Data?, mode: UInt32) -> Item {
    let time = now()
    return Item(data: data, mode: mode, number: UInt64(ticks), modified: time, changed: time)
  }

  // MARK: For the vault

  func makeFolder(_ folder: URL) throws {
    lock.withLock {
      let path = path(folder)
      if items[path] == nil { items[path] = new(nil, mode: 0o700) }
    }
    try checkFolder(folder)
  }

  func checkFolder(_ folder: URL) throws {
    try lock.withLock {
      guard let item = items[path(folder)], item.data == nil, item.mode & 0o077 == 0 else {
        throw Failure("Unsafe service folder")
      }
    }
  }

  func list(_ folder: URL) throws -> [String] {
    try lock.withLock {
      let folder = path(folder)
      guard let item = items[folder], item.data == nil else { throw Failure("Not a folder") }
      return items.keys.filter { parent($0) == folder }.map { String($0.dropFirst(folder.count + 1)) }
    }
  }

  func state(_ file: URL) -> FileState? {
    lock.withLock {
      items[path(file)].map {
        FileState(
          file: $0.number, mode: $0.mode, links: 1, owner: 0, size: Int64($0.data?.count ?? 0),
          modified: $0.modified, changed: $0.changed)
      }
    }
  }

  func read(_ file: URL, limit: Int) throws -> Data {
    try lock.withLock {
      guard let item = items[path(file)], item.mode & 0o400 != 0 else {
        throw Failure("Cannot read a service file")
      }
      guard let data = item.data, item.mode & 0o077 == 0, data.count <= limit else { throw Damaged() }
      return data
    }
  }

  func write(
    _ data: Data, to file: URL, replacing: Bool, reached: (SaveStep) throws -> Void
  ) throws {
    let temporary = file.deletingLastPathComponent()
      .appendingPathComponent(".tmp-\(UUID().uuidString)")
    try lock.withLock {
      guard let folder = items[parent(path(file))], folder.data == nil else {
        throw Failure("Cannot write a service file")
      }
      items[path(temporary)] = new(data, mode: 0o600)
    }
    defer { lock.withLock { items[path(temporary)] = nil } }
    try reached(.written)
    try lock.withLock {
      guard replacing || items[path(file)] == nil else { throw Failure("That name already exists") }
      if let old = items[path(file)], old.data == nil { throw Failure("Cannot write a service file") }
      items[path(file)] = items[path(temporary)]
      items[path(temporary)] = nil
    }
    try reached(.placed)
  }

  func append(_ data: Data, to file: URL) throws {
    try lock.withLock {
      guard items[parent(path(file))] != nil else { throw Failure("Cannot open the service history") }
      var item = items[path(file)] ?? new(Data(), mode: 0o600)
      guard let old = item.data, item.mode & 0o077 == 0 else { throw Damaged() }
      item.data = old + data
      item.modified = now()
      item.changed = item.modified
      items[path(file)] = item
    }
  }

  func rename(_ file: URL, to new: URL) throws {
    try lock.withLock {
      let (old, new) = (path(file), path(new))
      guard let item = items[old] else { throw Failure("Cannot open the service history") }
      guard item.data != nil || items[new] == nil else { throw Failure("Cannot replace a folder") }
      for (path, item) in items where path == old || path.hasPrefix(old + "/") {
        items[path] = nil
        items[new + path.dropFirst(old.count)] = item
      }
    }
  }

  func place(_ data: Data, to file: URL) throws {
    try write(data, to: file, replacing: true) { _ in }
  }
  func sync(_ folder: URL) throws { try flush(folder) }
  func salvage(_ file: URL, limit: Int) -> Data {
    lock.withLock { items[path(file)]?.data?.prefix(limit) ?? Data() }
  }
  func removeFolder(_ folder: URL) throws {
    try lock.withLock {
      let path = path(folder)
      guard let item = items[path], item.data == nil, !items.keys.contains(where: { parent($0) == path })
      else { throw Failure("Cannot delete a service folder") }
      items[path] = nil
    }
  }

  func delete(_ file: URL) throws {
    try lock.withLock {
      guard items[path(file)]?.data != nil else { throw Failure("Cannot delete a service file") }
      items[path(file)] = nil
    }
  }

  func flush(_ item: URL) throws {
    try lock.withLock {
      guard items[path(item)] != nil else { throw Failure("Cannot save a service folder") }
    }
  }

  // MARK: For tests

  func content(_ file: URL) throws -> Data {
    try lock.withLock {
      guard let data = items[path(file)]?.data else { throw Failure("No such file") }
      return data
    }
  }

  /// Like writing to a file directly: an existing one keeps its permissions, a new one is open.
  func put(_ data: Data, at file: URL) {
    lock.withLock {
      var item = items[path(file)] ?? new(data, mode: 0o644)
      item.data = data
      item.modified = now()
      item.changed = item.modified
      items[path(file)] = item
    }
  }

  /// With everything in it.
  func remove(_ file: URL) throws {
    try lock.withLock {
      let path = path(file)
      guard items[path] != nil else { throw Failure("No such file") }
      items = items.filter { $0.key != path && !$0.key.hasPrefix(path + "/") }
    }
  }

  func setMode(_ file: URL, _ mode: UInt32) -> Bool {
    lock.withLock {
      guard items[path(file)] != nil else { return false }
      items[path(file)]?.mode = mode
      items[path(file)]?.changed = now()
      return true
    }
  }

  func files(under root: URL) -> [URL] {
    lock.withLock {
      items.filter { $0.key.hasPrefix(path(root) + "/") && $0.value.data != nil }
        .map { URL(fileURLWithPath: $0.key) }
    }
  }
}
