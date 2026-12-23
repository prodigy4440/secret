import Foundation

/// The content or the permissions of a file are wrong. A temporary problem, such as too many open
/// files, must be another error, because deleting a "damaged" entry would then lose a good one.
package struct Damaged: Error { package init() {} }

/// Points where a crash must not lose an entry. Tests stop at each one.
package enum SaveStep: CaseIterable { case written, placed, deleting, deleted }

/// What a file looks like without reading it. Any change to the file changes this.
package struct FileState: Equatable {
  package let file: UInt64, mode: UInt32, links: UInt64, owner: UserID, size: Int64
  /// Seconds and nanoseconds.
  package let modified: [Int], changed: [Int]

  package init(
    file: UInt64, mode: UInt32, links: UInt64, owner: UserID, size: Int64, modified: [Int],
    changed: [Int]
  ) {
    self.file = file
    self.mode = mode
    self.links = links
    self.owner = owner
    self.size = size
    self.modified = modified
    self.changed = changed
  }
}

/// The files of a vault. Each system has its own version, which must refuse files and folders that
/// another user could have written or read, and links.
package protocol Files: Sendable {
  /// Creates the folder if needed, readable only by its owner, and checks one that exists.
  func makeFolder(_ folder: URL) throws
  func checkFolder(_ folder: URL) throws
  /// The names in a folder, in any order.
  func list(_ folder: URL) throws -> [String]
  /// Nil if there is nothing. Describes a link itself, not what it points to.
  func state(_ file: URL) -> FileState?
  /// Throws `Damaged` for a link, for unsafe permissions and for a file over the limit.
  func read(_ file: URL, limit: Int) throws -> Data
  /// The new content is safely on disk before it takes the final name. Without `replacing`, an
  /// existing file is never touched.
  func write(
    _ data: Data, to file: URL, replacing: Bool, reached: (SaveStep) throws -> Void) throws
  /// Adds to the end of a file, and creates it if needed.
  func append(_ data: Data, to file: URL) throws
  /// Replaces anything that already has the new name.
  func rename(_ file: URL, to new: URL) throws
  /// Not safely on disk before `flush`.
  func delete(_ file: URL) throws
  /// Puts new and deleted names of a folder, or the content of a file, safely on disk.
  func flush(_ item: URL) throws
}

extension Files {
  func exists(_ file: URL) -> Bool { state(file) != nil }
}
