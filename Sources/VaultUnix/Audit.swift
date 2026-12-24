import Foundation
import VaultCore

/// The history in the user's own folder. The service keeps another one.
package final class Audit {
  private var pending: [(String, String)] = []
  package init() {}
  package func begin(_ action: String, _ name: String, native: Bool) throws {
    let label = (native ? "native/" : "") + action
    try Self.record(label, name, "attempt")
    pending.append((label, name))
  }
  package func finish(_ result: String) {
    for (action, name) in pending {
      do { try Self.record(action, name, result) } catch {
        try? FileHandle.standardError.write(
          contentsOf: Data("Warning: audit outcome could not be recorded\n".utf8))
      }
    }
    pending.removeAll()
  }
  #if FIXTURE
    package static let directory = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
      .appendingPathComponent("audit")
  #else
    package static let directory = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(
      ".local/state/secret")
  #endif
  static let path = directory.appendingPathComponent("audit.log").path
  private static func verify(_ fd: Int32) throws {
    var st = stat()
    guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_nlink == 1,
      st.st_uid == getuid(), st.st_mode & 0o077 == 0
    else { throw Failure("Unsafe audit log") }
  }

  package static func history() throws -> Data {
    let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
    if fd < 0 && errno == ENOENT { return Data() }
    guard fd >= 0 else { throw Failure("Cannot read audit log") }
    let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    defer { try? file.close() }
    try verify(fd)
    return try file.readToEnd() ?? Data()
  }

  package static var hasHistory: Bool { access(path, F_OK) == 0 }
  package static func deleteHistory() throws {
    guard unlink(path) == 0 else { throw Failure("Could not delete \(path)") }
  }

  private static func record(_ action: String, _ name: String, _ result: String) throws {
    try validate(name)
    try FileManager.default.createDirectory(
      at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0o600)
    guard fd >= 0 else { throw Failure("Cannot open audit log") }
    defer { close(fd) }
    try verify(fd)
    let line = "\(ISO8601DateFormatter().string(from:Date())) \(action) \(name) \(result)\n"
    guard write(fd, line, line.utf8.count) == line.utf8.count else {
      throw Failure("Audit write failed")
    }
  }
}

/// Lets one command at a time change credentials. Two moves could otherwise each delete the copy
/// that the other one is relying on. Ends with the process.
package enum ChangeLock {
  package static func take() throws {
    try FileManager.default.createDirectory(
      at: Audit.directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let path = Audit.directory.appendingPathComponent("changes.lock").path
    let fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0o600)
    guard fd >= 0 else { throw Failure("Cannot open \(path)") }
    for _ in 0..<20 {
      if flock(fd, LOCK_EX | LOCK_NB) == 0 { return }
      usleep(100_000)
    }
    close(fd)
    throw Failure("Another secret command is changing credentials. Finish it, then try again")
  }
}
