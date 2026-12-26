import Foundation
import VaultCore

extension Workspace {
  package static func current() throws -> Workspace {
    let path = FileManager.default.currentDirectoryPath
    var actual = stat()
    var named = stat()
    guard path.hasPrefix("/"), !path.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
      stat(".", &actual) == 0, stat(path, &named) == 0,
      actual.st_dev == named.st_dev, actual.st_ino == named.st_ino
    else { throw Denied("Workspace unavailable") }
    return Workspace(path: path, device: Int64(actual.st_dev), inode: UInt64(actual.st_ino))
  }

  /// The folder a user names, which may be gone.
  package init(named name: String) {
    let path = Self.realPath(name)
    var info = stat()
    let found = stat(path, &info) == 0
    self.init(path: path, device: found ? Int64(info.st_dev) : 0, inode: found ? UInt64(info.st_ino) : 0)
  }

  /// Follows links as grants do. The last folders may no longer exist.
  private static func realPath(_ path: String) -> String {
    if let found = realpath(path, nil) {
      defer { free(found) }
      return String(cString: found)
    }
    let url = URL(fileURLWithPath: path).standardizedFileURL
    guard url.path != "/" else { return "/" }
    return URL(fileURLWithPath: realPath(url.deletingLastPathComponent().path))
      .appendingPathComponent(url.lastPathComponent).path
  }

  package enum State {
    case present, gone, replaced, unknown

    /// What is at its path now.
    package init(_ folder: Workspace) {
      var info = stat()
      // The system would stop reading at a zero, and look at another folder.
      guard folder.path.hasPrefix("/"), !folder.path.utf8.contains(0) else {
        self = .gone
        return
      }
      guard stat(folder.path, &info) == 0 else {
        self = [ENOENT, ENOTDIR, ENAMETOOLONG, ELOOP].contains(errno) ? .gone : .unknown
        return
      }
      // Only the number of the disk can change by itself.
      self = info.st_mode & S_IFMT == S_IFDIR && UInt64(info.st_ino) == folder.inode ? .present : .replaced
    }
  }
}

/// Questions about files that Foundation answers less exactly.
package enum UserFiles {
  package static func isMissing(_ path: String) -> Bool {
    var info = stat()
    return stat(path, &info) != 0 && errno == ENOENT
  }

  package static func canList(_ folder: String) -> Bool { access(folder, R_OK | X_OK) == 0 }

  /// Follows links. False for a device or a pipe, which could make a reader wait.
  package static func isRegular(_ path: String, upTo size: Int) -> Bool {
    var info = stat()
    return stat(path, &info) == 0 && info.st_mode & S_IFMT == S_IFREG && info.st_size <= size
  }

  /// Never deletes a folder.
  package static func remove(_ path: String) -> Bool { unlink(path) == 0 }
}

/// Real file reads for git-repository resolution on macOS and Linux.
package struct GitFiles: FileReading {
  package init() {}

  package func node(_ path: String) -> (device: Int64, inode: UInt64, isDirectory: Bool)? {
    var info = stat()
    guard stat(path, &info) == 0 else { return nil }
    return (
      device: Int64(info.st_dev), inode: UInt64(info.st_ino),
      isDirectory: info.st_mode & S_IFMT == S_IFDIR
    )
  }

  package func readFile(_ path: String) -> String? {
    guard let data = FileManager.default.contents(atPath: path), data.count < 64 * 1024,
      let text = String(data: data, encoding: .utf8)
    else { return nil }
    return text
  }
}
