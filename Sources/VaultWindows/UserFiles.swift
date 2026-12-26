import Foundation
import VaultCore
import WindowsCalls

/// Paths of the user, who may write them in many ways.
enum UserPath {
  /// From the drive or the network folder on, with Windows' own separators. Nil for what is no file at all,
  /// such as `NUL`.
  static func absolute(_ name: String) -> String? {
    guard !name.isEmpty, !name.utf16.contains(0) else { return nil }
    let (error, path) = readText(32_768) { win_absolute(wide(name), &$0, UInt32($0.count)) }
    guard error == 0, isFull(path) else { return nil }
    return path
  }

  static func isFull(_ path: String) -> Bool {
    path.wholeMatch(of: #/[A-Za-z]:\\.*/#.dotMatchesNewlines()) != nil
      || path.hasPrefix("\\\\") && !path.hasPrefix("\\\\?\\") && !path.hasPrefix("\\\\.\\")
  }

  /// The form that has no limit for its length.
  static func long(_ path: String) -> String {
    path.hasPrefix("\\\\") ? "\\\\?\\UNC\\" + path.dropFirst(2) : "\\\\?\\" + path
  }
  static func short(_ path: String) -> String {
    if path.hasPrefix("\\\\?\\UNC\\") { return "\\\\" + path.dropFirst(8) }
    return path.hasPrefix("\\\\?\\") ? String(path.dropFirst(4)) : path
  }

  static func split(_ path: String) -> (folder: String, name: String) {
    let name = path.split(separator: "\\", omittingEmptySubsequences: false).last.map(String.init) ?? ""
    let folder = String(path.dropLast(name.count + 1))
    // `C:` alone would be the folder that this program uses there now.
    return (folder.hasSuffix(":") ? folder + "\\" : folder, name)
  }

  struct Facts {
    let info: win_file
    /// With every link followed.
    let path: String?
  }

  /// What a path leads to in the end.
  static func look(_ path: String) -> (error: UInt32, facts: Facts?) {
    var file: win_handle?
    let error = win_follow(wide(long(path)), &file)
    guard error == 0, let file else { return (error, nil) }
    defer { win_close(file) }
    var info = win_file()
    let problem = win_describe(file, &info)
    guard problem == 0 else { return (problem, nil) }
    let (unnamed, real) = readText(32_768) { win_full_path(file, &$0, UInt32($0.count)) }
    return (0, Facts(info: info, path: unnamed == 0 ? short(real) : nil))
  }

  /// There is nothing, and no way there.
  static func isMissing(_ error: UInt32) -> Bool {
    // Also a name that no file can have, and a folder that is a file.
    [win_missing, win_no_folder].contains(Int(error)) || [123, 161, 267].contains(error)
  }
}

extension Workspace {
  package static func current() throws -> Workspace {
    guard let path = UserPath.absolute("."), let facts = UserPath.look(path).facts, facts.info.is_folder != 0,
      let real = facts.path, !real.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains)
    else { throw Denied("Workspace unavailable") }
    return Workspace(path: real, device: Int64(facts.info.volume), inode: facts.info.number)
  }

  /// The folder a user names, which may be gone.
  package init(named name: String) {
    let path = Self.realPath(UserPath.absolute(name) ?? name)
    let info = UserPath.look(path).facts?.info
    self.init(path: path, device: info.map { Int64($0.volume) } ?? 0, inode: info?.number ?? 0)
  }

  /// Follows links as grants do. The last folders may no longer exist.
  private static func realPath(_ path: String) -> String {
    if let found = UserPath.look(path).facts?.path { return found }
    let (folder, name) = UserPath.split(path)
    guard !name.isEmpty, folder.count > 2, folder.count < path.count else { return path }
    let above = realPath(folder)
    return above.hasSuffix("\\") ? above + name : above + "\\" + name
  }

  package enum State {
    case present, gone, replaced, unknown

    /// What is at its path now.
    package init(_ folder: Workspace) {
      guard UserPath.isFull(folder.path), !folder.path.utf8.contains(0) else {
        self = .gone
        return
      }
      let (error, facts) = UserPath.look(folder.path)
      guard let facts else {
        self = UserPath.isMissing(error) ? .gone : .unknown
        return
      }
      // Only the number of the disk can change by itself.
      self = facts.info.is_folder != 0 && facts.info.number == folder.inode ? .present : .replaced
    }
  }
}

/// Questions about files that Foundation answers less exactly.
package enum UserFiles {
  package static func isMissing(_ path: String) -> Bool {
    UserPath.absolute(path).map { UserPath.isMissing(UserPath.look($0).error) } ?? false
  }

  package static func canList(_ folder: String) -> Bool {
    (try? FileManager.default.contentsOfDirectory(atPath: folder)) != nil
  }

  /// Follows links. False for a device or a pipe, which could make a reader wait.
  package static func isRegular(_ path: String, upTo size: Int) -> Bool {
    guard let path = UserPath.absolute(path), let info = UserPath.look(path).facts?.info else { return false }
    return info.is_folder == 0 && info.is_special == 0 && info.size <= size
  }

  /// Never deletes a folder.
  package static func remove(_ path: String) -> Bool {
    UserPath.absolute(path).map { win_delete(wide(UserPath.long($0))) == 0 } ?? false
  }
}

/// Best-effort file reads for git-repository resolution on Windows. The POSIX-style path math in
/// GitRepo is not validated on Windows paths; matching fails closed, so at worst repo scope does not
/// activate here (it never widens access). Verified on macOS and Linux.
package struct GitFiles: FileReading {
  package init() {}

  package func node(_ path: String) -> (device: Int64, inode: UInt64, isDirectory: Bool)? {
    guard let facts = UserPath.look(path).facts else { return nil }
    return (
      device: Int64(facts.info.volume), inode: facts.info.number,
      isDirectory: facts.info.is_folder != 0
    )
  }

  package func readFile(_ path: String) -> String? {
    guard let data = FileManager.default.contents(atPath: path), data.count < 64 * 1024,
      let text = String(data: data, encoding: .utf8)
    else { return nil }
    return text
  }
}
