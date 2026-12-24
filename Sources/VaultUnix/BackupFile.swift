import Foundation
import VaultCore

extension Backup {
  /// Any existing item counts, including a link that points nowhere.
  private static func isFree(_ path: String) -> Bool {
    var info = stat()
    return lstat(path, &info) != 0 && errno == ENOENT
  }

  /// The path with every link resolved, for the Touch ID prompt.
  package static func fullPath(_ path: String) -> String? {
    guard let resolved = realpath(path, nil) else { return nil }
    defer { free(resolved) }
    return String(validatingUTF8: resolved)
  }

  package static func target(_ path: String) throws -> URL {
    // The path appears in the Touch ID prompt, so it must read exactly as it is.
    guard !path.isEmpty, !hasHiddenText(path) else { throw Failure("Use a plain file path") }
    guard !path.hasPrefix("-") else { throw Failure("Use ./ before a file name that starts with -") }
    let url = URL(fileURLWithPath: path)
    var isFolder: ObjCBool = false
    guard let folder = fullPath(url.deletingLastPathComponent().path),
      FileManager.default.fileExists(atPath: folder, isDirectory: &isFolder), isFolder.boolValue
    else { throw Failure("The backup folder does not exist") }
    let target = URL(fileURLWithPath: folder).appendingPathComponent(url.lastPathComponent)
    guard !hasHiddenText(target.path) else { throw Failure("Use a plain file path") }
    guard isFree(target.path) else { throw Failure("A file already exists at \(target.path)") }
    return target
  }

  /// Writes a private file, proves it opens, then moves it into place without replacing anything.
  package static func write(_ data: Data, to target: URL, verify: (Data) throws -> Bool) throws {
    let temporary = target.deletingLastPathComponent()
      .appendingPathComponent(".secret-backup-\(UUID().uuidString)").path
    let fd = createPrivately(temporary)
    guard fd >= 0 else { throw Failure("Cannot write to the backup folder") }
    defer { unlink(temporary) }
    let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    do {
      try file.write(contentsOf: data)
      try file.synchronize()
      try file.close()
    } catch { throw Failure("Cannot write the backup") }
    guard try verify(read(temporary)) else { throw Failure("The backup could not be verified") }
    if moveWithoutReplacing(temporary, target.path) == 0 { return }
    // Some drives, such as exFAT, cannot refuse to replace a file in one step.
    guard errno == ENOTSUP || errno == EINVAL, isFree(target.path),
      rename(temporary, target.path) == 0
    else { throw Failure("Cannot save the backup at \(target.path)") }
  }

  package static func read(_ path: String) throws -> Data {
    var info = stat()
    guard stat(path, &info) == 0, info.st_mode & S_IFMT == S_IFREG else {
      throw Failure("Cannot read \(path)")
    }
    guard info.st_size <= maximumSize else { throw unsupported }
    guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)) else {
      throw Failure("Cannot read \(path)")
    }
    return data
  }
}

// Outside the extension, where `open` is the one for backups.
private func createPrivately(_ path: String) -> Int32 {
  open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
}

private func moveWithoutReplacing(_ old: String, _ new: String) -> Int32 {
  #if os(macOS)
    return renamex_np(old, new, UInt32(RENAME_EXCL))
  #else
    // The caller deletes the old name.
    guard link(old, new) != 0 else { return 0 }
    // What drives without links answer.
    if errno == EPERM { errno = ENOTSUP }
    return -1
  #endif
}
