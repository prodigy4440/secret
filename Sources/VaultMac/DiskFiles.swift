import Foundation
import VaultCore

extension Vault {
  package init(root: URL, cleaning: Bool = true) throws {
    try self.init(root: root, files: DiskFiles(), cleaning: cleaning)
  }
}

/// A vault's files on a Mac.
struct DiskFiles: Files {
  func makeFolder(_ folder: URL) throws {
    if mkdir(folder.path, 0o700) == 0 {
      try flush(folder.deletingLastPathComponent())
    } else if errno != EEXIST {
      throw Failure("Cannot create the service folder")
    }
    try checkFolder(folder)
  }

  func checkFolder(_ folder: URL) throws {
    var info = stat()
    guard lstat(folder.path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
      info.st_uid == geteuid(), info.st_mode & 0o077 == 0
    else { throw Failure("Unsafe service folder") }
  }

  func list(_ folder: URL) throws -> [String] {
    try FileManager.default.contentsOfDirectory(atPath: folder.path)
  }

  func state(_ file: URL) -> FileState? {
    var info = stat()
    guard lstat(file.path, &info) == 0 else { return nil }
    return FileState(
      file: info.st_ino, mode: UInt32(info.st_mode), links: UInt64(info.st_nlink), owner: info.st_uid,
      size: info.st_size, modified: [info.st_mtimespec.tv_sec, info.st_mtimespec.tv_nsec],
      changed: [info.st_ctimespec.tv_sec, info.st_ctimespec.tv_nsec])
  }

  private func verify(_ fd: Int32) throws {
    var info = stat()
    guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_nlink == 1,
      info.st_uid == geteuid(), info.st_mode & 0o077 == 0
    else { throw Damaged() }
  }

  func read(_ file: URL, limit: Int) throws -> Data {
    let fd = open(file.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
    if fd < 0 && errno == ELOOP { throw Damaged() }
    guard fd >= 0 else { throw Failure("Cannot read a service file") }
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    try verify(fd)
    var info = stat()
    guard fstat(fd, &info) == 0, info.st_size <= limit else { throw Damaged() }
    return try handle.readToEnd() ?? Data()
  }

  func write(
    _ data: Data, to file: URL, replacing: Bool, reached: (SaveStep) throws -> Void
  ) throws {
    let folder = file.deletingLastPathComponent()
    let temporary = folder.appendingPathComponent(".tmp-\(UUID().uuidString)").path
    let fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
    guard fd >= 0 else { throw Failure("Cannot write a service file") }
    defer { unlink(temporary) }
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    do {
      try handle.write(contentsOf: data)
      if fcntl(fd, F_FULLFSYNC) != 0 { try handle.synchronize() }
      try handle.close()
    } catch { throw Failure("Cannot write a service file") }
    try reached(.written)
    guard renamex_np(temporary, file.path, replacing ? 0 : UInt32(RENAME_EXCL)) == 0 else {
      throw Failure(errno == EEXIST ? "That name already exists" : "Cannot save a service file")
    }
    try reached(.placed)
    do { try flush(folder) } catch {
      throw Failure("Saved, but it may not survive a power failure. Check it before continuing")
    }
  }

  func append(_ data: Data, to file: URL) throws {
    let flags = O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK
    let fd = open(file.path, flags, 0o600)
    guard fd >= 0 else { throw Failure("Cannot open the service history") }
    defer { close(fd) }
    try verify(fd)
    let written = data.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
    guard written == data.count else { throw Failure("Cannot write the service history") }
  }

  func rename(_ file: URL, to new: URL) throws {
    guard Darwin.rename(file.path, new.path) == 0 else {
      throw Failure("Cannot open the service history")
    }
  }

  func delete(_ file: URL) throws {
    guard unlink(file.path) == 0 else { throw Failure("Cannot delete a service file") }
  }

  func flush(_ item: URL) throws {
    let fd = open(item.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
    guard fd >= 0 else { throw Failure("Cannot save a service folder") }
    defer { close(fd) }
    guard fcntl(fd, F_FULLFSYNC) == 0 || fsync(fd) == 0 else {
      throw Failure("Cannot save a service folder")
    }
  }
}
