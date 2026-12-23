import Foundation
import VaultCore

extension Vault {
  package init(
    root: URL, cleaning: Bool = true, sealing: Bool = false,
    isUpdating: @escaping @Sendable () -> Bool = { false }
  ) throws {
    try self.init(
      root: root, files: DiskFiles(), cleaning: cleaning, sealing: sealing, isUpdating: isUpdating)
  }
}

/// A vault's files on a Mac.
struct DiskFiles: Files {
  /// Whose files are accepted. Root counts entries that belong to the service, so for it, nil accepts
  /// any owner.
  var owner: uid_t? = geteuid()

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
      owner == nil || info.st_uid == owner, info.st_mode & 0o077 == 0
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
      owner == nil || info.st_uid == owner, info.st_mode & 0o077 == 0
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
      // The same words as above. With a full disk, the difference would tell how large the file is.
      throw Failure(errno == EEXIST ? "That name already exists" : "Cannot write a service file")
    }
    try reached(.placed)
    do { try flush(folder) } catch {
      throw Failure("Saved, but it may not survive a power failure. Check it before continuing")
    }
  }

  func place(_ data: Data, to file: URL) throws {
    let flags = O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK
    let fd = open(file.path, flags, 0o600)
    guard fd >= 0 else { throw Failure("Cannot write a service file") }
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    try verify(fd)
    do {
      try handle.write(contentsOf: data)
      // To the drive. `sync` then makes the drive itself write everything.
      guard fsync(fd) == 0 else { throw Failure("") }
      try handle.close()
    } catch { throw Failure("Cannot write a service file") }
  }

  func sync(_ folder: URL) throws {
    for name in try list(folder) {
      let item = folder.appendingPathComponent(name)
      if (try? checkFolder(item)) != nil { try sync(item) }
    }
    try flush(folder)
  }

  func salvage(_ file: URL, limit: Int) -> Data {
    let fd = open(file.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
    guard fd >= 0 else { return Data() }
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    var info = stat()
    guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { return Data() }
    return (try? handle.read(upToCount: limit)) ?? Data()
  }

  func removeFolder(_ folder: URL) throws {
    guard rmdir(folder.path) == 0 else { throw Failure("Cannot delete a service folder") }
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
