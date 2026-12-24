import Foundation
import VaultCore

/// Which version of `secret` can read what the service keeps. Every file of a vault has a version too, but
/// an older `secret` has to refuse before it writes the first one.
enum DataFormat {
  /// Raise it when an older version could no longer read a vault, or would lose something in it. The one that
  /// raises it must also save nothing in the new way before `take` has written the new number.
  static let current = 1
  static let name = "format"

  /// Nil if nothing has been saved yet. Anything unclear counts as newer.
  static func found(in folder: URL) throws -> Int? {
    let path = folder.appendingPathComponent(name).path
    let file = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    guard file >= 0 else {
      if errno == ENOENT || errno == ENOTDIR { return nil }
      throw Failure("Cannot read \(path)")
    }
    let handle = FileHandle(fileDescriptor: file, closeOnDealloc: true)
    var info = stat()
    guard fstat(file, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
      let content = try? handle.read(upToCount: 20) ?? Data()
    else { throw Failure("\(path) is damaged") }
    let text = String(decoding: content, as: UTF8.self)
    return Int(text.trimmingCharacters(in: .newlines)) ?? .max
  }

  /// Fails if a newer version has used this folder.
  static func check(_ folder: URL, supported: Int = current) throws {
    guard try found(in: folder) ?? 0 <= supported else {
      throw Failure(
        "A newer version of secret has saved these credentials, and this version cannot read them. "
          + "Nothing was changed. Install the newer version again")
    }
  }

  /// For the service, before it opens a vault. An update that fails goes back to the older version, which
  /// would then refuse a new number. So that is only written when the update has succeeded.
  static func take(
    _ folder: URL, isUnfinished: @escaping @Sendable () -> Bool = { Installer.isUnfinished }
  ) throws {
    try check(folder)
    guard try found(in: folder) != current else { return }
    guard isUnfinished() else { return try write(to: folder) }
    Thread {
      repeat { usleep(200_000) } while isUnfinished() || (try? write(to: folder)) == nil
    }.start()
  }

  private static func write(to folder: URL) throws {
    try DiskFiles().write(
      Data("\(current)\n".utf8), to: folder.appendingPathComponent(name), replacing: true
    ) { _ in }
  }
}
