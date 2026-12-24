import Foundation
import VaultCore
import WindowsCalls

extension Backup {
  /// The path with every link resolved, for the question on the screen.
  package static func fullPath(_ path: String) -> String? {
    UserPath.absolute(path).flatMap { UserPath.look($0).facts?.path }
  }

  package static func target(_ path: String) throws -> URL {
    // The path appears in the question, so it must read exactly as it is.
    guard !path.isEmpty, !hasHiddenText(path) else { throw Failure("Use a plain file path") }
    guard !path.hasPrefix("-") else { throw Failure("Use .\\ before a file name that starts with -") }
    guard let absolute = UserPath.absolute(path) else { throw Failure("Use a plain file path") }
    let (folder, name) = UserPath.split(absolute)
    // Windows gives some names a meaning of their own, and a colon would hide the backup inside another file.
    guard WindowsFiles.isAllowed(name) else { throw Failure("Use a plain file path") }
    guard let facts = UserPath.look(folder).facts, facts.info.is_folder != 0, let real = facts.path else {
      throw Failure("The backup folder does not exist")
    }
    let target = real + (real.hasSuffix("\\") ? "" : "\\") + name
    guard !hasHiddenText(target) else { throw Failure("Use a plain file path") }
    guard isFree(target) else { throw Failure("A file already exists at \(target)") }
    return URL(fileURLWithPath: target)
  }

  /// Any existing item counts, including a link that points nowhere.
  private static func isFree(_ path: String) -> Bool {
    var file: win_handle?
    let error = win_open(wide(UserPath.long(path)), win_look, nil, &file)
    if let file { win_close(file) }
    return UserPath.isMissing(error)
  }

  /// Writes a private file, proves it opens, then moves it into place without replacing anything.
  package static func write(_ data: Data, to target: URL, verify: (Data) throws -> Bool) throws {
    guard let path = UserPath.absolute(target.path) else { throw Failure("Use a plain file path") }
    let temporary = UserPath.split(path).folder + "\\.secret-backup-\(UUID().uuidString)"
    let owner = try ServiceAccount.current()
    // Only this user, the system and administrators. A drive without permissions, such as a USB stick, ignores it.
    let access = "O:\(owner)D:P(A;;FA;;;\(owner))(A;;FA;;;SY)(A;;FA;;;BA)"
    var file: win_handle?
    guard win_open(wide(UserPath.long(temporary)), win_new, wide(access), &file) == 0, let file else {
      throw Failure("Cannot write to the backup folder")
    }
    defer { _ = UserFiles.remove(temporary) }
    let error = data.withUnsafeBytes { bytes -> UInt32 in
      let error = win_write_all(file, bytes.baseAddress, UInt32(bytes.count))
      return error == 0 ? win_flush_now(file) : error
    }
    win_close(file)
    guard error == 0 else { throw Failure("Cannot write the backup") }
    guard try verify(read(temporary)) else { throw Failure("The backup could not be verified") }
    guard win_move(wide(UserPath.long(temporary)), wide(UserPath.long(path)), 0) == 0 else {
      throw Failure("Cannot save the backup at \(path)")
    }
  }

  package static func read(_ path: String) throws -> Data {
    guard let full = UserPath.absolute(path), let info = UserPath.look(full).facts?.info, info.is_folder == 0,
      info.is_special == 0
    else { throw Failure("Cannot read \(path)") }
    guard info.size <= maximumSize else { throw unsupported }
    guard let data = try? Data(contentsOf: URL(fileURLWithPath: full)) else {
      throw Failure("Cannot read \(path)")
    }
    return data
  }
}
