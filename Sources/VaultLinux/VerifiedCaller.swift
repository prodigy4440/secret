import Foundation
import LinuxCalls
import VaultCore

/// Who is at the other end of a connection. The kernel records it when they connect, so nothing they do
/// or send later changes it.
package struct VerifiedCaller {
  let uid: UserID
  let process: Int32
  /// Stays with that process, even if its number is used again. Nil before Linux 6.5.
  private let handle: FileHandle?

  /// Accepts only the installed program, which alone gets this group from the kernel. Only tests, which
  /// connect within one process, leave out the group.
  package init(_ socket: Int32, group: gid_t?) throws {
    var process: pid_t = 0
    var uid: uid_t = 0
    var gid: gid_t = 0
    let refused = Denied("Only the installed secret can use the service")
    guard secret_peer(socket, &process, &uid, &gid) == 0 else { throw refused }
    // Every program of a member of this group could look like the real one.
    if let group, group == 0 || gid != group || secret_peer_has_group(socket, group) != 0 { throw refused }
    (self.uid, self.process) = (uid, process)
    handle = try Self.handle(secret_peer_pidfd(socket), error: errno, refused)
  }

  /// Only an old kernel may give none. Otherwise the process has ended, or something is wrong.
  static func handle(_ file: Int32, error: Int32, _ refused: Denied) throws -> FileHandle? {
    guard file < 0 else { return FileHandle(fileDescriptor: file, closeOnDealloc: true) }
    guard error == ENOPROTOOPT else { throw refused }
    return nil
  }

  /// Whether that process still exists, as far as this kernel can tell.
  var isRunning: Bool {
    guard let handle else { return true }
    var state = pollfd(fd: handle.fileDescriptor, events: Int16(POLLIN), revents: 0)
    return poll(&state, 1, 0) == 0
  }
}
