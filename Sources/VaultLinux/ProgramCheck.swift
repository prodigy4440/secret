import Crypto
import Foundation
import VaultCore
import VaultUnix

/// Finds the program that a command starts, and tells which one it is. Linux has no signature of its maker.
///
/// - What only root can change is known by its place, so it stays the same program after an update.
/// - Everything else is known by its place and the hash of its content.
/// - The name counts too, because some files are several programs, and go by it.
///
/// Another program of the same user can still replace the file between the last check and the start. But it can
/// also read what the right program was given.
package struct ProgramCheck {
  package let program: Program

  package init(_ command: String, search: String? = nil) throws {
    let search = search ?? Launch.value(of: "PATH").map { String(cString: $0) } ?? "/usr/bin:/bin"
    let path = try Launch.find(command, search)
    program = Program(path: path, identity: try Self.identity(path))
  }

  /// Just before the start, because an approval can take minutes.
  package func repeatCheck() throws {
    guard try Self.identity(program.path) == program.identity else {
      throw Denied("\(program.path) changed after it was checked")
    }
  }

  private static func identity(_ path: String) throws -> String {
    guard let found = realpath(path, nil) else { throw Failure("Cannot read \(path)") }
    defer { free(found) }
    let real = String(cString: found)
    let input = open(real, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW)
    guard input >= 0 else { throw Failure("Cannot read \(path)") }
    let file = FileHandle(fileDescriptor: input, closeOnDealloc: true)
    var part = try file.read(upToCount: 1 << 20) ?? Data()
    // A script is run by another program, which could be told to run something else.
    guard part.starts(with: [0x7f, 0x45, 0x4c, 0x46]) else {
      throw Failure("\(path) is a script or another file, not a program that can be checked")
    }
    let name = programLabel(path) + " " + real
    if SystemTool.isProtected(real) { return "root " + name }
    var hash = SHA256()
    while !part.isEmpty {
      hash.update(data: part)
      part = try file.read(upToCount: 1 << 20) ?? Data()
    }
    return "sha256 " + hash.finalize().map { String(format: "%02x", $0) }.joined() + " " + name
  }
}
