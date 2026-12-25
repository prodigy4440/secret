import Crypto
import Foundation
import VaultCore

/// Finds the program that a command starts, and tells which one it is: by its place, and by the hash of its
/// content. So it has to be allowed again after every update.
///
/// Another program of the same user can still replace the file between the last check and the start. But it can
/// also read what the right program was given.
package struct ProgramCheck {
  package let program: Program

  package init(_ command: String, search: String? = nil) throws {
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
    // A program from Windows' store is a link that only starting it can follow.
    guard let real = UserPath.look(path).facts?.path,
      let file = FileHandle(forReadingAtPath: UserPath.long(real))
    else { throw Failure("Cannot read \(path)") }
    defer { try? file.close() }
    var part = try file.read(upToCount: 1 << 20) ?? Data()
    // A batch file is run by another program, which could be told to run something else.
    guard part.starts(with: Array("MZ".utf8)) else {
      throw Failure("\(path) is a script or another file, not a program that can be checked")
    }
    var hash = SHA256()
    while !part.isEmpty {
      hash.update(data: part)
      part = try file.read(upToCount: 1 << 20) ?? Data()
    }
    let content = hash.finalize().map { String(format: "%02x", $0) }.joined()
    return "sha256 \(content) \(programLabel(path)) \(real)"
  }
}
