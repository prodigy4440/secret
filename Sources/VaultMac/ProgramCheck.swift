import Foundation
import Security
import VaultCore

/// Finds the program that a command starts, and tells by its signature which one it is.
///
/// Another program of the same user can still replace the file between the last check and the start.
package struct ProgramCheck {
  package let program: Program

  package init(
    _ command: String, search: String = ProcessInfo.processInfo.environment["PATH"] ?? _PATH_DEFPATH
  ) throws {
    let path = try Self.find(command, search)
    program = Program(path: path, identity: try Self.identity(path))
  }

  /// Just before the start, because an approval can take minutes.
  package func repeatCheck() throws {
    guard try Self.identity(program.path) == program.identity else {
      throw Denied("\(program.path) changed after it was checked")
    }
  }

  // MARK: Finding it

  /// Like `execvp`, but without its habit of giving other files to a shell.
  private static func find(_ command: String, _ search: String) throws -> String {
    let folders =
      command.contains("/") ? [""] : search.split(separator: ":", omittingEmptySubsequences: false)
    for folder in folders {
      let path = command.contains("/") ? command : (folder.isEmpty ? "." : folder) + "/" + command
      var info = stat()
      guard !command.isEmpty, stat(path, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
        access(path, X_OK) == 0
      else { continue }
      if path.hasPrefix("/") { return path }
      // The name itself stays, because it can be a link that an update changes.
      let file = URL(fileURLWithPath: path).lastPathComponent
      guard let parent = realpath((path as NSString).deletingLastPathComponent + "/.", nil) else { continue }
      defer { free(parent) }
      return String(cString: parent) + "/" + file
    }
    throw Failure("Cannot find a program called \(command)")
  }

  // MARK: Telling which one it is

  /// A requirement that only this program meets. One from Apple or a known developer still meets it after
  /// an update. Its own requirement is not used, because anybody can write one that says anything.
  private static func identity(_ path: String) throws -> String {
    let parts = try Self.parts(path)
    let details = try parts.map { try Self.details($0, path) }
    if let name = details[0][kSecCodeInfoIdentifier as String] as? String,
      name.wholeMatch(of: #/[A-Za-z0-9._+-]{1,255}/#) != nil
    {
      let apple = "identifier \"\(name)\" and anchor apple"
      if try meet(parts, apple) {
        guard !name.hasPrefix("com.apple.dt.xcode_select."), try !startsJava(path) else {
          throw Failure(
            "\(path) only starts another program, which would not be checked. Use that one by its full path. "
              + "For Xcode's, xcrun -f \(URL(fileURLWithPath: path).lastPathComponent) shows it")
        }
        return apple
      }
      if let team = details[0][kSecCodeInfoTeamIdentifier as String] as? String,
        team.wholeMatch(of: #/[A-Z0-9]{10}/#) != nil
      {
        // Only certificates for programs that are given to others.
        let developer =
          "identifier \"\(name)\" and anchor apple generic and certificate leaf[subject.OU] = \"\(team)\" "
          + "and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
        if try meet(parts, developer) { return developer }
      }
    }
    return try details.map {
      guard let hash = $0[kSecCodeInfoUnique as String] as? Data else { throw unsigned(path) }
      return "cdhash H\"\(hash.map { String(format: "%02x", $0) }.joined())\""
    }.joined(separator: " or ")
  }

  /// Apple's commands for Java share an identity, which has another name in each version of macOS. All of
  /// them use this library to find the real one.
  private static func startsJava(_ path: String) throws -> Bool {
    let content = try Data(contentsOf: URL(fileURLWithPath: path), options: .alwaysMapped)
    return content.range(of: Data("/JavaLaunching.framework/".utf8)) != nil
  }

  private static func unsigned(_ path: String) -> Failure {
    Failure("\(path) has no valid signature, so nobody can tell whether it was changed")
  }

  /// The code for each type of processor.
  private static func parts(_ path: String) throws -> [SecStaticCode] {
    try offsets(path).map { offset in
      var attributes: [CFString: Any] = [:]
      if let offset { attributes[kSecCodeAttributeUniversalFileOffset] = NSNumber(value: offset) }
      var code: SecStaticCode?
      guard
        SecStaticCodeCreateWithPathAndAttributes(
          URL(fileURLWithPath: path).resolvingSymlinksInPath() as CFURL, [], attributes as CFDictionary, &code
        )
          == errSecSuccess, let code
      else { throw unsigned(path) }
      return code
    }
  }

  /// Where each part of a universal program begins. Nil for a program with only one.
  private static func offsets(_ path: String) throws -> [UInt64?] {
    let fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK)
    guard fd >= 0 else { throw Failure("Cannot read \(path)") }
    let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    let start = [UInt8](try file.read(upToCount: 4096) ?? Data())
    func number(_ at: Int, _ size: Int = 4) -> UInt64 {
      guard at + size <= start.count else { return 0 }
      return start[at..<at + size].reduce(0) { $0 << 8 | UInt64($1) }
    }
    switch number(0) {
    case 0xcffa_edfe: return [nil]
    case 0xcafe_babe where (1...16).contains(number(4)):
      return (0..<Int(number(4))).map { number(8 + $0 * 20 + 8) }
    case 0xcafe_babf where (1...16).contains(number(4)):
      return (0..<Int(number(4))).map { number(8 + $0 * 32 + 8, 8) }
    default:
      throw Failure("\(path) is a script or another file, not a program that can be checked")
    }
  }

  private static func details(_ code: SecStaticCode, _ path: String) throws -> [String: Any] {
    var details: CFDictionary?
    guard SecStaticCodeCheckValidity(code, strict, nil) == errSecSuccess,
      SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &details)
        == errSecSuccess, let details = details as? [String: Any]
    else { throw unsigned(path) }
    return details
  }

  private static let strict = SecCSFlags(rawValue: kSecCSStrictValidate)

  private static func meet(_ parts: [SecStaticCode], _ text: String) throws -> Bool {
    var requirement: SecRequirement?
    guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess,
      let requirement
    else { throw Failure("Cannot check this program") }
    return parts.allSatisfy { SecStaticCodeCheckValidity($0, strict, requirement) == errSecSuccess }
  }
}
