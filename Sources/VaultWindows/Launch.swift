import Foundation
import VaultCore
import WindowsCalls

/// How `secret run` starts the command. Windows cannot put another program in the place of this one, so this one
/// stays until the other has ended, and ends in the same way.
package enum Launch {
  /// With a zero at the end. Windows does not distinguish upper and lower case in these names.
  package static func value(of variable: String) -> [CChar]? {
    text(of: variable).map { Array($0.utf8CString) }
  }

  private static func text(of variable: String) -> String? {
    var value = [UInt16](repeating: 0, count: 32_768), count: UInt32 = 0
    guard !variable.isEmpty, win_variable(wide(variable), &value, UInt32(value.count), &count) == 0 else {
      return nil
    }
    return String(decoding: value.prefix(Int(count)), as: UTF16.self)
  }

  /// The names of all variables that the caller gave.
  package static var variables: [String] { Array(ProcessInfo.processInfo.environment.keys) }

  /// For the command. This program has the variable too until it ends.
  package static func set(_ variable: String, to value: String) throws {
    guard !variable.isEmpty, win_set_variable(wide(variable), wide(value)) == 0 else {
      throw Failure("Cannot set environment")
    }
  }

  /// Without `path`, the program is found like in a shell. With `environment`, it gets only those variables,
  /// each as `NAME=value` with a zero at the end.
  package static func replaceProgram(
    with command: [String], path: String?, environment: [[CChar]]?, last: () throws -> Void
  ) throws -> Never {
    exit(try run(command, path: path, environment: environment, last: last))
  }

  static func run(
    _ command: [String], path: String? = nil, environment: [[CChar]]? = nil, last: () throws -> Void = {}
  ) throws -> Int32 {
    guard let name = command.first else { throw Failure("Missing command") }
    let start = try Start(path ?? find(name), Array(command.dropFirst()))
    var line = wide(start.line)
    let block = environment.map(block)
    try last()
    win_former_text()
    // Both get Ctrl-C, and the command decides what happens then.
    return try stayingAlive {
      var code: UInt32 = 0
      guard win_run(wide(start.program), &line, block, &code) == 0 else {
        throw Failure("Cannot execute command")
      }
      return Int32(bitPattern: code)
    }
  }

  /// In the order that Windows itself uses.
  static func block(_ variables: [[CChar]]) -> [UInt16] {
    let lines = variables.map { String(decoding: $0.dropLast().map(UInt8.init(bitPattern:)), as: UTF8.self) }
      .sorted { $0.uppercased() < $1.uppercased() }
    // Two zeros also when there are none.
    return lines.flatMap(wide) + (lines.isEmpty ? [0, 0] : [0])
  }

  // MARK: Finding the program

  /// In this order. Everything else needs another program, which the user has to name.
  private static let endings = [".com", ".exe", ".bat", ".cmd"]
  private static func hasEnding(_ name: String) -> Bool {
    endings.contains { name.lowercased().hasSuffix($0) }
  }

  /// The full path. Unlike Windows itself, never takes a program from the current folder that nobody named with
  /// its folder, because the folder can come from somebody else.
  package static func find(_ command: String, _ search: String? = nil) throws -> String {
    let missing = Failure("Cannot find a program called \(command)")
    guard !command.isEmpty, !command.utf16.contains(0) else { throw missing }
    let isNamed = command.contains { "\\/:".contains($0) }
    let folders =
      isNamed
      ? [""]
      : (search ?? text(of: "PATH") ?? "").split(separator: ";").map {
        $0.trimmingCharacters(in: CharacterSet(charactersIn: "\" "))
      }.filter(UserPath.isFull).map { $0.hasSuffix("\\") ? $0 : $0 + "\\" }
    for folder in folders {
      for ending in (hasEnding(command) ? [""] : []) + endings {
        if let path = UserPath.absolute(folder + command + ending), isFile(path) { return path }
      }
    }
    if isNamed, let path = UserPath.absolute(command), isFile(path) {
      throw Failure(
        "\(command) is not a program. Start it with the one that runs it, such as powershell -File")
    }
    throw missing
  }

  private static func isFile(_ path: String) -> Bool {
    // A program from Windows' store is a link that only starting it can follow.
    var file: win_handle?, info = win_file()
    guard win_open(wide(UserPath.long(path)), win_look, nil, &file) == 0, let file else { return false }
    defer { win_close(file) }
    return win_describe(file, &info) == 0 && info.is_folder == 0
  }

  // MARK: The command line

  /// Windows hands over one text, which the other program takes apart again.
  struct Start {
    let program: String
    let line: String

    init(_ path: String, _ arguments: [String]) throws {
      guard arguments.allSatisfy({ !$0.utf16.contains(0) }) else { throw Failure("Cannot execute command") }
      if [".bat", ".cmd"].contains(where: path.lowercased().hasSuffix) {
        let (error, folder) = readText { win_system_folder(&$0, UInt32($0.count)) }
        guard error == 0 else { throw Failure("Cannot execute command") }
        program = folder + "\\cmd.exe"
        line = try Self.batch(path, arguments, shell: program)
      } else {
        program = path
        line = (["\"\(path)\""] + arguments.map(Self.quoted)).joined(separator: " ")
      }
    }

    /// As Windows' own function `CommandLineToArgvW` and the programs in C read it.
    static func quoted(_ argument: String) -> String {
      let special = argument.unicodeScalars.contains { $0.value <= 32 || $0 == "\"" }
      guard argument.isEmpty || special else { return argument }
      var text = "\"", slashes = 0
      for scalar in argument.unicodeScalars {
        if scalar == "\\" {
          slashes += 1
        } else {
          // They only have a meaning before a quotation mark.
          if scalar == "\"" { text += String(repeating: "\\", count: slashes + 1) }
          slashes = 0
        }
        text.unicodeScalars.append(scalar)
      }
      return text + String(repeating: "\\", count: slashes) + "\""
    }

    /// Windows' old shell runs a batch file, such as `npm.cmd`. Some signs make it run another command or put in
    /// a variable, and no way of writing them is safe in every batch file. So they are refused.
    static func batch(_ path: String, _ arguments: [String], shell: String) throws -> String {
      for part in [path] + arguments
      where part.unicodeScalars.contains(where: { $0.value < 32 || "\"%".unicodeScalars.contains($0) }) {
        throw Failure(
          "\(programLabel(UserPath.split(path).name)) is a batch file, and Windows cannot hand over "
            + "\" or % or a line break to one safely")
      }
      let plain = CharacterSet(
        charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./:\\+@")
      let words = arguments.map { word -> String in
        if !word.isEmpty, word.last != "\\", word.unicodeScalars.allSatisfy(plain.contains) { return word }
        let slashes = word.reversed().prefix { $0 == "\\" }.count
        return "\"" + word + String(repeating: "\\", count: slashes) + "\""
      }
      // Without the user's own settings for this shell. It removes the outer quotation marks.
      return "\"\(shell)\" /e:on /v:off /d /s /c \"" + (["\"\(path)\""] + words).joined(separator: " ") + "\""
    }
  }
}

package enum Caller {
  /// The program that started this one. Zero if it is gone.
  package static var parent: Int32 {
    let own = ProcessInfo.processInfo.processIdentifier
    return WindowsComputer.shell(of: own, among: WindowsComputer.processes())?.leader ?? 0
  }
  /// Windows has no user whose files are not their own.
  package static let isRoot = false
}
