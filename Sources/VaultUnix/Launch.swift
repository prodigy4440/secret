import Foundation
import VaultCore

/// How `secret run` starts the command.
package enum Launch {
  /// What the caller gave, each as `NAME=value` with a zero at the end, on a system where this program
  /// clears its own variables first of all. Nil where it does not.
  package static var given: [[CChar]]?

  /// Bytes with a zero at the end, because a value need not be text.
  package static func value(of variable: String) -> [CChar]? {
    guard let given else {
      return getenv(variable).map { Array(UnsafeBufferPointer(start: $0, count: strlen($0) + 1)) }
    }
    let start = start(of: variable)
    // The first one counts, as for the C library.
    return given.first { $0.starts(with: start) }.map { Array($0.dropFirst(start.count)) }
  }

  /// The names of all variables that the caller gave.
  package static var variables: [String] {
    guard let given else { return Array(ProcessInfo.processInfo.environment.keys) }
    return given.map { String(decoding: $0.prefix { $0 != 61 }.map(UInt8.init(bitPattern:)), as: UTF8.self) }
  }

  private static func start(of variable: String) -> [CChar] { Array("\(variable)=".utf8CString.dropLast()) }

  /// For the command. On a Mac, this program has the variable too until the command starts.
  package static func set(_ variable: String, to value: String) throws {
    if given != nil {
      let start = start(of: variable)
      given?.removeAll { $0.starts(with: start) }
      given?.append(start + value.utf8CString)
      return
    }
    guard setenv(variable, value, 1) == 0 else { throw Failure("Cannot set environment") }
  }

  /// The command takes the place of this program. Without `path`, it is found like in a shell. With
  /// `environment`, it gets only those variables, each as `NAME=value` with a zero at the end.
  package static func replaceProgram(
    with command: [String], path: String?, environment: [[CChar]]?, last: () throws -> Void
  ) throws -> Never {
    let words = command.map { strdup($0) } + [nil]
    guard words.dropLast().allSatisfy({ $0 != nil }) else {
      throw Failure("Cannot allocate arguments")
    }
    // Commands run on a thread that blocks most signals, and the new program would inherit that.
    var none = sigset_t()
    sigemptyset(&none)
    pthread_sigmask(SIG_SETMASK, &none, nil)
    try last()
    // Until here, secret itself needs the old one.
    if let environment = environment ?? given { try replaceEnvironment(environment) }
    if let path { execv(path, words) } else { execvp(words[0]!, words) }
    throw Failure("Cannot execute command")
  }

  /// Like `execvp`, but without its habit of giving other files to a shell.
  package static func find(_ command: String, _ search: String) throws -> String {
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

  /// Another start of the same program takes the place of this one, with everything the caller gave. Comes
  /// back only if that is not possible, and then nothing has changed.
  package static func startAgain(_ path: String, _ arguments: [String]) {
    guard let given else { return }
    let words = arguments.map { strdup($0) } + [nil], variables = given.map { strdup(Array($0)) } + [nil]
    defer { (words + variables).forEach { free($0) } }
    var none = sigset_t(), old = sigset_t()
    sigemptyset(&none)
    pthread_sigmask(SIG_SETMASK, &none, &old)
    execve(path, words, variables)
    pthread_sigmask(SIG_SETMASK, &old, nil)
  }

  /// Built from nothing, so that no unusual entry of the old environment can stay.
  private static func replaceEnvironment(_ variables: [[CChar]]) throws {
    let entries = UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>.allocate(capacity: variables.count + 1)
    for (index, variable) in variables.enumerated() {
      guard let copy = strdup(variable) else { throw Failure("Cannot set environment") }
      entries[index] = copy
    }
    entries[variables.count] = nil
    #if os(macOS)
      _NSGetEnviron().pointee = entries
    #else
      // Backwards, because of two with the same name the first one counts.
      guard clearenv() == 0,
        variables.indices.reversed().allSatisfy({ !variables[$0].contains(61) || putenv(entries[$0]!) == 0 })
      else { throw Failure("Cannot set environment") }
    #endif
  }
}

package enum Caller {
  /// The program that started this one.
  package static var parent: Int32 { getppid() }
  package static var isRoot: Bool { geteuid() == 0 }
}
