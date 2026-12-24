import Foundation
import VaultCore

/// How `secret run` starts the command.
package enum Launch {
  /// For the command. Until it starts, this program has the variable too.
  package static func set(_ variable: String, to value: String) throws {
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
    if let environment { try replaceEnvironment(environment) }
    if let path { execv(path, words) } else { execvp(words[0]!, words) }
    throw Failure("Cannot execute command")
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
      guard clearenv() == 0, (0..<variables.count).allSatisfy({ putenv(entries[$0]!) == 0 }) else {
        throw Failure("Cannot set environment")
      }
    #endif
  }
}

package enum Caller {
  /// The program that started this one.
  package static var parent: Int32 { getppid() }
  package static var isRoot: Bool { geteuid() == 0 }
}
