import Foundation
import Prompt
import VaultCore

/// `run --clean-env [--keep NAME ...]`. The command gets only the credentials, these variables and the
/// kept ones.
struct CleanRun {
  static let basics = [
    "HOME", "USER", "LOGNAME", "SHELL", "PATH", "TMPDIR", "TERM", "TZ", "LANG", "LC_ALL", "LC_COLLATE",
    "LC_CTYPE", "LC_MESSAGES", "LC_MONETARY", "LC_NUMERIC", "LC_TIME",
  ]

  let kept: [String]

  /// Nil and the same options for a normal run. Otherwise the rest is a profile or `--env`, as there.
  static func split(_ options: [String]) throws -> (CleanRun?, [String]) {
    guard options.first == "--clean-env" else {
      guard options.first != "--keep" else { throw Failure("Use --clean-env before --keep") }
      return (nil, options)
    }
    var rest = options.dropFirst()
    var kept: [String] = []
    while rest.first == "--keep" {
      rest = rest.dropFirst()
      guard let name = rest.popFirst(), isVariable(name) else {
        throw Failure("Use --keep with the name of a variable")
      }
      guard !kept.contains(name) else { throw Failure("\(name) is kept twice") }
      kept.append(name)
    }
    guard rest.first != "--clean-env" else { throw Failure("Use --clean-env once") }
    return (CleanRun(kept: kept), Array(rest))
  }

  static func isVariable(_ name: String) -> Bool {
    name.wholeMatch(of: #/[A-Za-z_][A-Za-z_0-9]*/#) != nil
  }

  /// Each is `NAME=value` with a zero at the end. Values are bytes, because they need not be text.
  func variables(
    credentials: Set<String>,
    value: (String) -> [CChar]? = {
      getenv($0).map { Array(UnsafeBufferPointer(start: $0, count: strlen($0) + 1)) }
    }
  ) throws -> [[CChar]] {
    for name in kept {
      guard !credentials.contains(name) else { throw Failure("\(name) is also the name for a credential") }
      guard value(name) != nil else { throw Failure("\(name) is not set, so it cannot be kept") }
    }
    let names = Self.basics + kept.filter { !Self.basics.contains($0) }
    return names.filter { !credentials.contains($0) }.compactMap { name in
      value(name).map { Array("\(name)=".utf8CString.dropLast()) + $0 }
    }
  }

  /// Built from nothing, so that no unusual entry of the old environment can stay.
  static func replaceEnvironment(_ variables: [[CChar]]) throws {
    let entries = UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>.allocate(capacity: variables.count + 1)
    for (index, variable) in variables.enumerated() {
      guard let copy = strdup(variable) else { throw Failure("Cannot set environment") }
      entries[index] = copy
    }
    entries[variables.count] = nil
    _NSGetEnviron().pointee = entries
  }
}
