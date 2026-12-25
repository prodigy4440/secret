import Foundation
import VaultCore

/// `run --clean-env [--keep NAME ...]`. The command gets only the credentials, these variables and the
/// kept ones.
struct CleanRun {
  #if os(Windows)
    /// Many programs do not even start there without the first ones.
    static let basics = [
      "SystemRoot", "SystemDrive", "windir", "ComSpec", "PATH", "PATHEXT", "TEMP", "TMP", "OS",
      "USERPROFILE", "USERNAME", "USERDOMAIN", "COMPUTERNAME", "HOMEDRIVE", "HOMEPATH", "HOME", "APPDATA",
      "LOCALAPPDATA", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432",
      "CommonProgramFiles", "CommonProgramFiles(x86)", "CommonProgramW6432", "NUMBER_OF_PROCESSORS",
      "PROCESSOR_ARCHITECTURE", "TERM", "TZ", "LANG",
    ]
    /// Upper and lower case mean the same there.
    static func same(_ name: String) -> String { name.uppercased() }
  #else
    static let basics = [
      "HOME", "USER", "LOGNAME", "SHELL", "PATH", "TMPDIR", "TERM", "TZ", "LANG", "LC_ALL", "LC_COLLATE",
      "LC_CTYPE", "LC_MESSAGES", "LC_MONETARY", "LC_NUMERIC", "LC_TIME",
    ]
    static func same(_ name: String) -> String { name }
  #endif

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
      guard !kept.map(same).contains(same(name)) else { throw Failure("\(name) is kept twice") }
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
    credentials: Set<String>, value: (String) -> [CChar]? = Launch.value(of:)
  ) throws -> [[CChar]] {
    let credentials = Set(credentials.map(Self.same)), basics = Set(Self.basics.map(Self.same))
    for name in kept {
      guard !credentials.contains(Self.same(name)) else {
        throw Failure("\(name) is also the name for a credential")
      }
      guard value(name) != nil else { throw Failure("\(name) is not set, so it cannot be kept") }
    }
    let names = Self.basics + kept.filter { !basics.contains(Self.same($0)) }
    return names.filter { !credentials.contains(Self.same($0)) }.compactMap { name in
      value(name).map { Array("\(name)=".utf8CString.dropLast()) + $0 }
    }
  }
}
