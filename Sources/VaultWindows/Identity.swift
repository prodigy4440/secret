import Foundation
import VaultCore
import WindowsCalls

/// Text as Windows wants it.
func wide(_ text: String) -> [UInt16] { Array(text.utf16) + [0] }

/// Text that a Windows call writes. Throws nothing itself, because each caller has its own words.
func readText(_ length: Int = 256, _ fill: (inout [UInt16]) -> UInt32) -> (error: UInt32, text: String) {
  var buffer = [UInt16](repeating: 0, count: length)
  let error = fill(&buffer)
  return (error, String(decoding: buffer.prefix { $0 != 0 }, as: UTF16.self))
}

/// The account the service runs as, which Windows makes from the service's name and nobody can log in to.
package enum ServiceAccount {
  package static let name = "SecretVault"
  /// Windows always makes the same number from the same name, so nobody has to be asked for it. Only an
  /// administrator can install a service, and so get this account.
  package static let sid = "S-1-5-80-1366947917-4160540863-4181564779-3323764380-959008761"

  /// The account of this process.
  package static func current() throws -> String {
    let (error, text) = readText { win_own_sid(&$0, UInt32($0.count)) }
    guard error == 0 else { throw Failure("Windows does not say which account this is") }
    return text
  }

  /// The service refuses to run with more rights than it needs, or where others could change its files.
  package static func check() throws {
    var isRestricted: Int32 = 0
    var privileges: UInt32 = 0
    guard try current() == sid else { throw Failure("Only Windows starts the service") }
    guard win_is_restricted_to(wide(sid), &isRestricted) == 0, isRestricted != 0,
      win_extra_privileges(&privileges) == 0, privileges == 0
    else { throw Failure("The service has more rights than it needs. Install it again") }
  }
}

/// Numbers for the users of this computer. The rest of the program knows a user by a number, but Windows
/// has only long identifiers. The last part of one is not enough, because two domains can both have it.
package final class Accounts: @unchecked Sendable {
  private static let first: UserID = 1000
  private let lock = NSLock()
  private let files: any Files
  private let file: URL
  private var numbers: [String: UserID]

  package init(root: URL, files: any Files) throws {
    self.files = files
    file = root.appendingPathComponent("accounts.json")
    try files.makeFolder(root)
    guard files.state(file) != nil else {
      // With new numbers, somebody could get another user's vault.
      let users = root.appendingPathComponent("users")
      guard try files.state(users) == nil || files.list(users).isEmpty else {
        throw Failure("The list of users is missing, so nobody's vault can be told apart")
      }
      numbers = [:]
      return
    }
    do {
      numbers = try JSONDecoder().decode([String: UserID].self, from: files.read(file, limit: Wire.limit))
    } catch { throw Failure("The list of users is damaged, so nobody's vault can be told apart") }
    guard Set(numbers.values).count == numbers.count, numbers.values.allSatisfy({ $0 >= Self.first }) else {
      throw Failure("The list of users is damaged, so nobody's vault can be told apart")
    }
  }

  /// The user's number, which never changes and is never given to anybody else.
  package func number(for sid: String) throws -> UserID {
    try lock.withLock {
      if let known = numbers[sid] { return known }
      var new = numbers
      let number = (numbers.values.max() ?? Self.first - 1) + 1
      new[sid] = number
      let encoder = JSONEncoder()
      encoder.outputFormatting = .sortedKeys
      try files.write(encoder.encode(new), to: file, replacing: true) { _ in }
      numbers = new
      return number
    }
  }
}
