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

/// The account that sends requests to websites. It cannot open the vault. Its service has the type
/// `unrestricted`, because Windows makes no safe connection for one that may write only its own files.
package enum WebAccount {
  package static let name = "SecretWeb"
  package static let sid = "S-1-5-80-483946638-122068358-3381359883-3229547645-3011031164"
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

  /// Each service refuses to run with more rights than it needs, or where others could change its files.
  package static func check(_ sid: String = sid) throws {
    var isRestricted: Int32 = 0
    var privileges: UInt32 = 0
    guard try current() == sid else { throw Failure("Only Windows starts the service") }
    guard win_is_restricted_to(wide(sid), &isRestricted) == 0, isRestricted != 0 || sid == WebAccount.sid,
      win_extra_privileges(&privileges) == 0, privileges == 0
    else { throw Failure("The service has more rights than it needs. Install it again") }
  }
}

/// Numbers for the users of this computer. The rest of the program knows a user by a number, but Windows
/// has only long identifiers. The last part of one is not enough, because two domains can both have it.
///
/// Whose number it is lies beside the folder with that user's vault, and nowhere else. A list of its own
/// could be older than the vaults, and would then give somebody's number, and so the vault, to another user.
package final class Accounts: @unchecked Sendable {
  private static let first: UserID = 1000
  private static let ending = ".account"
  private let lock = NSLock()
  private let files: any Files
  private let users: URL
  private var numbers: [String: UserID] = [:]

  package init(root: URL, files: any Files) throws {
    self.files = files
    users = root.appendingPathComponent("users")
    try files.makeFolder(root)
    try files.makeFolder(users)
    var vaults: Set<UserID> = []
    for name in try files.list(users) {
      if let vault = UserID(name) { vaults.insert(vault) }
      guard name.hasSuffix(Self.ending) else { continue }
      let file = users.appendingPathComponent(name)
      guard let number = UserID(name.dropLast(Self.ending.count)), number >= Self.first,
        let sid = try? String(decoding: files.read(file, limit: 256), as: UTF8.self), sid.hasPrefix("S-1-"),
        numbers.updateValue(number, forKey: sid) == nil
      else { throw Failure("The file \(name) is damaged, so nobody's vault can be told apart") }
    }
    guard vaults.isSubset(of: numbers.values) else {
      throw Failure("It is not known whose vault one of them is, so none is opened")
    }
  }

  /// Whose number it is.
  package func sid(of number: UserID) -> String? {
    lock.withLock { numbers.first { $0.value == number }?.key }
  }

  /// The user's number, which never changes and is never given to anybody else.
  package func number(for sid: String) throws -> UserID {
    try lock.withLock {
      if let known = numbers[sid] { return known }
      let number = (numbers.values.max() ?? Self.first - 1) + 1
      let file = users.appendingPathComponent("\(number)\(Self.ending)")
      try files.write(Data(sid.utf8), to: file, replacing: false) { _ in }
      numbers[sid] = number
      return number
    }
  }
}
