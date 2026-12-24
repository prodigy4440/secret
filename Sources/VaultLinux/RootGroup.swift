import Foundation
import VaultCore

/// Who can use a write permission of the group `root` (number 0). Some systems, such as Fedora's image for
/// clouds, give that group one for `/`. It is harmless while only root is in the group.
///
/// Two limits: an account of a directory service is only found if the system lists it, names it as a member,
/// or is setting it up now. And nobody can see here that a service runs with `Group=root`.
struct RootGroup {
  /// The content of a file, or nil if it cannot be read.
  var file: (String) -> String? = { path in
    FileManager.default.contents(atPath: path).map { String(decoding: $0, as: UTF8.self) }
  }
  /// What a program of the system prints, or nil if it fails. These also know accounts from elsewhere.
  var ask: (String, [String]) -> String? = { program, arguments in
    (try? Command.check(program, arguments)).map { String(decoding: $0, as: UTF8.self) }
  }

  /// Who else than root could change something with these permissions, or nil if nobody could.
  static func problem(
    mode: mode_t, owner: uid_t, group: gid_t, for user: String?, _ accounts: RootGroup = RootGroup()
  ) -> String? {
    if owner != 0 || mode & 0o002 != 0 { return "Others than root" }
    if mode & 0o020 == 0 { return nil }
    return group == 0 ? accounts.other(user) : "Others than root"
  }

  /// Somebody else in the group, or nil if there is nobody.
  func other(_ user: String?) -> String? {
    guard let group = ask("/usr/bin/getent", ["group", "0"]),
      let members = fields(group).first(where: { $0.count == 4 && $0[2] == "0" })?[3]
    else { return "Unknown members of the group root" }
    if let member = members.split(separator: ",").first(where: { $0 != "root" }) {
      return "\(member), a member of the group root,"
    }
    if let user {
      guard let groups = ask("/usr/bin/id", ["-G", "--", user]) else {
        return "\(user), whose groups are unknown,"
      }
      if groups.split(whereSeparator: \.isWhitespace).contains("0") {
        return "\(user), who is in the group root,"
      }
    }
    guard let all = ask("/usr/bin/getent", ["passwd"]) else { return "Unknown accounts" }
    let accounts = fields(all)
    guard accounts.contains(where: { $0.first == "root" }) else { return "Unknown accounts" }
    for account in accounts {
      guard account.count == 7, let number = UserID(account[2]) else {
        return "An account that cannot be read"
      }
      if account[3] == "0", number != 0, !isUnused(account[0], number, shell: account[6]) {
        return "\(account[0]), whose group is root,"
      }
    }
    return nil
  }

  /// Fedora has accounts such as `sync` in this group. Nobody can use them: they belong to the system, have
  /// no shell and no password. All three have to be certain.
  private func isUnused(_ name: String, _ number: UserID, shell: String) -> Bool {
    guard let shells = file("/etc/shells"), let shadow = file("/etc/shadow"),
      let password = fields(shadow).first(where: { $0.first == name && $0.count > 1 })?[1]
    else { return false }
    // Nothing there means /bin/sh.
    let isShell = shell.isEmpty || shells.split(separator: "\n").contains { $0 == shell }
    return number < firstOfPeople && !isShell && (password.hasPrefix("!") || password.hasPrefix("*"))
  }

  /// The numbers of people start here.
  private var firstOfPeople: UserID {
    for line in (file("/etc/login.defs") ?? "").split(separator: "\n") {
      let words = line.split(whereSeparator: \.isWhitespace)
      if words.count > 1, words[0] == "UID_MIN", let number = UserID(words[1]) { return number }
    }
    return 1000
  }

  private func fields(_ text: String) -> [[String]] {
    text.split(separator: "\n").map {
      $0.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
    }
  }
}
