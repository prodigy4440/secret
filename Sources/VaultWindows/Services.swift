import Foundation
import VaultCore
import WindowsCalls

/// The services of an installed version. `Installer` uses nothing else of Windows, so tests can stand in for it.
package protocol Services {
  /// Makes them, or changes them to what this version needs.
  func register() throws
  func start() throws
  func stop() throws
  func remove() throws
  /// What the running service says: its version, and how much it can read of what all users have.
  func health() throws -> (version: String, readable: Int)
}

/// What Windows, and nobody else, starts this program for.
enum ServiceProgram {
  static func run(_ arguments: [String]) throws {
    switch arguments {
    case ["service", "host"]: try WindowsService.run { try PipeHost.installed(keys: ChipKeys()).host }
    case ["service", "web-host"]:
      try WindowsService.run(name: WebAccount.name, sid: WebAccount.sid) {
        try WebHost(words: "service web-helper")
      }
    case _ where arguments.count == 3 && arguments.starts(with: ["service", "web-helper"]):
      try WebHelper.serve(arguments[2])
    case ["service", "forget"]: try WindowsService.run { ForgetKeys() }
    default: return
    }
    exit(0)
  }
}

/// Deletes the keys in the chip, which only the service's account can. Afterwards nobody can ever open a vault
/// that they lock, not even from a copy.
private final class ForgetKeys: ServicePart {
  static var answer: URL { WindowsService.data.appendingPathComponent("forgotten") }

  func start() throws {
    let files = try WindowsFiles()
    try files.checkFolder(WindowsService.data)
    // Not while the service starts, because Windows does not allow keys then.
    Thread {
      Thread.sleep(forTimeInterval: 1)
      let keys = ChipKeys()
      let isDone = !keys.isAvailable || (try? keys.delete()) != nil
      try? files.place(Data((isDone ? "yes" : "no").utf8), to: Self.answer)
    }.start()
  }
  func stop() {}
}

/// The three real ones. Each has its own account, or rights, for what it does.
package struct WindowsServices: Services {
  static let screen = "SecretScreen"
  private static let accounts: [(name: String, title: String, about: String)] = [
    (
      screen, "secret: separate screen",
      "Shows the questions of secret where other programs cannot reach them."
    ),
    (WebAccount.name, "secret: websites", "Sends the requests of secret to websites. Cannot open the vault."),
    (ServiceAccount.name, "secret: vault", "Keeps credentials encrypted, away from other programs."),
  ]
  static let programs = ["secret.exe", "secret-screen.exe"]
  /// Where the programs are.
  let folder: URL

  package init(_ folder: URL) { self.folder = folder }

  private static func check(_ error: UInt32, _ what: String) throws {
    guard error == 0 else { throw Failure("\(what) (Windows error \(error))") }
  }

  private func command(_ program: String, _ words: String) -> String {
    "\"\(folder.appendingPathComponent(program).windowsPath)\" \(words)"
  }

  package func register() throws { try register(vaultWords: "service host") }

  private func register(vaultWords: String) throws {
    try makeData()
    for (name, title, about) in Self.accounts {
      let isScreen = name == Self.screen
      let command =
        isScreen
        ? command("secret-screen.exe", "service")
        : command("secret.exe", name == WebAccount.name ? "service web-host" : vaultWords)
      // The screen's service opens the desktop of a session, which only the system may. The others need no more
      // than every program has, and refuse to start with more.
      let privileges =
        isScreen
        ? "SeTcbPrivilege\0SeAssignPrimaryTokenPrivilege\0SeChangeNotifyPrivilege\0"
        : "SeChangeNotifyPrivilege\0"
      try Self.check(win_log_prepare(wide(name)), "Cannot prepare Windows' log")
      let account = isScreen ? nil : wide("NT SERVICE\\\(name)")
      let error = Self.install(
        wide(name), wide(title), wide(about), wide(command), account, wide(privileges),
        isRestricted: name == ServiceAccount.name)
      try Self.check(error, "Cannot install the service \(name)")
    }
    for program in Self.programs {
      try Self.check(win_leave_out_of_reports(wide(program), 1), "Cannot switch off reports about crashes")
    }
  }

  private static func install(
    _ name: [UInt16], _ title: [UInt16], _ about: [UInt16], _ command: [UInt16], _ account: [UInt16]?,
    _ privileges: [UInt16], isRestricted: Bool
  ) -> UInt32 {
    name.withUnsafeBufferPointer { name in
      title.withUnsafeBufferPointer { title in
        about.withUnsafeBufferPointer { about in
          command.withUnsafeBufferPointer { command in
            privileges.withUnsafeBufferPointer { privileges in
              func install(_ account: UnsafePointer<UInt16>?) -> UInt32 {
                var plan = win_service_plan(
                  name: name.baseAddress, title: title.baseAddress, about: about.baseAddress,
                  command: command.baseAddress, account: account, privileges: privileges.baseAddress,
                  is_restricted: isRestricted ? 1 : 0)
                return win_service_install(&plan)
              }
              return account?.withUnsafeBufferPointer { install($0.baseAddress) } ?? install(nil)
            }
          }
        }
      }
    }
  }

  /// Protected from its first moment. If anybody else made one there before, the service does not start.
  private func makeData() throws {
    let sid = ServiceAccount.sid
    let access = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;\(sid))"
    let data = WindowsService.data
    let error = win_make_folder(wide(try WindowsFiles.path(data)), wide(access))
    if error == UInt32(win_already_exists) {
      do { try WindowsFiles(owner: sid).checkFolder(data) } catch {
        throw Failure(
          "The folder \(data.windowsPath) is there already, and others can use it. If it is not from you, "
            + "delete it and try again")
      }
      return
    }
    try Self.check(error, "Cannot make the folder \(data.windowsPath)")
  }

  /// Deletes everybody's credentials. Returns whether the keys in the chip are gone too.
  func deleteCredentials() throws -> Bool {
    try stop()
    let data = WindowsService.data, answer = ForgetKeys.answer
    try? FileManager.default.removeItem(at: answer)
    try register(vaultWords: "service forget")
    var said: Data?
    if win_service_start(wide(ServiceAccount.name), 30_000) == 0 {
      let end = Date().addingTimeInterval(30)
      while said?.isEmpty ?? true, Date() < end {
        Thread.sleep(forTimeInterval: 0.2)
        said = FileManager.default.contents(atPath: answer.path)
      }
    }
    try stop()
    try FileManager.default.removeItem(at: data)
    return said == Data("yes".utf8)
  }

  package func start() throws {
    for (name, _, _) in Self.accounts {
      try Self.check(win_service_start(wide(name), 30_000), "The service \(name) does not start")
    }
  }

  /// The vault's service first, because it finishes what it is doing with the help of the others.
  package func stop() throws {
    for (name, _, _) in Self.accounts.reversed() {
      try Self.check(win_service_stop(wide(name), 60_000), "The service \(name) does not stop")
    }
  }

  package func remove() throws {
    for (name, _, _) in Self.accounts.reversed() {
      try Self.check(win_service_remove(wide(name)), "Cannot remove the service \(name)")
      try Self.check(win_log_remove(wide(name)), "Cannot clean Windows' log")
    }
    for program in Self.programs {
      try Self.check(win_leave_out_of_reports(wide(program), 0), "Cannot clean the settings of reports")
    }
  }

  package func health() throws -> (version: String, readable: Int) {
    guard case .status(let version, _, let entries) = try ServiceClient.health() else {
      throw Failure("Unexpected answer from the service")
    }
    return (version, entries)
  }
}

/// The list of folders in which every user's console looks for a program.
package enum SearchPath {
  /// Nil if nothing has to change. Everything else in the list stays exactly as it was.
  static func changed(_ list: String, folder: String, isThere: Bool) -> String? {
    let own = comparable(folder)
    func isIt(_ part: Substring) -> Bool {
      let part = part.trimmingCharacters(in: ["\""])
      return comparable(expanded(part), on: own.prefix(3)) == own
    }
    let parts = list.split(separator: ";", omittingEmptySubsequences: false)
    guard parts.contains(where: isIt) != isThere else { return nil }
    guard isThere else { return parts.filter { !isIt($0) }.joined(separator: ";") }
    return list.isEmpty || list.hasSuffix(";") ? list + folder : list + ";" + folder
  }

  private static func expanded(_ text: String) -> String {
    let (error, value) = readText(32_768) { win_expand(wide(text), &$0, UInt32($0.count)) }
    return error == 0 ? value : text
  }

  /// The same for every way to write the same folder. Only looks on this drive, because the system would sign in
  /// to other computers for a folder there.
  private static func comparable(_ path: String, on drive: Substring? = nil) -> String {
    var path = path.replacingOccurrences(of: "/", with: "\\")
    if UserPath.isFull(path), drive.map({ path.lowercased().hasPrefix($0) }) ?? true {
      path = long(UserPath.absolute(path) ?? path)
    }
    while path.hasSuffix("\\") { path.removeLast() }
    return path.lowercased()
  }

  /// The last folders may no longer exist, because an uninstallation deletes them first.
  private static func long(_ path: String) -> String {
    let (error, found) = readText(32_768) { win_long_path(wide(path), &$0, UInt32($0.count)) }
    if error == 0 { return found }
    let (folder, name) = UserPath.split(path)
    guard UserPath.isFull(folder), folder.count < path.count, !name.isEmpty else { return path }
    let parent = long(folder)
    return (parent.hasSuffix("\\") ? parent : parent + "\\") + name
  }

  static func set(_ folder: URL, isThere: Bool) throws {
    let (error, list) = readText(32_768) { win_search_path(&$0, UInt32($0.count)) }
    // An empty list after an error would replace everybody's.
    guard error == 0 else { throw Failure("Cannot read the PATH of this computer") }
    guard let new = changed(list, folder: folder.windowsPath, isThere: isThere) else { return }
    guard new.utf16.count < 32_000, win_set_search_path(wide(new)) == 0 else {
      throw Failure("Cannot change the PATH of this computer")
    }
  }
}

extension URL {
  /// As people write it on Windows.
  package var windowsPath: String {
    var path = path.replacingOccurrences(of: "/", with: "\\")
    if path.hasPrefix("\\"), path.dropFirst(2).first == ":" { path.removeFirst() }
    return path
  }
}
