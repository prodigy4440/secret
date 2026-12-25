import Foundation
import VaultCore
import WindowsCalls

/// What an installed version says about itself.
package struct InstallRecord: Codable, Equatable {
  package let version: String

  static func read(_ folder: URL) throws -> InstallRecord {
    let file = folder.appendingPathComponent("record.json")
    guard let data = FileManager.default.contents(atPath: file.path),
      let record = try? JSONDecoder().decode(InstallRecord.self, from: data)
    else { throw Failure("\(file.windowsPath) is damaged") }
    return record
  }
}

/// Installing, updating, going back and removing, as an administrator. Each can be run again after it was
/// interrupted anywhere.
///
/// The installer only puts the files of a version into `package/`. A version in use is in `bin/`, so that
/// going back does not need the installer. A change goes like this:
/// 1. `next/` gets the new version.
/// 2. `old/` gets a copy of the one in use.
/// 3. `changing` appears. From here, an interrupted change goes back to `old/`.
/// 4. The services stop, the files change, and the services start.
/// 5. If the service then answers, `changing` disappears and `old/` becomes `previous/`.
package struct Installer {
  enum Stage: String, CaseIterable {
    case staged, kept, marked, stopped, replaced, started, healthy, finished
  }
  /// Stands for the end of this program. Only tests throw it.
  struct Interrupted: Error {}

  let folder: URL
  let services: any Services
  /// Everybody with a vault, and how many credentials are in it.
  let vaults: () throws -> [(user: UserID, entries: Int)]
  var seconds: TimeInterval = 30
  /// For a file that another program has open. 50 milliseconds lie between two tries.
  var tries = 100
  var reached: (Stage) throws -> Void = { _ in }

  private let files = FileManager.default

  /// Lets only one change run at a time.
  package func alone<T>(_ work: () throws -> T) throws -> T {
    let file = folder.appendingPathComponent("lock")
    var handle: win_handle?
    // Only administrators can open it, so nobody else can block it.
    guard
      win_hold(wide(try WindowsFiles.path(file)), wide("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"), &handle) == 0,
      let handle
    else { throw Failure("Another change to secret is in progress, or \(folder.windowsPath) is missing") }
    defer {
      win_close(handle)
      try? files.removeItem(at: file)
    }
    return try work()
  }

  init(
    folder: URL, services: any Services, vaults: @escaping () throws -> [(user: UserID, entries: Int)]
  ) {
    (self.folder, self.services, self.vaults) = (folder, services, vaults)
  }

  /// The installed one.
  package static var here: Installer {
    let folder = URL(
      fileURLWithPath: ProcessInfo.processInfo.environment["ProgramFiles"] ?? "C:\\Program Files"
    ).appendingPathComponent("secret")
    return Installer(
      folder: folder, services: WindowsServices(folder.appendingPathComponent("bin")), vaults: savedVaults)
  }

  package var package: URL { folder.appendingPathComponent("package") }
  package var bin: URL { folder.appendingPathComponent("bin") }
  private var next: URL { folder.appendingPathComponent("next") }
  private var old: URL { folder.appendingPathComponent("old") }
  private var previous: URL { folder.appendingPathComponent("previous") }
  private var changing: URL { folder.appendingPathComponent("changing") }
  /// Files that a running program still uses. Windows lets them move, but not go.
  private var trash: URL { folder.appendingPathComponent("trash") }

  private func exists(_ url: URL) -> Bool { files.fileExists(atPath: url.path) }
  package var isInstalled: Bool { exists(bin.appendingPathComponent("record.json")) }
  package var isUnfinished: Bool { exists(changing) }
  /// The version that `downgrade` returns to.
  package var earlier: InstallRecord? { try? .read(previous) }

  // MARK: Install, update and go back

  /// Makes the version in `source` the one in use.
  package func change(to source: URL, _ new: InstallRecord) throws {
    try recover()
    let before = isInstalled ? try InstallRecord.read(bin) : nil
    try copy(source, to: next, new)
    try reached(.staged)
    // Nothing to compare with if the version in use does not work. Updating may be the repair.
    let earlier = before == nil ? nil : try? state()
    if let before { try copy(bin, to: old, before) }
    try reached(.kept)
    try write(Data(), to: changing)
    do {
      try reached(.marked)
      try services.stop()
      try reached(.stopped)
      try replace(with: next)
      try services.register()
      try reached(.replaced)
      try services.start()
      try reached(.started)
      try waitForHealth(new.version, since: earlier)
      try reached(.healthy)
    } catch let error as Interrupted { throw error } catch {
      do { try recover() } catch let second {
        throw Failure("\(error). \(second). The earlier state is not back yet. Try the same again")
      }
      throw Failure(
        before.map { "\(error). Version \($0.version) is running again" }
          ?? "\(error). secret was not installed")
    }
    try remove(changing)
    try reached(.finished)
    try tidy()
  }

  package func goBack() throws {
    // That can bring back an earlier version by itself.
    try recover()
    guard let earlier else { throw Failure("There is no earlier version to go back to") }
    try change(to: previous, earlier)
  }

  /// When Windows' installer fails, or is cancelled, after `new` is in use already. Its own files go back too.
  package func undo(_ new: InstallRecord) throws {
    try recover()
    guard isInstalled, try InstallRecord.read(bin) == new else { return }
    if earlier == nil { try uninstall() } else { try goBack() }
  }

  /// Takes back a change that had begun but not succeeded.
  package func recover() throws {
    guard isUnfinished else { return try tidy() }
    // The first installation. Nothing was there before.
    guard exists(old) else { return try removeFiles() }
    try services.stop()
    try replace(with: old)
    try services.register()
    try services.start()
    // A version that did not work before does not have to work now.
    try? waitForHealth(InstallRecord.read(old).version, since: nil)
    try remove(changing)
    try tidy()
  }

  /// Without `changing`, `old/` is either the version before a finished change, or only a copy of the one in
  /// use.
  private func tidy() throws {
    if exists(old) {
      if let kept = try? InstallRecord.read(old), isInstalled, try kept != InstallRecord.read(bin) {
        try remove(previous)
        try again { try files.moveItem(at: old, to: previous) }
      } else {
        try remove(old)
      }
    }
    try remove(next)
    // What is still in use stays until the next time.
    try? files.removeItem(at: trash)
  }

  // MARK: Files

  private func names(in folder: URL) throws -> [String] {
    try files.contentsOfDirectory(atPath: folder.path)
  }

  /// The record comes last, so that a folder without one is not a version.
  private func copy(_ source: URL, to target: URL, _ record: InstallRecord) throws {
    try remove(target)
    try files.createDirectory(at: target, withIntermediateDirectories: false)
    for name in try names(in: source) where name != "record.json" {
      let new = target.appendingPathComponent(name)
      try files.copyItem(at: source.appendingPathComponent(name), to: new)
      try flush(new)
    }
    try write(JSONEncoder().encode(record), to: target.appendingPathComponent("record.json"))
  }

  /// Every file is copied from `version`, which stays, so that this can be repeated.
  private func replace(with version: URL) throws {
    if !exists(bin) { try files.createDirectory(at: bin, withIntermediateDirectories: false) }
    let record = "record.json"
    // Without its record, what is in between is not taken for an installed version.
    let former = try names(in: bin)
    for name in former.filter({ $0 == record }) + former.filter({ $0 != record }) { try discard(bin, name) }
    for name in try names(in: version).filter({ $0 != record }) + [record] {
      let new = bin.appendingPathComponent(name)
      try files.copyItem(at: version.appendingPathComponent(name), to: new)
      try flush(new)
    }
  }

  /// Also works while the file is a running program.
  private func discard(_ folder: URL, _ name: String) throws {
    if !exists(trash) { try files.createDirectory(at: trash, withIntermediateDirectories: false) }
    let new = trash.appendingPathComponent("\(UUID())-\(name)")
    try again { try files.moveItem(at: folder.appendingPathComponent(name), to: new) }
  }

  private func remove(_ url: URL) throws { try again { if exists(url) { try files.removeItem(at: url) } } }

  /// Another program, such as an antivirus program, can have a file open for a moment. Then it stays where it
  /// is, and a change that stops there can leave the service stopped.
  private func again(_ work: () throws -> Void) throws {
    for _ in 1..<tries {
      do { return try work() } catch {
        guard Self.isInUse(error) else { throw error }
        Thread.sleep(forTimeInterval: 0.05)
      }
    }
    try work()
  }

  /// Foundation has Windows' own number only in an error that it does not publish.
  private static func isInUse(_ error: Error) -> Bool {
    guard let inner = (error as? CocoaError)?.userInfo[NSUnderlyingErrorKey] else { return false }
    return Mirror(reflecting: inner).descendant("code") as? UInt32 == UInt32(win_in_use)
  }

  private func write(_ data: Data, to file: URL) throws {
    guard files.createFile(atPath: file.path, contents: data) else {
      throw Failure("Cannot write \(file.windowsPath)")
    }
    try flush(file)
  }

  private func flush(_ file: URL) throws {
    var handle: win_handle?
    guard win_open(wide(try WindowsFiles.path(file)), win_flush, nil, &handle) == 0, let handle else {
      throw Failure("Cannot save \(file.windowsPath)")
    }
    defer { win_close(handle) }
    guard win_flush_now(handle) == 0 else { throw Failure("Cannot save \(file.windowsPath)") }
  }

  // MARK: Does it work?

  /// Everybody with a vault, and how much of what is on the disk the service cannot read. The number says
  /// something only in comparison, because the service also counts the vaults themselves.
  private struct State {
    let users: Set<UserID>
    let unread: Int
  }

  private func state() throws -> State {
    for _ in 0..<10 {
      let before = try vaults(), service = try services.health(), after = try vaults()
      // Otherwise somebody has just saved or deleted something.
      guard before.elementsEqual(after, by: ==) else { continue }
      return State(
        users: Set(after.map(\.user)), unread: after.reduce(0) { $0 + $1.entries } - service.readable)
    }
    throw Failure("The credentials are changing all the time")
  }

  private func waitForHealth(_ version: String, since earlier: State?) throws {
    let end = Date().addingTimeInterval(seconds)
    while true {
      do {
        guard try services.health().version == version else { throw Failure("Another version answered") }
        guard let earlier else { return }
        let now = try state()
        guard now.users.isSuperset(of: earlier.users), now.unread <= earlier.unread else {
          throw Failure("Version \(version) cannot read all credentials")
        }
        return
      } catch {
        guard Date() < end else { throw Failure("The service does not work. \(error)") }
        Thread.sleep(forTimeInterval: 0.3)
      }
    }
  }

  /// Counted without opening anything. A folder that cannot be read is an error, because then nobody could be
  /// told what is in it.
  package static func savedVaults() throws -> [(user: UserID, entries: Int)] {
    let users = WindowsService.data.appendingPathComponent("users")
    guard FileManager.default.fileExists(atPath: users.path) else { return [] }
    let files = WindowsFiles(owner: ServiceAccount.sid)
    return try files.list(users).compactMap(UserID.init).sorted().map { user in
      let folder = users.appendingPathComponent("\(user)/\(Vault.sealedName)")
      guard files.state(folder) != nil else { return (user, 0) }
      return (user, try SealedVault(folder: folder, files: files, uid: user).count())
    }
  }

  // MARK: Remove

  /// Credentials stay. `package/` belongs to the installer, which removes it afterwards.
  package func uninstall() throws {
    // If this is interrupted, the next try goes on with it.
    try services.stop()
    try remove(old)
    try write(Data(), to: changing)
    try removeFiles()
  }

  /// Windows' installer deletes `package/` as soon as this program, which is in there, has ended. If somebody
  /// looks at a file then, for example because this program has just started, Windows wants a restart.
  package func waitForPackage() {
    for name in (try? names(in: package)) ?? [] {
      guard let path = try? WindowsFiles.path(package.appendingPathComponent(name)) else { continue }
      // The same name again changes nothing, but Windows only allows it if the file could also be deleted.
      for _ in 1..<tries where win_move(wide(path), wide(path), 0) == UInt32(win_in_use) {
        Thread.sleep(forTimeInterval: 0.05)
      }
    }
  }

  private func removeFiles() throws {
    try services.stop()
    try services.remove()
    if exists(bin) { for name in try names(in: bin) { try discard(bin, name) } }
    for item in [bin, next, previous] { try remove(item) }
    try? files.removeItem(at: trash)
    if exists(trash) {
      // A program that still runs. Windows removes its files at the next start.
      for name in try names(in: trash) {
        _ = win_delete_later(wide(try WindowsFiles.path(trash.appendingPathComponent(name))))
      }
      _ = win_delete_later(wide(try WindowsFiles.path(trash)))
    }
    try remove(changing)
  }
}
