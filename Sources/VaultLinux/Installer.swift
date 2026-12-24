import Foundation
import LinuxCalls
import VaultCore

/// What an installed version says about itself.
package struct InstallRecord: Codable, Equatable {
  package let version: String
  /// The newest credentials that it can read. See `DataFormat`.
  let data: Int

  static let current = InstallRecord(version: VaultCore.version, data: DataFormat.current)

  /// Nil if there is none.
  static func read(_ path: String) throws -> InstallRecord? {
    guard Installer.exists(path) else { return nil }
    guard let data = FileManager.default.contents(atPath: path),
      let record = try? JSONDecoder().decode(InstallRecord.self, from: data)
    else { throw Failure("\(path) is damaged") }
    return record
  }
}

/// Everything that needs root: installing, updating, going back and removing. The commands and the scripts
/// of the packages use the same functions. Each can be run again after it was interrupted anywhere.
///
/// A version is a folder with the program, its units and its record. Among the units is also the rule for
/// the fingerprint reader. A change goes like this:
/// 1. `next/` gets the new version.
/// 2. `old/` gets the one in use. The program in it is the same file under a second name.
/// 3. `changing` appears. From here, an interrupted change goes back to `old/`.
/// 4. The service stops, the old program loses its permission, and the new version takes its place.
/// 5. If the service then answers, `changing` disappears and `old/` becomes `previous/`.
package enum Installer {
  enum Stage: String, CaseIterable {
    case staged, prepared, kept, marked, stopped, stripped, replaced, started, healthy, finished
  }
  package enum Source {
    /// The program that is running, with its units beside it.
    case running
    /// The version before this one.
    case previous
  }

  /// Not in /usr/lib, where SELinux takes the program for a library. The service would then have the rights
  /// of systemd, and could not reach websites.
  static let folder = "/usr/libexec/secret"
  package static let program = folder + "/secret"
  static let record = folder + "/record.json"
  static let next = folder + "/next"
  static let old = folder + "/old"
  static let previous = folder + "/previous"
  static let changing = folder + "/changing"
  /// What a package brings. The files in use never belong to the package itself, so that going back works
  /// the same way with and without one.
  static let packaged = folder + "/package"
  static let units = "/etc/systemd/system"
  /// Lets the service ask the fingerprint reader. It names the account, so both change together.
  static let rule = "secret-fingerprint.rules"
  static let rules = "/usr/share/polkit-1/rules.d"
  /// Where the archive makes the command available. A package has its own link in /usr/bin.
  static let link = "/usr/local/bin/secret"
  package static let data = "/var/lib/secret"
  static let account = "secret-service"
  /// Without members. The kernel gives it to the installed program, which is how the service knows it.
  static let group = "secret-client"
  private static let sockets = ["secret.socket", "secret-web.socket"]

  package static var isPackaged: Bool { exists(packaged + "/secret") }
  package static var isInstalled: Bool { exists(program) }
  package static var isUnfinished: Bool { exists(changing) }

  package static func exists(_ path: String) -> Bool {
    var info = stat()
    return lstat(path, &info) == 0
  }

  // MARK: Before a change

  nonisolated(unsafe) private static var lock: Int32 = -1

  /// Lets only one change run at a time.
  package static func begin() throws {
    guard getuid() == 0 else { throw Failure("Only an administrator can do this. Use sudo") }
    if lock < 0 {
      // Only root can open it, so nobody else can block it.
      lock = open("/run/secret-install.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
    }
    guard lock >= 0, flock(lock, LOCK_EX | LOCK_NB) == 0 else {
      throw Failure("Another change to secret is in progress")
    }
    umask(0o022)
  }

  /// From here, Ctrl-C would only leave something half done. If this program ends anyway, the next one
  /// goes back first.
  private static func ignoreSignals() {
    for number in [SIGINT, SIGTERM, SIGHUP, SIGPIPE, SIGQUIT, SIGTSTP] { signal(number, SIG_IGN) }
  }

  // MARK: Install, update and go back

  /// Makes this version the installed one. Returns how vaults will be locked if that was decided now.
  @discardableResult
  package static func apply(_ source: Source) throws -> ServiceKey.Holder? {
    try begin()
    try SuitableComputer().check()
    ignoreSignals()
    try recover()
    let new = try facts(of: source)
    try DataFormat.check(URL(fileURLWithPath: data), supported: new.data)
    let before = exists(program) ? try InstallRecord.read(record) : nil
    let parent = (folder as NSString).deletingLastPathComponent
    if !exists(parent) { try makeFolder(parent) }
    try checkFolder(parent)
    if !exists(folder) { try makeFolder(folder) }
    try checkFolder(folder)
    try stage(source, new)
    try Platform.reached(.staged)
    try prepareAccount()
    let holder = try prepareKey()
    // Only now, because the group did not exist before. The program gets its permission before its place.
    try permit(next + "/secret")
    try sync(next + "/units")
    try sync(next)
    try Platform.reached(.prepared)
    // Nothing to compare with if the old version no longer works. Updating may be the repair.
    let entries = before == nil ? nil : try? health().entries
    if before != nil { try keep() }
    try Platform.reached(.kept)
    try write(Data(), to: changing)
    try sync(folder)
    do {
      try Platform.reached(.marked)
      try stop()
      try Platform.reached(.stopped)
      // A program that has the old file open could otherwise still start it and be recognised.
      if exists(program) { try strip(program) }
      try Platform.reached(.stripped)
      guard rename(next + "/secret", program) == 0 else { throw Failure("Cannot replace \(program)") }
      try activate(next)
      try Platform.reached(.replaced)
      try start()
      try Platform.reached(.started)
      try waitForHealth(new.version, entries: entries ?? 0)
      try Platform.reached(.healthy)
    } catch {
      do { try recover() } catch let second {
        throw Failure("\(error). \(second). The earlier state is not back yet. Try the same again")
      }
      throw Failure(
        before.map { "\(error). Version \($0.version) is running again" }
          ?? "\(error). secret was not installed")
    }
    try remove(changing)
    try sync(folder)
    try Platform.reached(.finished)
    try tidy()
    if isPackaged { try unlinkCommand() } else { linkCommand() }
    return holder
  }

  private static func facts(of source: Source) throws -> InstallRecord {
    guard source == .previous else { return .current }
    guard let found = try InstallRecord.read(previous + "/record.json"), exists(previous + "/secret") else {
      throw Failure("There is no earlier version to go back to")
    }
    return found
  }

  /// The version that `downgrade` returns to.
  package static var earlier: InstallRecord? { try? facts(of: .previous) }

  /// Takes back a change that had begun but not succeeded.
  package static func recover() throws {
    guard exists(changing) else { return try tidy() }
    // The first installation. Nothing was there before.
    guard exists(old) else { return try removeFiles() }
    try stop()
    if exists(program) { try strip(program) }
    if exists(old + "/secret") {
      guard rename(old + "/secret", program) == 0 else { throw Failure("Cannot restore \(program)") }
      // Nothing happens if both names are for the same file. Then the second one is still there.
      try remove(old + "/secret")
    }
    try activate(old)
    try permit(program)
    try start()
    // A version that did not work before does not have to work now.
    try? waitForHealth(InstallRecord.read(record)?.version, entries: 0)
    try remove(changing)
    try sync(folder)
    try tidy()
  }

  /// Without `changing`, `old/` is either the version before a finished change, or a second name for the
  /// one in use.
  private static func tidy() throws {
    if exists(old) {
      let kept = try? InstallRecord.read(old + "/record.json")
      if let kept, exists(old + "/secret"), try kept != InstallRecord.read(record) {
        try strip(old + "/secret")
        try removeTree(previous)
        guard rename(old, previous) == 0 else { throw Failure("Cannot keep the earlier version") }
      } else {
        try removeTree(old)
      }
    }
    try removeTree(next)
  }

  // MARK: The files of a version

  private static func stage(_ source: Source, _ facts: InstallRecord) throws {
    try removeTree(next)
    try makeFolder(next)
    try makeFolder(next + "/units")
    var file = previous + "/secret"
    var unitFolder = previous + "/units"
    if source == .running {
      // This very file, even if another one has taken its name since.
      file = "/proc/self/exe"
      guard let real = realpath(file, nil) else { throw Failure("Cannot find this program") }
      defer { free(real) }
      unitFolder = (String(cString: real) as NSString).deletingLastPathComponent + "/units"
    }
    let names = ((try? FileManager.default.contentsOfDirectory(atPath: unitFolder)) ?? []).filter(isUnit)
    guard (["secret.service", rule] + sockets).allSatisfy(names.contains) else {
      throw Failure("The files that belong to this program are missing. Use the complete folder of a release")
    }
    for name in names.sorted() {
      guard let unit = FileManager.default.contents(atPath: unitFolder + "/" + name), unit.count < 65536
      else { throw Failure("Cannot read \(name)") }
      try write(unit, to: next + "/units/" + name)
    }
    let input = open(file, O_RDONLY | O_CLOEXEC)
    guard input >= 0 else { throw Failure("Cannot read \(file)") }
    let program = FileHandle(fileDescriptor: input, closeOnDealloc: true)
    try write(mode: 0o755, to: next + "/secret") { try program.read(upToCount: 1 << 20) ?? Data() }
    try write(JSONEncoder().encode(facts), to: next + "/record.json")
  }

  static func isUnit(_ name: String) -> Bool {
    name == rule || name.wholeMatch(of: #/secret(-[a-z]+)?@?\.(service|socket)/#) != nil
  }

  private static func place(of unit: String) -> String { (unit == rule ? rules : units) + "/" + unit }

  /// The units of the version in use.
  private static func activeUnits() throws -> [String] {
    try FileManager.default.contentsOfDirectory(atPath: units).filter { $0 != rule && isUnit($0) }
      + (exists(place(of: rule)) ? [rule] : [])
  }

  /// A second name for the program in use, and copies of what belongs to it.
  private static func keep() throws {
    try removeTree(old)
    try makeFolder(old)
    try makeFolder(old + "/units")
    for name in try activeUnits() { try copy(place(of: name), to: old + "/units/" + name) }
    try copy(record, to: old + "/record.json")
    guard Foundation.link(program, old + "/secret") == 0 else {
      throw Failure("Cannot keep the earlier version")
    }
    try sync(old + "/units")
    try sync(old)
  }

  /// Puts the units and the record of this version in their places.
  private static func activate(_ version: String) throws {
    let names = try FileManager.default.contentsOfDirectory(atPath: version + "/units").filter(isUnit)
    // polkit may be installed later.
    for folder in [(rules as NSString).deletingLastPathComponent, rules] where !exists(folder) {
      try makeFolder(folder)
    }
    for name in try activeUnits() where !names.contains(name) { try remove(place(of: name)) }
    for name in names { try replace(place(of: name), with: version + "/units/" + name) }
    try replace(record, with: version + "/record.json")
    for folder in [units, rules, folder] { try sync(folder) }
    try label([program, record] + names.map(place))
    try systemctl(["daemon-reload"])
    try systemctl(["enable", "--quiet"] + sockets.filter(names.contains))
  }

  // MARK: Permissions

  /// The special permission makes this the program that the service accepts.
  private static func permit(_ path: String) throws {
    guard let id = id(ofGroup: group), lchown(path, 0, id) == 0, chmod(path, 0o2755) == 0 else {
      throw Failure("Cannot set the permission of \(path)")
    }
    try sync(path)
  }

  private static func strip(_ path: String) throws {
    guard chmod(path, 0o755) == 0, lchown(path, 0, 0) == 0 else {
      throw Failure("Cannot take the permission from \(path)")
    }
    try sync(path)
  }

  /// SELinux, as on Fedora, looks at a label that depends on where a file is.
  private static func label(_ paths: [String]) throws {
    guard exists("/sys/fs/selinux/enforce"), exists("/usr/sbin/restorecon") else { return }
    try Command.check("/usr/sbin/restorecon", ["-F"] + paths)
  }

  // MARK: Account and key

  /// systemd makes both, the same way on every distribution. Does nothing if they are there already.
  private static func prepareAccount() throws {
    try Command.check(
      "/usr/bin/systemd-sysusers",
      ["--inline", "u \(account) - \"Keeps credentials for secret\"", "g \(group) -"])
    guard let user = user(account), let own = id(ofGroup: group), user.id != 0, own != 0 else {
      throw Failure("Cannot make the account of the service")
    }
    // Somebody could log in with another account of this name.
    guard user.shell.hasSuffix("/nologin") || user.shell.hasSuffix("/false") else {
      throw Failure("This computer has another account named \(account)")
    }
    // Every program of a member would look like the installed one.
    let members = getgrnam(group)?.pointee.gr_mem?.pointee
    var isSomebodys = false
    setpwent()
    while let user = getpwent() { if user.pointee.pw_gid == own { isSomebodys = true } }
    endpwent()
    guard members == nil, !isSomebodys else {
      throw Failure("The group \(group) must have no members. Remove them, then try again")
    }
  }

  private static func user(_ name: String) -> (id: uid_t, shell: String)? {
    getpwnam(name).map { ($0.pointee.pw_uid, $0.pointee.pw_shell.map { String(cString: $0) } ?? "") }
  }

  private static func id(ofGroup name: String) -> gid_t? { getgrnam(name)?.pointee.gr_gid }

  /// Only while there is no vault, because each one is locked in the way that was chosen first.
  private static func prepareKey() throws -> ServiceKey.Holder? {
    guard !exists(ServiceKey.file.path), try vaults().isEmpty else { return nil }
    return try ServiceKey.setUp()
  }

  // MARK: Service

  private static func systemctl(_ arguments: [String]) throws {
    try Command.check("/usr/bin/systemctl", arguments)
  }

  /// The service finishes what it is doing first. Its helper for websites stays until then, because the
  /// units say so. This can take a minute.
  private static func stop() throws {
    let known = (["secret.service"] + sockets).filter { exists(units + "/" + $0) }
    guard !known.isEmpty else { return }
    // An interrupted change may have replaced the files only.
    try systemctl(["daemon-reload"])
    try systemctl(["stop"] + known)
  }

  private static func start() throws {
    // Forgets earlier failures, after which systemd would refuse.
    _ = try? Command.run("/usr/bin/systemctl", ["reset-failed", "secret.service"] + sockets)
    try systemctl(["start"] + sockets)
  }

  /// Asks through the installed program, because the service refuses every other one. Counts for all users.
  private static func health() throws -> (version: String, entries: Int) {
    let answer = String(decoding: try Command.check(program, ["service", "health"]), as: UTF8.self)
    let fields = answer.split(whereSeparator: \.isWhitespace)
    guard fields.count == 2, let entries = Int(fields[1]) else { throw Failure("Unexpected answer") }
    return (String(fields[0]), entries)
  }

  private static func waitForHealth(_ version: String?, entries: Int) throws {
    let end = Service.clock() + 20
    while true {
      do {
        let now = try health()
        guard now.version == version else { throw Failure("Another version answered") }
        guard now.entries >= entries else {
          throw Failure("Version \(now.version) cannot read all credentials")
        }
        return
      } catch {
        guard Service.clock() < end, ServiceKey.problem() == nil else {
          throw Failure("The service does not work. \(ServiceKey.problem() ?? "\(error)")")
        }
        usleep(300_000)
      }
    }
  }

  // MARK: Vaults

  /// Everybody who was set up, and their credentials, including damaged ones. Counted without opening
  /// anything. A folder that cannot be read is an error, because then nobody could be told what is in it.
  package static func vaults(in data: String = data) throws -> [(user: UserID, entries: Int)] {
    let users = data + "/users"
    guard exists(users) else { return [] }
    return try FileManager.default.contentsOfDirectory(atPath: users).sorted().map { name in
      guard let user = UserID(name) else { throw Failure("Unexpected folder \(users)/\(name)") }
      let folder = URL(fileURLWithPath: "\(users)/\(name)/\(Vault.sealedName)")
      // Somebody who was set up, but has not opened the vault yet, has nothing in it.
      guard exists(folder.path) else { return (user, 0) }
      return (user, try SealedVault(folder: folder, files: DiskFiles(owner: nil), uid: user).count())
    }
  }

  /// Makes a vault for a user of a computer with a key from systemd. Runs as the service, so that every
  /// file belongs to it. False without such a key, because then the first passphrase makes the vault.
  /// The user has to set up a way to approve right afterwards.
  package static func makeVault(for user: UserID) throws -> Bool {
    try begin()
    guard exists(ServiceKey.file.path) else { return false }
    try Command.check(
      "/usr/bin/systemd-run",
      [
        "--quiet", "--wait", "--pipe", "--collect", "--property=User=" + account,
        "--property=StateDirectory=secret", "--property=StateDirectoryMode=0700", "--property=UMask=0077",
        "--property=LoadCredentialEncrypted=" + ServiceKey.name, "--property=PrivateNetwork=yes",
        "--property=NoNewPrivileges=yes", program, "service", "make-vault", "\(user)",
      ])
    return true
  }

  // MARK: Remove

  /// `deleting` also removes everybody's credentials. Otherwise they stay, with their key and the account
  /// that they belong to, and a new installation finds them.
  package static func uninstall(deleting: Bool) throws {
    try begin()
    ignoreSignals()
    if deleting {
      try stop()
      // The key first. If this is interrupted, nothing that is left can be read by accident.
      try remove(ServiceKey.file.path)
      try removeTree(data)
    }
    try removeFiles()
  }

  /// The program goes last, so that it can finish the rest after an interruption.
  private static func removeFiles() throws {
    try stop()
    if exists(units + "/secret.socket") {
      _ = try? Command.run("/usr/bin/systemctl", ["disable", "--quiet"] + sockets)
    }
    for name in try activeUnits() { try remove(place(of: name)) }
    // systemd leaves them behind, and later another account could get the number of their owner.
    for path in ["/run/secret.socket", "/run/secret-web.socket"] { try remove(path) }
    try systemctl(["daemon-reload"])
    if exists(program) { try strip(program) }
    // What cannot be read stays, because it may be somebody's vault. Without one, only settings are left.
    if let vaults = try? vaults(), vaults.isEmpty {
      try removeTree(data)
      try remove(ServiceKey.file.path)
      try removeAccount()
    }
    for path in [previous, old, next] { try removeTree(path) }
    try unlinkCommand()
    for path in [record, program, changing] { try remove(path) }
    // Fails if a package still has files there, and then it stays.
    rmdir(folder)
  }

  private static func removeAccount() throws {
    if user(account) != nil { _ = try Command.run("/usr/sbin/userdel", [account]) }
    // Its own group normally goes with the account.
    for name in [account, group] where id(ofGroup: name) != nil {
      _ = try Command.run("/usr/sbin/groupdel", [name])
    }
    guard user(account) == nil, id(ofGroup: account) == nil, id(ofGroup: group) == nil else {
      throw Failure("Cannot remove the account \(account)")
    }
  }

  /// Never takes the place of another program.
  private static func linkCommand() { if !exists(link) { symlink(program, link) } }

  private static func unlinkCommand() throws {
    guard (try? FileManager.default.destinationOfSymbolicLink(atPath: link)) == program else { return }
    try remove(link)
  }

  // MARK: Basics

  /// Nobody but root may be able to change something in it. `user` is somebody who is being set up.
  static func checkFolder(_ path: String, for user: String? = nil) throws {
    var folder = path
    while true {
      var info = stat()
      guard lstat(folder, &info) == 0, info.st_mode & S_IFMT == S_IFDIR else {
        throw Failure("Cannot check \(folder)")
      }
      if let reason = RootGroup.problem(mode: info.st_mode, owner: info.st_uid, group: info.st_gid, for: user)
      {
        throw Failure(
          "\(reason) could change \(folder), and so replace secret. Correct its permissions first, for example "
            + "with sudo chmod go-w \(folder)")
      }
      if folder == "/" { break }
      folder = (folder as NSString).deletingLastPathComponent
    }
    // Then the special permission would do nothing.
    var facts = statvfs()
    guard statvfs(path, &facts) == 0, UInt(facts.f_flag) & UInt(ST_NOSUID) == 0 else {
      throw Failure("\(path) is on a disk that allows no special permissions (nosuid)")
    }
  }

  private static func makeFolder(_ path: String) throws {
    guard mkdir(path, 0o755) == 0 else {
      throw Failure(errno == EROFS ? "This system does not allow changes to /usr" : "Cannot make \(path)")
    }
  }

  private static func write(_ content: Data, to path: String) throws {
    var rest: Data? = content
    try write(mode: 0o644, to: path) {
      defer { rest = nil }
      return rest ?? Data()
    }
  }

  /// `next` gives the parts of the content, and nothing at the end.
  private static func write(mode: mode_t, to path: String, _ next: () throws -> Data) throws {
    let file = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
    guard file >= 0 else { throw Failure("Cannot make \(path)") }
    let handle = FileHandle(fileDescriptor: file, closeOnDealloc: true)
    do {
      while case let part = try next(), !part.isEmpty { try handle.write(contentsOf: part) }
      guard fchmod(file, mode) == 0, fsync(file) == 0 else { throw Failure("") }
    } catch { throw Failure("Cannot save \(path). Perhaps the disk is full") }
  }

  private static func copy(_ from: String, to path: String) throws {
    guard let content = FileManager.default.contents(atPath: from) else {
      throw Failure("Cannot read \(from)")
    }
    try write(content, to: path)
  }

  /// Everybody sees the old or the new content, never a part.
  private static func replace(_ path: String, with source: String) throws {
    try remove(path + ".tmp")
    try copy(source, to: path + ".tmp")
    guard rename(path + ".tmp", path) == 0 else { throw Failure("Cannot replace \(path)") }
  }

  private static func remove(_ path: String) throws {
    guard unlink(path) == 0 || errno == ENOENT || errno == ENOTDIR else {
      throw Failure("Cannot remove \(path)")
    }
  }

  private static func removeTree(_ path: String) throws {
    guard exists(path) else { return }
    do { try FileManager.default.removeItem(atPath: path) } catch { throw Failure("Cannot remove \(path)") }
  }

  /// What was saved in this file or folder survives a power failure.
  private static func sync(_ path: String) throws {
    let file = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
    guard file >= 0 else { throw Failure("Cannot open \(path)") }
    defer { close(file) }
    guard fsync(file) == 0 else { throw Failure("Cannot save \(path)") }
  }
}

extension Platform {
  /// Only the build for tests can stop here. /run/secret-check-stop names the stage that fails there, or
  /// with "kill " before it, the one at which the program ends without a chance to clean up.
  static func reached(_ stage: Installer.Stage) throws {
    #if FIXTURE
      try stopForTest(at: stage.rawValue)
    #endif
  }

  #if FIXTURE
    static func stopForTest(at stage: String) throws {
      let wish = (try? String(contentsOfFile: "/run/secret-check-stop", encoding: .utf8)) ?? ""
      if wish == "kill \(stage)\n" { kill(getpid(), SIGKILL) }
      if wish == "\(stage)\n" { throw Failure("Stopped for a test") }
    }
  #endif
}
