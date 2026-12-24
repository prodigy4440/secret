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
/// 4. The service stops, the old program loses its permission, and the new version gets it and takes its
///    place. Not earlier, because without `changing` nothing would remove a second program with it.
/// 5. If the service then answers, `changing` disappears and `old/` becomes `previous/`.
package enum Installer {
  enum Stage: String, CaseIterable {
    case staged, prepared, kept, marked, stopped, stripped, permitted, replaced, started, healthy, finished
  }
  package enum Source {
    /// The program that is running. Its units are in it.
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
  /// Whose vaults were in `data`, one number in each line. Beside the key and not in `data`, which can be on
  /// a disk that is missing for a while. Then nothing may be taken for deleted.
  static let known = "/etc/credstore.encrypted/secret.vaults"
  static let account = "secret-service"
  /// Without members. The kernel gives it to the installed program, which is how the service knows it.
  static let group = "secret-client"
  private static let sockets = ["secret.socket", "secret-web.socket"]

  package static var isPackaged: Bool { exists(packaged + "/secret") }
  package static var isInstalled: Bool { exists(program) }
  package static var isUnfinished: Bool { exists(changing) }

  /// Also true if that is unclear, for example because of a damaged disk.
  package static func exists(_ path: String) -> Bool {
    var info = stat()
    return lstat(path, &info) == 0 || errno != ENOENT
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

  /// Ctrl-C would only leave something half done here. If this program ends anyway, the next one goes back
  /// first. Afterwards everything is as before, because a program that takes the place of this one would
  /// ignore them too.
  private static func ignoringSignals<T>(_ work: () throws -> T) rethrows -> T {
    let before = [SIGINT, SIGTERM, SIGHUP, SIGPIPE, SIGQUIT, SIGTSTP].map { ($0, signal($0, SIG_IGN)) }
    defer { for (number, action) in before { signal(number, action) } }
    return try work()
  }

  // MARK: Install, update and go back

  /// Makes this version the installed one. Returns how vaults will be locked if that was decided now.
  @discardableResult
  package static func apply(_ source: Source) throws -> ServiceKey.Holder? {
    try begin()
    try SuitableComputer().check()
    return try ignoringSignals { try change(to: source) }
  }

  private static func change(to source: Source) throws -> ServiceKey.Holder? {
    try recover()
    let new = try facts(of: source)
    try checkVaults()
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
    try sync(next + "/units")
    try sync(next)
    try Platform.reached(.prepared)
    // Nothing to compare with if the old version no longer works. Updating may be the repair.
    let earlier = before == nil ? nil : try? state()
    if before != nil { try keep() }
    try Platform.reached(.kept)
    try write(Data(), to: changing)
    try sync(folder)
    do {
      try Platform.reached(.marked)
      try stop()
      try Platform.reached(.stopped)
      if exists(program) { try strip(program) }
      try Platform.reached(.stripped)
      // Before it has its place, so that nobody finds a program there that does not work.
      try permit(next + "/secret")
      try Platform.reached(.permitted)
      try replaceProgram(with: next + "/secret")
      try activate(next)
      try Platform.reached(.replaced)
      try start()
      try Platform.reached(.started)
      try waitForHealth(new.version, since: earlier)
      try noteVaults()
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
    if exists(old + "/secret") {
      try replaceProgram(with: old + "/secret")
      // Nothing happens if both names are for the same file. Then the second one is still there.
      try remove(old + "/secret")
    }
    try activate(old)
    try permit(program)
    try start()
    // A version that did not work before does not have to work now.
    try? waitForHealth(InstallRecord.read(record)?.version, since: nil)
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
    // Closed, because nobody may start the new program before it is in its place.
    try makeFolder(next, mode: 0o700)
    try makeFolder(next + "/units")
    // This very file, even if another one has taken its name since. Root reads nothing else from the folder
    // of a download, because others may be able to change that.
    var file = "/proc/self/exe"
    if source == .previous {
      file = previous + "/secret"
      for name in try FileManager.default.contentsOfDirectory(atPath: previous + "/units") {
        try copy(previous + "/units/" + name, to: next + "/units/" + name)
      }
    } else {
      for (name, text) in ownUnits { try write(Data(text), to: next + "/units/" + name) }
    }
    let input = open(file, O_RDONLY | O_CLOEXEC)
    guard input >= 0 else { throw Failure("Cannot read \(file)") }
    let program = FileHandle(fileDescriptor: input, closeOnDealloc: true)
    try write(mode: 0o755, to: next + "/secret") { try program.read(upToCount: 1 << 20) ?? Data() }
    try write(JSONEncoder().encode(facts), to: next + "/record.json")
  }

  /// The files in the folder Linux, which are part of this program.
  static let ownUnits = [
    "secret.service": PackageResources.secret_service, "secret.socket": PackageResources.secret_socket,
    "secret-web@.service": PackageResources.secret_web__service,
    "secret-web.socket": PackageResources.secret_web_socket,
    rule: PackageResources.secret_fingerprint_rules,
  ]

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

  /// Before a program is replaced or deleted. Somebody who still has its file open could otherwise start it
  /// later, and the service would accept it.
  private static func strip(_ path: String) throws {
    guard chmod(path, 0o755) == 0, lchown(path, 0, 0) == 0 else {
      throw Failure("Cannot take the permission from \(path)")
    }
    try sync(path)
  }

  private static func replaceProgram(with new: String) throws {
    if exists(program) { try strip(program) }
    guard rename(new, program) == 0 else { throw Failure("Cannot replace \(program)") }
  }

  /// SELinux, as on Fedora, looks at a label that depends on where a file is.
  private static func label(_ paths: [String]) throws {
    guard exists("/sys/fs/selinux/enforce"), exists("/usr/sbin/restorecon") else { return }
    try Command.check("/usr/sbin/restorecon", ["-F"] + paths)
  }

  // MARK: Account and key

  /// systemd makes both, the same way on every distribution. Does nothing if they are there already.
  /// Without another home, systemd would take `/`, and `userdel -r` would then delete the whole system.
  private static func prepareAccount() throws {
    try Command.check(
      "/usr/bin/systemd-sysusers",
      ["--inline", "u \(account) - \"Keeps credentials for secret\" /nonexistent", "g \(group) -"])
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
    // Perhaps from an installation that did not succeed. Nobody was told about it then.
    if exists(ServiceKey.file.path) { return (try? vaults())?.isEmpty == true ? .chip : nil }
    return try vaults().isEmpty ? ServiceKey.setUp() : nil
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
  private static func health() throws -> (version: String, readable: Int) {
    let answer = String(decoding: try Command.check(program, ["service", "health"]), as: UTF8.self)
    let fields = answer.split(whereSeparator: \.isWhitespace)
    guard fields.count == 2, let readable = Int(fields[1]) else { throw Failure("Unexpected answer") }
    return (String(fields[0]), readable)
  }

  /// Everybody with a vault, and how much of what is on the disk the service cannot read. The number says
  /// something only in comparison, because the service also counts the vaults themselves. What somebody
  /// deletes changes nothing here, because it is missing on both sides.
  private struct State {
    let version: String
    let users: Set<UserID>
    let unread: Int
  }

  private static func state() throws -> State {
    for _ in 0..<10 {
      let before = try vaults(), service = try health(), after = try vaults()
      // Otherwise somebody has just saved or deleted something.
      guard before.elementsEqual(after, by: ==) else { continue }
      return State(
        version: service.version, users: Set(after.map(\.user)),
        unread: after.reduce(0) { $0 + $1.entries } - service.readable)
    }
    throw Failure("The credentials are changing all the time")
  }

  /// Compares with the state before, if that is known.
  private static func waitForHealth(_ version: String?, since earlier: State?) throws {
    let end = Service.clock() + 20
    while true {
      do {
        guard try health().version == version else { throw Failure("Another version answered") }
        guard let earlier else { return }
        let now = try state()
        guard now.users.isSuperset(of: earlier.users), now.unread <= earlier.unread else {
          throw Failure("Version \(now.version) cannot read all credentials")
        }
        return
      } catch {
        let problem = keyProblem()
        guard Service.clock() < end, problem == nil else {
          throw Failure("The service does not work. \(problem ?? "\(error)")")
        }
        usleep(300_000)
      }
    }
  }

  /// Why the key of this computer cannot be used. Without any vault it is one that an earlier installation
  /// left, and it only stands in the way.
  private static func keyProblem() -> String? {
    guard let problem = ServiceKey.problem() else { return nil }
    return (try? vaults())?.isEmpty == true ? ServiceKey.leftOver : problem
  }

  // MARK: Vaults

  /// Everybody who was set up, and their credentials, including damaged ones. Counted without opening
  /// anything. A folder that cannot be read is an error, because then nobody could be told what is in it.
  package static func vaults(
    in data: String = data, known: String = known
  ) throws -> [(user: UserID, entries: Int)] {
    try checkVaults(in: data, known: known)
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

  /// Fails if vaults are missing that were there before.
  static func checkVaults(in data: String = data, known: String = known) throws {
    guard let users = try knownUsers(known) else { return }
    guard ([""] + users.map { "/\($0)" }).allSatisfy({ exists(data + "/users" + $0) }) else {
      throw Failure(
        "\(data) does not have all credentials that were kept there. Perhaps its disk is not connected. "
          + "Nothing was deleted. Only if they are gone for ever, run\n  sudo rm \(known)\nand try again")
    }
  }

  /// Nil if there was no service yet.
  private static func knownUsers(_ known: String) throws -> [UserID]? {
    guard exists(known) else { return nil }
    guard let text = FileManager.default.contents(atPath: known) else {
      throw Failure("Cannot read \(known)")
    }
    return try String(decoding: text, as: UTF8.self).split(separator: "\n").map {
      guard let user = UserID($0) else { throw Failure("\(known) is damaged") }
      return user
    }
  }

  /// Remembers who has a vault now. The folder of the service is there as soon as it has answered.
  private static func noteVaults() throws {
    try checkVaults()
    try remember(FileManager.default.contentsOfDirectory(atPath: data + "/users").compactMap(UserID.init))
  }

  /// `work` makes a vault for this user, who is remembered before it, so that no vault is ever without its
  /// line. Only root can do that, for every kind of vault. If it fails without an answer, the line stays,
  /// because the vault may be there.
  static func remembering<T>(_ user: UserID, _ work: () throws -> T) throws -> T {
    try begin()
    // A new vault must not hide that others are missing.
    try checkVaults()
    let before = try knownUsers(known) ?? []
    try remember(before + [user])
    func forget() throws { if !exists("\(data)/users/\(user)") { try remember(before) } }
    do {
      let result = try work()
      try forget()
      return result
    } catch let error as Command.Failed {
      try forget()
      throw error
    }
  }

  private static func remember(_ users: [UserID]) throws {
    let folder = (known as NSString).deletingLastPathComponent
    if !exists(folder) { try makeFolder(folder, mode: 0o700) }
    try remove(known + ".tmp")
    try write(Data(Set(users).sorted().map { "\($0)\n" }.joined().utf8), to: known + ".tmp")
    guard rename(known + ".tmp", known) == 0 else { throw Failure("Cannot save \(known)") }
    try sync(folder)
  }

  /// Makes a vault for a user of a computer with a key from systemd. Runs as the service, so that every
  /// file belongs to it. False without such a key, because then the first passphrase makes the vault.
  /// The user has to set up a way to approve right afterwards.
  package static func makeVault(for user: UserID) throws -> Bool {
    try begin()
    guard exists(ServiceKey.file.path) else { return false }
    _ = try remembering(user) {
      try Command.check(
        "/usr/bin/systemd-run",
        [
          "--quiet", "--wait", "--pipe", "--collect", "--property=User=" + account,
          "--property=StateDirectory=secret", "--property=StateDirectoryMode=0700", "--property=UMask=0077",
          "--property=LoadCredentialEncrypted=" + ServiceKey.name, "--property=PrivateNetwork=yes",
          "--property=NoNewPrivileges=yes", program, "service", "make-vault", "\(user)",
        ])
    }
    return true
  }

  // MARK: Remove

  /// `deleting` also removes everybody's credentials, the key and the account that they belong to. Nothing
  /// else ever removes those two, because vaults may come back, for example with a disk or from a copy.
  package static func uninstall(deleting: Bool) throws {
    try begin()
    try ignoringSignals {
      if deleting {
        try stop()
        // The key first. If this is interrupted, nothing that is left can be read by accident.
        try remove(ServiceKey.file.path)
        try remove(known)
        try removeTree(data)
      }
      try removeFiles(andAccount: deleting)
    }
  }

  /// The program goes last, so that it can finish the rest after an interruption.
  private static func removeFiles(andAccount: Bool = false) throws {
    try stop()
    if exists(units + "/secret.socket") {
      _ = try? Command.run("/usr/bin/systemctl", ["disable", "--quiet"] + sockets)
    }
    for name in try activeUnits() { try remove(place(of: name)) }
    // systemd leaves them behind, and later another account could get the number of their owner.
    for path in ["/run/secret.socket", "/run/secret-web.socket"] { try remove(path) }
    try systemctl(["daemon-reload"])
    if exists(program) { try strip(program) }
    for path in [previous, old, next] { try removeTree(path) }
    // What cannot be read stays, because it may be somebody's vault. Without one, only settings are left.
    if let vaults = try? vaults(), vaults.isEmpty {
      try remove(known)
      try removeTree(data)
    }
    if andAccount { try removeAccount() }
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

  private static func makeFolder(_ path: String, mode: mode_t = 0o755) throws {
    guard mkdir(path, mode) == 0 else {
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

  /// The only way to delete a single file, so that no program keeps its permission. Only the one in use
  /// does, if this is a second name for it.
  private static func remove(_ path: String) throws {
    var file = stat(), used = stat()
    if lstat(path, &file) == 0, file.st_mode & S_IFMT == S_IFREG, file.st_mode & 0o6000 != 0,
      path == program || lstat(program, &used) != 0 || file.st_ino != used.st_ino
        || file.st_dev != used.st_dev
    {
      try strip(path)
    }
    guard unlink(path) == 0 || errno == ENOENT || errno == ENOTDIR else {
      throw Failure("Cannot remove \(path)")
    }
  }

  private static func removeTree(_ path: String) throws {
    guard exists(path) else { return }
    try remove(path + "/secret")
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
  /// with "kill " before it, the one at which the program ends without a chance to clean up. With "wait "
  /// it goes on as soon as that file is gone.
  static func reached(_ stage: Installer.Stage) throws {
    #if FIXTURE
      try stopForTest(at: stage.rawValue)
    #endif
  }

  #if FIXTURE
    static func stopForTest(at stage: String) throws {
      let wish = (try? String(contentsOfFile: "/run/secret-check-stop", encoding: .utf8)) ?? ""
      let waiting = "/run/secret-check-waiting"
      if wish == "kill \(stage)\n" { kill(getpid(), SIGKILL) }
      if wish == "wait \(stage)\n" {
        FileManager.default.createFile(atPath: waiting, contents: nil)
        while Installer.exists("/run/secret-check-stop") { usleep(50_000) }
        unlink(waiting)
      }
      if wish == "\(stage)\n" { throw Failure("Stopped for a test") }
    }
  #endif
}
