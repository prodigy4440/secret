import Foundation
import Security
import VaultCore

/// Steps to take back if a later one fails.
struct Undo {
  private var steps: [() throws -> Void] = []
  mutating func add(_ step: @escaping () throws -> Void) { steps.append(step) }

  /// Newest first. One failure does not stop the others. Returns the number of failures.
  mutating func run() -> Int {
    let failures = steps.reversed().filter { step in
      do { try step() } catch { return true }
      return false
    }.count
    steps = []
    return failures
  }
}

/// What an administrator approved. Everyone can read this file, but only root can change it.
package struct InstallRecord: Codable, Equatable {
  let format: Int
  package let version: String
  /// One for each processor type in the program.
  package let hashes: [String]
  package let account: uid_t

  package init(format: Int, version: String, hashes: [String], account: uid_t) {
    self.format = format
    self.version = version
    self.hashes = hashes
    self.account = account
  }

  package var requirement: String { hashes.map { "cdhash H\"\($0)\"" }.joined(separator: " or ") }

  static func decode(_ data: Data) throws -> InstallRecord {
    guard let record = try? JSONDecoder().decode(InstallRecord.self, from: data),
      record.format == 1, (1...4).contains(record.hashes.count),
      record.hashes.allSatisfy({ $0.wholeMatch(of: #/[0-9a-f]{40}/#) != nil }),
      Installer.accountIDs.contains(record.account)
    else { throw Failure("The service's approval record is damaged") }
    return record
  }

  package static func installed() throws -> InstallRecord {
    guard Installer.exists(Installer.record) else {
      throw Failure("The service is not installed. Run secret service install")
    }
    var info = stat()
    guard lstat(Installer.record, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == 0,
      info.st_mode & 0o022 == 0, let data = FileManager.default.contents(atPath: Installer.record)
    else { throw Failure("The service's approval record is damaged") }
    return try decode(data)
  }
}

package enum CodeHash {
  /// Refuses a program that is altered, or that other programs could change while it runs.
  package static func of(_ path: String) throws -> [String] {
    var hashes: [String] = []
    for type in [CPU_TYPE_ARM64, CPU_TYPE_X86_64] {
      var code: SecStaticCode?
      let attributes = [kSecCodeAttributeArchitecture: NSNumber(value: type)] as CFDictionary
      guard
        SecStaticCodeCreateWithPathAndAttributes(
          URL(fileURLWithPath: path) as CFURL, [], attributes, &code) == errSecSuccess, let code
      else { continue }
      var details: CFDictionary?
      guard
        SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate), nil)
          == errSecSuccess,
        SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &details)
          == errSecSuccess, let details = details as? [String: Any],
        let hash = details[kSecCodeInfoUnique as String] as? Data
      else { throw Failure("This program's signature is not valid") }
      let flags = details[kSecCodeInfoFlags as String] as? UInt32 ?? 0
      let rights = details[kSecCodeInfoEntitlementsDict as String] as? [String: Any] ?? [:]
      guard flags & SecCodeSignatureFlags.runtime.rawValue != 0,
        !rights.keys.contains(where: { $0.hasPrefix("com.apple.security.") })
      else {
        throw Failure("This program is not protected by the hardened runtime. Rebuild it with ./install.sh")
      }
      hashes.append(hash.map { String(format: "%02x", $0) }.joined())
    }
    guard !hashes.isEmpty else { throw Failure("This program's signature is not valid") }
    return hashes
  }

  /// Whether the running program, not just its file, is an approved one.
  package static func isRunning(_ record: InstallRecord) -> Bool {
    var code: SecCode?
    var requirement: SecRequirement?
    guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
      SecRequirementCreateWithString(record.requirement as CFString, [], &requirement)
        == errSecSuccess, let requirement
    else { return false }
    return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
  }
}

/// The administrator's half of install, update and uninstall. Runs as root, and never follows a
/// path the user can change, except to copy the program that is already running.
package enum Installer {
  enum Stage: String, CaseIterable {
    case folder, program, record, account, data, keys, launchFile, started, healthy
  }
  package static let label = "local.secret.service"
  package static let account = "_secret"
  package static let folder = "/Library/Application Support/Secret"
  package static let program = folder + "/bin/secret"
  package static let record = folder + "/approved.json"
  package static let launchPath = "/Library/LaunchDaemons/\(label).plist"
  package static let data = "/private/var/db/local.secret"
  /// macOS itself uses group IDs just below 400.
  /// The last version without the vault. An update from it keeps a copy, to go back with. The copy is not
  /// in `folder`, because the uninstall of v0.7.0 stops at files that it does not know.
  package static let keptVersion = "0.7.0"
  static let keptFolder = folder + " " + keptVersion
  static let kept = keptFolder + "/secret"
  static let accountIDs: ClosedRange<uid_t> = 200...390
  private static let files = [program, record, launchPath]

  /// Run by `sudo` for install and update. Only macOS's own tools run as root until the program,
  /// received through the pipe, matches the hash the user saw. Root opens none of the user's files.
  package static let script = """
    set -eu
    umask 077
    trap '' INT TERM HUP QUIT TSTP PIPE
    folder=$(/usr/bin/mktemp -d "$1/secret-service.XXXXXX")
    trap '/bin/rm -rf "$folder"' EXIT
    /usr/bin/head -c "$2" > "$folder/secret"
    if ! /usr/bin/codesign --verify --strict --all-architectures "-R=$3" "$folder/secret"; then
      echo "secret: The program does not match the code hash that was shown" >&2
      exit 1
    fi
    /bin/chmod 700 "$folder/secret"
    "$folder/secret" service "$4"
    """

  private static let realName = "Isolated credentials for secret"

  // MARK: Checks

  package static func exists(_ path: String) -> Bool {
    var info = stat()
    return lstat(path, &info) == 0
  }

  static func freeID(used: Set<uid_t>) throws -> uid_t {
    guard let id = accountIDs.reversed().first(where: { !used.contains($0) }) else {
      throw Failure("No free account ID")
    }
    return id
  }

  /// Every folder on the way must belong to `owner`, with no way for others to change it.
  static func checkFolders(_ path: String, from top: String = "/", owner: uid_t = 0) throws {
    var folder = path
    while true {
      var info = stat()
      guard lstat(folder, &info) == 0, info.st_mode & S_IFMT == S_IFDIR, info.st_uid == owner,
        info.st_mode & 0o022 == 0, !hasAllowRule(folder)
      else { throw Failure("Other programs could change \(folder). Correct its permissions first") }
      if folder == top || folder == "/" { return }
      folder = (folder as NSString).deletingLastPathComponent
    }
  }

  /// macOS access lists. Rules that deny something, which macOS adds itself, are harmless.
  private static func hasAllowRule(_ path: String) -> Bool {
    guard let list = acl_get_link_np(path, ACL_TYPE_EXTENDED) else { return false }
    defer { acl_free(UnsafeMutableRawPointer(list)) }
    var entry: acl_entry_t?
    var position = ACL_FIRST_ENTRY.rawValue
    while acl_get_entry(list, Int32(position), &entry) == 0, let current = entry {
      var tag = ACL_UNDEFINED_TAG
      if acl_get_tag_type(current, &tag) != 0 || tag == ACL_EXTENDED_ALLOW { return true }
      position = ACL_NEXT_ENTRY.rawValue
    }
    return false
  }

  static func launchFile() throws -> Data {
    try PropertyListSerialization.data(
      fromPropertyList: [
        "Label": label, "UserName": account, "GroupName": account,
        "ProgramArguments": [program, "service", "run"], "MachServices": [label: true],
        "Umask": 0o077,
      ] as [String: Any], format: .xml, options: 0)
  }

  private nonisolated(unsafe) static var lock: Int32 = -1

  /// The user who typed the administrator password, as reported by `sudo`.
  static func caller() throws -> uid_t {
    guard geteuid() == 0, let text = ProcessInfo.processInfo.environment["SUDO_UID"],
      let uid = uid_t(text), uid >= 500
    else { throw Failure("Run this through secret service, not directly") }
    // Ctrl-C must not stop the work halfway. The other half closes the pipe instead.
    for number in [SIGINT, SIGTERM, SIGHUP, SIGPIPE, SIGQUIT, SIGTSTP] { signal(number, SIG_IGN) }
    // Held until this program ends. Only root can open this folder, so nobody else can block it.
    lock = open("/private/var/root", O_RDONLY | O_CLOEXEC)
    guard lock >= 0, flock(lock, LOCK_EX | LOCK_NB) == 0 else {
      throw Failure("Another change to the service is in progress")
    }
    try say("start")
    return uid
  }

  // MARK: Install

  /// Waits for `keep` at the end, and otherwise takes everything back.
  package static func install() throws {
    let uid = try caller()
    let keys = try receiveKeys()
    guard !keys.isEmpty || (Platform.sealing && !Platform.hasChip) else {
      throw Failure("Setup was interrupted")
    }
    try checkFolders((folder as NSString).deletingLastPathComponent)
    try checkFolders((launchPath as NSString).deletingLastPathComponent)
    try checkFolders((data as NSString).deletingLastPathComponent)
    for path in [folder, data, launchPath] where exists(path) {
      throw Failure("\(path) already exists. Run secret service uninstall first")
    }
    for kind in ["Users", "Groups"] where try find(kind).exists {
      throw Failure("This Mac already has an account or group named \(account)")
    }
    var undo = Undo()
    do {
      try perform(keys: keys, uid: uid, undo: &undo)
      try say("ready")
      var line = readLine()
      // A passphrase is set up here, because no other administrator's half can run at the same time.
      if let code = line, code.hasPrefix("confirm ") {
        try confirm(String(code.dropFirst(8)), uid: uid)
        try say("confirmed")
        line = readLine()
      }
      guard line == "keep" else { throw Failure("Setup was not finished") }
    } catch {
      let failures = undo.run()
      guard failures == 0 else {
        throw Failure("\(error). Some changes remain. Run secret service uninstall")
      }
      throw error
    }
  }

  private static func perform(keys: Data, uid: uid_t, undo: inout Undo) throws {
    // Creating this folder also stops two installs from running at once.
    try makeFolder(folder, mode: 0o755)
    undo.add { try removeFolder() }
    try makeFolder(folder + "/bin", mode: 0o755)
    try Platform.reached(.folder)
    let hashes = try copyProgram(to: program)
    try Platform.reached(.program)
    let id = try freeID(used: ids("Users").union(ids("Groups")))
    // Written before the account exists, so uninstall can always tell the account is ours.
    try write(
      JSONEncoder().encode(
        InstallRecord(format: 1, version: version, hashes: hashes, account: id)), to: record)
    try Platform.reached(.record)
    undo.add { try removeAccount(id) }
    try createAccount(id)
    try Platform.reached(.account)
    try makeFolder(data, mode: 0o700)
    undo.add { try FileManager.default.removeItem(atPath: data) }
    guard lchown(data, id, id) == 0 else { throw Failure("Cannot prepare \(data)") }
    try Platform.reached(.data)
    // Without a chip, the user creates the vault through the service once it runs.
    if !keys.isEmpty { try storeKeys(keys, uid: uid) }
    try Platform.reached(.keys)
    undo.add { if exists(launchPath) { try remove(launchPath) } }
    try write(launchFile(), to: launchPath)
    try Platform.reached(.launchFile)
    undo.add { try stop() }
    try start()
    try Platform.reached(.started)
    try checkHealth(version)
    try Platform.reached(.healthy)
  }

  // MARK: Update

  /// Waits for `keep` at the end, and otherwise returns to the old version.
  package static func update() throws {
    _ = try caller()
    try restoreInterrupted()
    // The user's half now asks the version that works, not one that an interrupted update left.
    try say("restored")
    guard readLine() == "continue" else { throw Failure("The update was not started") }
    let old = try InstallRecord.installed()
    try checkFolders(folder + "/bin")
    try checkFolders((launchPath as NSString).deletingLastPathComponent)
    guard try find("Users").id == old.account else {
      throw Failure("The service's account is missing")
    }
    let paths = files
    for path in paths { try remove(path + ".new") }
    // Nothing to compare with if the old version no longer works. Updating may be the repair.
    let before = try? health()
    var undo = Undo()
    defer { for path in paths { try? remove(path + ".new") } }
    do {
      let hashes = try copyProgram(to: program + ".new")
      try write(
        JSONEncoder().encode(
          InstallRecord(format: 1, version: version, hashes: hashes, account: old.account)),
        to: record + ".new")
      try write(launchFile(), to: launchPath + ".new")
      undo.add { try start() }
      // Vaults that the new version prepared beside the old files. The old version ignores them.
      undo.add { try removeArriving() }
      try stop()
      try Platform.reached(.folder)
      for path in paths {
        // The old file stays available under a second name until the new version works.
        guard link(path, path + ".old") == 0 else { throw Failure("Cannot keep the old version") }
        undo.add {
          guard rename(path + ".old", path) == 0 else { throw Failure("Cannot restore \(path)") }
          try remove(path + ".old")
        }
        guard rename(path + ".new", path) == 0 else { throw Failure("Cannot replace \(path)") }
        if path == program { try Platform.reached(.program) }
      }
      undo.add { try stop() }
      try start()
      try Platform.reached(.started)
      try checkHealth(version, readable: before?.readable ?? 0)
      try Platform.reached(.healthy)
      try say("ready")
      guard readLine() == "keep" else { throw Failure("The update was not finished") }
    } catch {
      guard undo.run() == 0, (try? checkHealth(old.version)) != nil else {
        throw Failure("\(error). The old version could not be restored. Run the update again")
      }
      throw Failure("\(error). Version \(old.version) is running again")
    }
    // Going back is then still possible by hand, so a problem here does not undo a good update.
    if old.version == keptVersion { try? keepOld() }
    // The program's old copy goes first. From then on, the update counts as finished.
    for path in paths { try? remove(path + ".old") }
  }

  /// After a crash during an update, returns to the version that was working.
  private static func restoreInterrupted() throws {
    guard exists(program + ".old") else {
      for path in files { try remove(path + ".old") }
      return
    }
    // Stopped first, so that the new version cannot take the vault it made for the finished one.
    try stop()
    try removeArriving()
    for path in files where exists(path + ".old") {
      // Renaming a file onto another name of the same file does nothing, so remove what is left.
      guard rename(path + ".old", path) == 0 else { throw Failure("Cannot restore \(path)") }
      try remove(path + ".old")
    }
    try start()
  }

  // MARK: Downgrade

  /// While the update can still be taken back, the old program has its second name.
  private static func keepOld() throws {
    if !exists(keptFolder) { try makeFolder(keptFolder, mode: 0o755) }
    try checkFolders(keptFolder)
    try remove(kept + ".new")
    guard link(program + ".old", kept + ".new") == 0, rename(kept + ".new", kept) == 0 else {
      throw Failure("Cannot keep the old version")
    }
    // Does nothing if both names were for the same file.
    try remove(kept + ".new")
  }

  private static func removeKept() throws {
    guard exists(keptFolder) else { return }
    for path in [kept, kept + ".new"] { try remove(path) }
    guard rmdir(keptFolder) == 0 || errno == ENOENT else {
      throw Failure("\(keptFolder) has files that secret did not create")
    }
  }

  /// Nil unless there is a copy that only root can change.
  package static func keptHashes() -> [String]? {
    var info = stat()
    guard (try? checkFolders(keptFolder)) != nil, lstat(kept, &info) == 0,
      info.st_mode & S_IFMT == S_IFREG, info.st_uid == 0, info.st_mode & 0o022 == 0
    else { return nil }
    return try? CodeHash.of(kept)
  }

  /// Confirms that the credentials are ready, unless they already are. Then v0.7.0 updates the service to
  /// itself, which checks its work and otherwise puts this version back.
  package static func downgrade() throws {
    let uid = try caller()
    guard keptHashes() != nil else { throw Failure("The copy of v\(keptVersion) cannot be used") }
    guard let code = readLine() else { throw Failure("Nothing was changed") }
    if !code.isEmpty { try confirm(code, uid: uid) }
    try say("prepared")
    // v0.7.0 takes it itself.
    close(lock)
    // A started program gets no settings, and v0.7.0 needs this one, which `sudo` gave.
    let result = try Command.run("/usr/bin/env", ["SUDO_UID=\(uid)", kept, "service", "admin-update"])
    guard result.status == 0 else { throw Failure("v\(keptVersion) was not installed") }
    // It does not know this copy, so its uninstall would leave it here.
    try? removeKept()
  }

  // MARK: Enroll

  /// Replaces the Touch ID key, or sets up another user of this Mac.
  package static func enroll() throws {
    let uid = try caller()
    try storeKeys(receiveKeys(), uid: uid)
  }

  /// Confirms what the same user has just proposed to the service.
  package static func confirm() throws {
    let uid = try caller()
    try confirm(readLine() ?? "", uid: uid)
  }

  private static func confirm(_ code: String, uid: uid_t) throws {
    guard code.utf8.count == 64 else { throw Failure("Nothing was changed") }
    var reply = try ServiceClient.installed().send(.confirm(uid: uid, code: code))
    if case .warning(let text, let rest) = reply {
      try? FileHandle.standardError.write(contentsOf: Data("secret: \(text)\n".utf8))
      reply = rest
    }
    if case .failed(let text, _) = reply { throw Failure(text) }
    guard reply == .done else { throw Failure("Unexpected answer from the service") }
  }

  /// Not examined here, because root should not parse what a user sends.
  private static func receiveKeys() throws -> Data {
    guard let line = readLine(), line.utf8.count < 16_384, let keys = Data(base64Encoded: line) else {
      throw Failure("Setup was interrupted")
    }
    return keys
  }

  /// Runs a copy of the program that gives up root first, so every data file belongs to the service.
  private static func storeKeys(_ keys: Data, uid: uid_t) throws {
    try Command.check(program, ["service", "store-keys", String(uid)], input: keys)
  }

  package static func saveKeys(uid: uid_t) throws {
    guard geteuid() == 0 else { throw Failure("Run this through secret service, not directly") }
    var id = try InstallRecord.installed().account
    guard setgroups(1, &id) == 0, setgid(id) == 0, setuid(id) == 0, geteuid() == id, getuid() == id
    else { throw Failure("Cannot use the service's account") }
    umask(0o077)
    let keys = try JSONDecoder().decode(
      UserKeys.self, from: FileHandle.standardInput.readToEnd() ?? Data())
    // The files of v0.7.0 know no other way to approve.
    guard Platform.sealing || !keys.signing.isEmpty else { throw Failure("Touch ID is not available") }
    // The service may be writing right now, so leave its temporary files alone.
    let vault = try Vault(root: URL(fileURLWithPath: data), cleaning: false)
    guard try !vault.isSealed(uid: uid) else { throw Failure("Run secret service enroll again") }
    if vault.isEnrolled(uid: uid) {
      try vault.replaceSigning(keys.signing, handle: keys.signingHandle, uid: uid)
    } else {
      try vault.enroll(keys, uid: uid)
    }
  }

  // MARK: Uninstall

  /// Reports how many credentials would be lost, then waits for the exact confirmation.
  package static func uninstall() throws {
    _ = try caller()
    let saved = try? InstallRecord.installed()
    let entries = try savedEntries()
    try say("entries \(entries)")
    guard readLine() == confirmation(entries) else { throw Failure("Nothing was removed") }
    try stop()
    guard try savedEntries() == entries else {
      try start()
      throw Failure("The number of isolated credentials changed. Nothing was removed")
    }
    for path in ["", ".new", ".old"].map({ launchPath + $0 }) { try remove(path) }
    if exists(data) { try FileManager.default.removeItem(atPath: data) }
    try removeKept()
    // Without our record, an account of this name could belong to something else.
    if let saved {
      try removeAccount(saved.account)
    } else if try find("Users").exists || find("Groups").exists {
      try? say("The account \(account) was kept, because its record is missing.")
    }
    try removeFolder()
  }

  /// Removes only files we made. The record goes last, so an interrupted uninstall can be repeated,
  /// and stays while our account does, because it is the proof that the account is ours.
  private static func removeFolder() throws {
    if (try? InstallRecord.installed()) != nil {
      guard try !find("Users").exists, try !find("Groups").exists else {
        throw Failure("The account \(account) still exists")
      }
    }
    for path in ["", ".new", ".old"].map({ program + $0 }) { try remove(path) }
    let bin = folder + "/bin"
    guard rmdir(bin) == 0 || errno == ENOENT else {
      throw Failure("\(bin) has files that secret did not create")
    }
    for path in [".new", ".old", ""].map({ record + $0 }) { try remove(path) }
    guard rmdir(folder) == 0 || errno == ENOENT else {
      throw Failure("\(folder) has files that secret did not create")
    }
  }

  package static func confirmation(_ entries: Int) -> String {
    entries == 0 ? "uninstall" : "delete \(entries) isolated credential\(entries == 1 ? "" : "s")"
  }

  /// Counts files for all users of this Mac, including damaged ones. A folder that cannot be read
  /// is an error, because its credentials would be deleted without a warning.
  private static func savedEntries() throws -> Int {
    func list(_ path: String) throws -> [String] {
      guard exists(path) else { return [] }
      return try FileManager.default.contentsOfDirectory(atPath: path)
    }
    let users = data + "/users"
    return try list(users).reduce(0) { count, user in
      let folder = users + "/" + user
      // The older files are only what is left of the same credentials.
      if exists(folder + "/vault") {
        let vault = SealedVault(
          folder: URL(fileURLWithPath: folder + "/vault"), files: DiskFiles(owner: nil), uid: 0)
        return count + (try vault.count())
      }
      return count + (try list(folder + "/entries").filter { $0.hasSuffix(".json") }.count)
    }
  }

  /// Whether a new vault is growing. One that waits for its user does not count.
  private static func isConverting() -> Bool {
    let users = (try? FileManager.default.contentsOfDirectory(atPath: data + "/users")) ?? []
    return users.contains { user in
      ["", "/records", "/notes", "/history"].contains { folder in
        var info = stat()
        let path = data + "/users/" + user + "/" + Vault.arrivingName + folder
        return lstat(path, &info) == 0 && time(nil) - info.st_mtimespec.tv_sec < 20
      }
    }
  }

  /// Tells the running service whether its update can still be taken back. An older version puts its own
  /// program back before it stops this one, so the file itself is compared too.
  package static func updateCheck() -> @Sendable () -> Bool {
    @Sendable func number() -> UInt64? {
      var info = stat()
      return lstat(program, &info) == 0 ? info.st_ino : nil
    }
    let mine = number()
    return { exists(program + ".old") || number() != mine }
  }

  private static func removeArriving() throws {
    let users = data + "/users"
    guard exists(users) else { return }
    for user in try FileManager.default.contentsOfDirectory(atPath: users) {
      let folder = users + "/" + user + "/" + Vault.arrivingName
      if exists(folder) { try FileManager.default.removeItem(atPath: folder) }
    }
  }

  // MARK: Account

  private static func ids(_ kind: String) throws -> Set<uid_t> {
    let key = kind == "Users" ? "UniqueID" : "PrimaryGroupID"
    let list = try Command.check("/usr/bin/dscl", [".", "-list", "/\(kind)", key])
    return Set(
      list.split(separator: "\n").compactMap { $0.split(separator: " ").last.flatMap { uid_t($0) } })
  }

  /// Looks for the name itself, because an account can exist without an ID.
  private static func find(_ kind: String) throws -> (exists: Bool, id: uid_t?) {
    let key = kind == "Users" ? "UniqueID" : "PrimaryGroupID"
    let found = try Command.run("/usr/bin/dscl", [".", "-read", "/\(kind)/\(account)", key], quiet: true)
    // 56 means the name is unknown. Any other failure must not be mistaken for that.
    guard [0, 56].contains(found.status) else { throw Failure("Cannot look up \(account)") }
    let id = String(decoding: found.output, as: UTF8.self).split(whereSeparator: \.isWhitespace).last
    return (found.status == 0, id.flatMap { uid_t($0) })
  }

  private static func createAccount(_ id: uid_t) throws {
    func create(_ path: String, _ values: [(String, String)]) throws {
      try Command.check("/usr/bin/dscl", [".", "-create", path])
      for (key, value) in values {
        try Command.check("/usr/bin/dscl", [".", "-create", path, key, value])
      }
    }
    try create(
      "/Groups/\(account)",
      [("PrimaryGroupID", String(id)), ("RealName", realName), ("Password", "*")])
    try create(
      "/Users/\(account)",
      [
        ("UniqueID", String(id)), ("PrimaryGroupID", String(id)), ("RealName", realName),
        ("UserShell", "/usr/bin/false"), ("NFSHomeDirectory", "/var/empty"), ("IsHidden", "1"),
        ("Password", "*"),
      ])
    // macOS may remember that the name did not exist.
    _ = try Command.run("/usr/bin/dscacheutil", ["-flushcache"])
  }

  /// Removes only an account with the ID we recorded, or one we had not finished creating.
  private static func removeAccount(_ expected: uid_t) throws {
    for kind in ["Users", "Groups"] {
      let found = try find(kind)
      guard found.exists else { continue }
      guard found.id == nil || found.id == expected else {
        throw Failure("The account \(account) was changed")
      }
      let path = "/\(kind)/\(account)"
      guard try Command.run("/usr/bin/dscl", [".", "-delete", path]).status == 0 else {
        throw Failure(
          "Cannot remove the account \(account). Your terminal may need Full Disk Access in "
            + "System Settings, under Privacy & Security")
      }
    }
  }

  // MARK: Files

  /// Throws if the other half is gone. The simpler `write` would end this program instead.
  private static func say(_ line: String) throws {
    try FileHandle.standardOutput.write(contentsOf: Data((line + "\n").utf8))
  }

  private static func makeFolder(_ path: String, mode: mode_t) throws {
    guard mkdir(path, 0o700) == 0, lchown(path, 0, 0) == 0, chmod(path, mode) == 0 else {
      throw Failure("Cannot create \(path)")
    }
  }

  private static func remove(_ path: String) throws {
    guard unlink(path) == 0 || errno == ENOENT else { throw Failure("Cannot remove \(path)") }
  }

  private static func write(_ content: Data, to path: String, mode: mode_t = 0o644) throws {
    let file = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
    guard file >= 0 else { throw Failure("Cannot create \(path)") }
    let handle = FileHandle(fileDescriptor: file, closeOnDealloc: true)
    try handle.write(contentsOf: content)
    guard fchown(file, 0, 0) == 0, fchmod(file, mode) == 0, fcntl(file, F_FULLFSYNC) == 0 || fsync(file) == 0
    else { throw Failure("Cannot save \(path)") }
  }

  /// Returns the hashes of the copy itself, so changing the original afterwards gains nothing.
  private static func copyProgram(to path: String) throws -> [String] {
    let source = open(try runningProgram(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    guard source >= 0 else { throw Failure("Cannot read this program") }
    let handle = FileHandle(fileDescriptor: source, closeOnDealloc: true)
    var info = stat()
    guard fstat(source, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_size < 268_435_456
    else { throw Failure("Cannot read this program") }
    // Readable by others only once it is known to be this program.
    try write(handle.readToEnd() ?? Data(), to: path, mode: 0o600)
    let hashes = try CodeHash.of(path)
    guard
      CodeHash.isRunning(InstallRecord(format: 1, version: version, hashes: hashes, account: 0))
    else { throw Failure("This program changed while it was being copied") }
    guard chmod(path, 0o755) == 0 else { throw Failure("Cannot save \(path)") }
    return hashes
  }

  package static func runningProgram() throws -> String {
    var size: UInt32 = 0
    _NSGetExecutablePath(nil, &size)
    var path = [CChar](repeating: 0, count: Int(size))
    guard _NSGetExecutablePath(&path, &size) == 0, let real = realpath(path, nil) else {
      throw Failure("Cannot find this program")
    }
    defer { free(real) }
    return String(cString: real)
  }

  // MARK: Service

  private static func isLoaded() throws -> Bool {
    try Command.run("/bin/launchctl", ["print", "system/\(label)"], quiet: true).status == 0
  }

  private static func start() throws {
    // macOS can take a moment to notice a new account, or to finish stopping an old copy.
    try retry("macOS could not start the service") {
      _ = try Command.run("/bin/launchctl", ["bootstrap", "system", launchPath], quiet: true)
      return try isLoaded()
    }
  }

  private static func stop() throws {
    try retry("macOS could not stop the service") {
      guard try isLoaded() else { return true }
      _ = try Command.run("/bin/launchctl", ["bootout", "system/\(label)"], quiet: true)
      return try !isLoaded()
    }
  }

  /// Asks the installed copy, because the service refuses every other version. For root, the answer
  /// counts what the service can read for every user. Otherwise, it counts this user's credentials.
  package static func health(quiet: Bool = false) throws -> (version: String, readable: Int) {
    let answer = try Command.check(program, ["service", "health"], quiet: quiet)
    let fields = answer.split(whereSeparator: \.isWhitespace)
    guard fields.count == 2, let readable = Int(fields[1]) else { throw Failure("Unexpected answer") }
    return (String(fields[0]), readable)
  }

  private static func checkHealth(_ expected: String, readable: Int = 0) throws {
    try retry("The service did not pass its health check") {
      guard let now = try? health() else { return false }
      guard now.readable >= readable else {
        throw Failure("Version \(now.version) cannot read all isolated credentials")
      }
      return now.version == expected
    }
  }

  private static func retry(_ message: String, _ work: () throws -> Bool) throws {
    let start = Date()
    while try !work() {
      // A slow Mac needs time to convert thousands of credentials before the service can answer.
      let limit: TimeInterval = isConverting() ? 300 : 20
      guard Date().timeIntervalSince(start) < limit else { throw Failure(message) }
      Thread.sleep(forTimeInterval: 0.3)
    }
  }
}
