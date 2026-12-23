// Compiled by older.sh twice, with the code of v0.7.0 and with this version. Each writes a vault and
// a backup that the other one must read. Made-up entries and software keys only.
import CryptoKit
import Foundation

#if SPLIT
  @testable import VaultCore
  @testable import VaultMac
#endif

setbuf(stdout, nil)
let uid = getuid()
let mode = CommandLine.arguments[1]
let folder = URL(fileURLWithPath: CommandLine.arguments[2])
let backup = folder.appendingPathComponent("made-up.backup")
let newest = folder.appendingPathComponent("version4.backup")
let passphrase = "made-up pässphrase"
let project = Workspace(path: "/tmp/project", device: 1, inode: 2)
let code =
  "otpauth://totp/secret?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=30"
let saved: [(name: String, value: String, rule: String, username: String?)] = [
  ("made/up", "välue \"one\"", "touch", nil),
  ("made/token", "tok_made-up/1", "https://a.example/me", nil),
  ("site/password", "made up", "touch", "zoé"),
  ("site/otp", code, "otp", nil),
]
let rows = saved.map {
  BackupEntry(
    name: $0.name, value: $0.value, description: "note ✓", rule: $0.rule, isolated: true,
    username: $0.username)
}
func grants() throws -> [AccessRule] {
  let start = Date(timeIntervalSince1970: 1_800_000_000)
  let action = try Action(
    file: Data(
      #"{"name":"go","method":"POST","url":"https://a.example/go","body":{"n":"{{n}}","p":19.99},"choices":{"n":[1,2]}}"#
        .utf8))
  return [
    AccessRule(
      id: UUID(uuidString: "00000000-0000-4000-8000-000000000001")!, agent: .codex, workspace: project,
      name: "made/token", url: "https://a.example/me", minutes: 5, kind: .fetch,
      fields: try FieldList("id,plan.name"), created: start, expires: start.addingTimeInterval(86400)),
    AccessRule(
      id: UUID(uuidString: "00000000-0000-4000-8000-000000000002")!, agent: .claude, workspace: project,
      name: "made/token", url: action.url, minutes: 0, kind: .action, action: action, created: start,
      expires: start.addingTimeInterval(86400)),
  ]
}
let attempt = "made-up-attempt"

if mode == "write" {
  let vault = try Vault(root: folder.appendingPathComponent("vault"))
  let keys = try EnclaveKeys.create()
  try vault.enroll(keys, uid: uid)
  for (index, entry) in saved.enumerated() {
    var details = StoredEntry.Details(
      uid: uid, name: entry.name, description: "note ✓", rule: entry.rule, username: entry.username,
      created: 1000 + index, modified: 2000 + index, revision: UUID())
    #if SPLIT
      // As the vault saves them. v0.7.0 must still read the entry.
      details.kind = Kind(rule: entry.rule)
      details.limits = Limits(
        mode: .session, minutes: 15, programs: [Program(path: "/bin/made-up", identity: "made up")])
    #else
      details.modified += 0
    #endif
    try vault.write(
      StoredEntry(entry.value, details: details, for: keys.unlocking), name: entry.name, uid: uid,
      replacing: false)
  }
  for grant in try grants() { try vault.save(grant, uid: uid) }
  try vault.remember(attempt, uid: uid)
  try vault.record("show", ["made/up"], "success", uid: uid)
  try Backup.seal(rows, passphrase: passphrase).write(to: backup)
  #if SPLIT
    let kept = rows.map {
      var row = $0
      row.limits = .strictest
      return row
    }
    var decoy = BackupEntry(
      name: "made/decoy", value: "made up", description: "", rule: "touch", isolated: true)
    (decoy.limits, decoy.isDecoy) = (.strictest, true)
    try Backup.seal(kept + [decoy], passphrase: passphrase, cost: .measured()).write(to: newest)
  #endif
  exit(0)
}

var failed = false
func check(_ name: String, _ right: Bool) {
  print(right ? "ok     " : "FAILED ", name)
  if !right { failed = true }
}
let vault = try Vault(root: folder.appendingPathComponent("vault"))
let keys = try vault.keys(uid: uid)
let all = try vault.all(uid: uid)
check(
  "every entry is listed",
  all.damaged.isEmpty && all.entries.map(\.name) == saved.map(\.name).sorted())
for (index, entry) in saved.enumerated() {
  let found = try vault.entry(entry.name, uid: uid)
  let value = try found.open(with: EnclaveKeys.unlock(found.stored.lock, handle: keys.unlockingHandle))
  check(
    "\(entry.name) opens, with its details",
    Data(value.utf8) == Data(entry.value.utf8) && found.details.rule == entry.rule
      && found.details.username == entry.username && found.details.description == "note ✓"
      && found.details.created == 1000 + index && found.details.modified == 2000 + index)
}
let rules = try vault.grants(uid: uid)
check("agent access is the same", try rules.damaged.isEmpty && rules.rules == grants())
check("a warning about a change is kept", try vault.unresolved(uid: uid) == [attempt])
let history = String(decoding: try vault.history(uid: uid), as: UTF8.self)
check("the history is kept", history.hasSuffix("Z show made/up success\n") && history.count == 42)
let opened = try Backup.open(Data(contentsOf: backup), passphrase: passphrase)
check(
  "the backup opens",
  opened == rows && opened.map { Data($0.value.utf8) } == rows.map { Data($0.value.utf8) })
#if !SPLIT
  do {
    _ = try Backup.open(Data(contentsOf: newest), passphrase: passphrase)
    check("version 4 of a backup is refused", false)
  } catch { check("version 4 of a backup is refused", "\(error)" == "Not a supported secret backup") }
#endif
exit(failed ? 1 : 0)
