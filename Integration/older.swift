// Compiled by older.sh together with the code of v0.7.0.
import CryptoKit
import Foundation

/// An entry as v0.8.0 will write it: the shape of v0.7.0, with more details inside.
func newer(_ value: String, name: String, version: Int, for keys: UserKeys) throws -> StoredEntry {
  let details = try JSONSerialization.data(withJSONObject: [
    "uid": getuid(), "name": name, "description": "made up", "rule": "", "username": "person",
    "created": 1, "modified": 2, "revision": UUID().uuidString,
    "kind": "password", "mode": "session", "minutes": 15, "programs": ["/usr/bin/true"],
  ])
  let recipient = try P256.KeyAgreement.PublicKey(x963Representation: keys.unlocking)
  let once = P256.KeyAgreement.PrivateKey()
  let lock = once.publicKey.x963Representation
  let key = try Lock.key(recipient, lock: lock) { _ in
    try once.sharedSecretFromKeyAgreement(with: recipient)
  }
  let box = try AES.GCM.seal(
    Data(value.utf8), using: SymmetricKey(data: key), authenticating: details)
  let file = try JSONSerialization.data(withJSONObject: [
    "version": version, "details": details.base64EncodedString(),
    "lock": lock.base64EncodedString(), "box": box.combined!.base64EncodedString(),
  ])
  return try JSONDecoder().decode(StoredEntry.self, from: file)
}

var failed = false
func check(_ name: String, _ right: Bool) {
  print(right ? "ok     " : "FAILED ", name)
  if !right { failed = true }
}

let uid = getuid()
let vault = try Vault(root: URL(fileURLWithPath: CommandLine.arguments[1]))
let keys = try EnclaveKeys.create()
try vault.enroll(keys, uid: uid)
let entry = try newer("made-up value", name: "example/new", version: 1, for: keys)
try vault.write(entry, name: "example/new", uid: uid, replacing: false)
check("v0.7.0 counts the entry, as its update does", try vault.readable() == 2)
let found = try vault.all(uid: uid)
check("it lists the entry", found.entries.map(\.name) == ["example/new"] && found.damaged.isEmpty)
check("it keeps the username", found.entries.first?.username == "person")
let saved = try vault.entry("example/new", uid: uid)
let key = try EnclaveKeys.unlock(saved.stored.lock, handle: keys.unlockingHandle)
check("it opens the value", try saved.open(with: key) == "made-up value")
// Shows that this test can fail.
let other = try newer("made-up value", name: "example/other", version: 2, for: keys)
try vault.write(other, name: "example/other", uid: uid, replacing: false)
check("control: it refuses another version", try vault.all(uid: uid).damaged.count == 1)
exit(failed ? 1 : 0)
