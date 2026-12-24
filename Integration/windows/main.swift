import Foundation
import VaultCore
import VaultWindows
import WindowsCalls

// Stands in for the commands, which come in a later step. windows.ps1 uses it. The service here is the
// real one, except that it can use a software key where there is no chip, and writes why it did not start.

let software = "Microsoft Software Key Storage Provider"

func log(_ text: String) {
  let file = WindowsService.data.appendingPathComponent("log.txt")
  try? WindowsFiles().append(Data((text + "\n").utf8), to: file)
}

/// `owner` gets a vault, as setup will make it. Everybody else has none.
func makeHost(keys: ChipKeys, owner: String) throws -> PipeHost {
  let root = WindowsService.data
  let files = try WindowsFiles()
  try files.checkFolder(root)
  let accounts = try Accounts(root: root, files: files)
  let vault = try Vault(root: root, files: files, cleaning: true, sealing: true)
  let uid = try accounts.number(for: owner)
  if !vault.isEnrolled(uid: uid) {
    let chip = try keys.create()
    try vault.enroll(
      UserKeys(
        signing: chip.unlocking, signingHandle: Data("none".utf8), unlocking: chip.unlocking,
        unlockingHandle: chip.handle), uid: uid)
  }
  vault.prepare()
  let web = Web(
    fetch: { _, _, _ in throw Failure("Not yet") }, send: { _, _, _, _ in throw Failure("Not yet") })
  let service = Service(
    vault: vault, web: web, clock: Service.clock, date: Date.init, maximumEntries: 2000,
    computer: WindowsComputer(keys: keys))
  return PipeHost(service: service, accounts: accounts, keys: keys)
}

do {
  let arguments = Array(CommandLine.arguments.dropFirst())
  switch arguments.first {
  case "service" where arguments.count == 3:
    let keys = arguments[1] == "software" ? ChipKeys(provider: software) : ChipKeys()
    try WindowsService.run {
      do { return try makeHost(keys: keys, owner: arguments[2]) } catch {
        log("\(error)")
        throw error
      }
    }
  case "add":
    let request = ServiceRequest.add(name: "made-up/entry", value: "made-up", description: "", rule: "touch")
    print(try ServiceClient.installed().send(.request(request)))
  case "list":
    switch try ServiceClient.installed(seconds: 10).send(.request(.list(after: ""))) {
    case .entries(let entries, _, _): print("entries:", entries.map(\.name).joined(separator: " "))
    case .failed(let text, _): print("refused:", text)
    default: print("unexpected answer")
    }
  case "confirm":
    // What an administrator sends for another user on a Mac.
    print(try ServiceClient.installed().send(.confirm(uid: 1000, code: "000000")))
  case "chip":
    // Whether this computer's chip works, with the real provider and a key of its own.
    let keys = ChipKeys(name: "secret-chip-check")
    print("chip available:", keys.isAvailable)
    if keys.isAvailable {
      defer { try? keys.delete() }
      _ = try keys.create()
      print("chip works")
    }
  default: throw Failure("Unknown command")
  }
} catch {
  print("error: \(error)")
  exit(1)
}
