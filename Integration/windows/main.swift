import Foundation
import VaultCore
import VaultWindows
import WinSDK
import WindowsCalls

// Stands in for the commands, which come in a later step. windows.ps1 uses it. The service here is the
// real one, except that it can use a software key where there is no chip, and makes a vault by itself.

let software = "Microsoft Software Key Storage Provider"

/// Only for what this program itself has to tell the script.
func log(_ text: String) {
  let file = WindowsService.data.appendingPathComponent("log.txt")
  try? WindowsFiles().append(Data((text + "\n").utf8), to: file)
}

/// `owner` gets a vault without a way to approve. Everybody else has none, and nor has `nobody`.
func makeHost(keys: ChipKeys, owner: String) throws -> PipeHost {
  let root = WindowsService.data
  let files = try WindowsFiles()
  try files.checkFolder(root)
  let accounts = try Accounts(root: root, files: files)
  let vault = try Vault(root: root, files: files, cleaning: true, sealing: true)
  vault.prepare()
  let web = Web(
    fetch: { _, _, _ in throw Failure("Not yet") }, send: { _, _, _, _ in throw Failure("Not yet") })
  let service = Service(
    vault: vault, web: web, clock: Service.clock, date: Date.init, maximumEntries: 2000,
    computer: WindowsComputer(keys: keys))
  if owner != "nobody", case let uid = try accounts.number(for: owner), !vault.isEnrolled(uid: uid) {
    Thread {
      do {
        // Keys can be made only once the service has started.
        var made = try? keys.create()
        while made == nil {
          Thread.sleep(forTimeInterval: 0.2)
          made = try? keys.create()
        }
        let chip = made!
        try vault.enroll(
          UserKeys(
            signing: chip.unlocking, signingHandle: Data("none".utf8), unlocking: chip.unlocking,
            unlockingHandle: chip.handle), uid: uid)
        log("ready")
      } catch { log("\(error)") }
    }.start()
  }
  return PipeHost(service: service, vault: vault, accounts: accounts, keys: keys)
}

/// Crashes with made-up text in the usual memory, on the stack and in registers. The text here is written
/// backwards, so that only the memory has it.
func crash() -> Never {
  func text(_ backwards: String) -> [UInt8] { backwards.utf8.reversed() }
  let heap = UnsafeMutablePointer<UInt8>.allocate(capacity: 1 << 16)
  for (i, byte) in text("PAEH-NO-PU-EDAM").enumerated() { heap[i + 32_768] = byte }
  let registers = text("8PU-EDAMRETSIGER").withUnsafeBytes {
    ($0.loadUnaligned(as: UInt64.self), $0.loadUnaligned(fromByteOffset: 8, as: UInt64.self))
  }
  withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 64) { stack in
    for (i, byte) in text("KCATS-NO-PU-EDAM").enumerated() { stack[i] = byte }
    typealias Nowhere =
      @convention(c) (UInt64, UInt64, UnsafeMutableRawPointer, UnsafeMutableRawPointer) -> Void
    unsafeBitCast(16, to: Nowhere.self)(registers.0, registers.1, stack.baseAddress!, heap + 32_768)
  }
  exit(0)
}

/// Only one half of the protection, to see what the other one is needed for.
func leaveOutHeap() {
  typealias SetFlags = @convention(c) (UInt32) -> Int32
  let function = GetProcAddress(GetModuleHandleW(Array("kernel32.dll".utf16) + [0]), "WerSetFlags")
  print("WerSetFlags:", unsafeBitCast(function, to: SetFlags.self)(1))
}

do {
  let arguments = Array(CommandLine.arguments.dropFirst())
  switch arguments.first {
  case "crash":
    if arguments.last == "protected" { try WindowsService.protectProcess() }
    if arguments.last == "heap" { leaveOutHeap() }
    crash()
  case "library":
    // Whether a library is found by its name alone.
    let name = Array(arguments[1].utf16) + [0]
    print(LoadLibraryW(name) == nil ? "not found" : "found")
    exit(0)
  case "service" where arguments.count == 3:
    let keys = arguments[1] == "chip" ? ChipKeys() : ChipKeys(provider: software)
    try WindowsService.run {
      if arguments[1] == "crash" { crash() }
      if arguments[1] == "early-key" { _ = try keys.create() }
      return try makeHost(keys: keys, owner: arguments[2])
    }
    exit(0)
  default: break
  }
  try WindowsService.protectProcess()
  switch arguments.first {
  case "protected-library":
    print(LoadLibraryW(Array(arguments[1].utf16) + [0]) == nil ? "not found" : "found")
  case "add":
    let request = ServiceRequest.add(name: "made-up/entry", value: "made-up", description: "", rule: "touch")
    print(try ServiceClient.installed().send(.request(request)))
  case "add-many" where arguments.count == 2:
    // Until the service stops. Prints each name that the service says it has saved.
    let client = try ServiceClient.installed()
    for i in 0..<1000 {
      let name = "\(arguments[1])/\(i)"
      let request = ServiceRequest.add(name: name, value: "made-up", description: "", rule: "touch")
      guard case .done = try client.send(.request(request)) else { break }
      print(name)
      fflush(stdout)
    }
  case "list":
    switch try ServiceClient.installed(seconds: 10).send(.request(.list(after: ""))) {
    case .entries(let entries, _, _): print("entries:", entries.map(\.name).joined(separator: " "))
    case .failed(let text, _): print("refused:", text)
    default: print("unexpected answer")
    }
  case "confirm":
    // What an administrator sends for another user on a Mac.
    print(try ServiceClient.installed().send(.confirm(uid: 1000, code: "000000")))
  case "read":
    // The same as `secret get`, which waits while the service asks on its screen.
    print(try ServiceClient.installed().send(.request(.read(names: ["made-up/entry"], purpose: .show))))
  case "propose": print(try ServiceClient.installed().send(.request(.propose(.removeSigning))))
  case "setup" where arguments.count == 3:
    guard let change = SetupRequest.Change(rawValue: arguments[2]) else { throw Failure("Unknown change") }
    print(try ServiceClient.setUp(SetupRequest(user: arguments[1], change: change)))
  case "warning": print(AdministratorWarning.forThisAccount() ?? "no warning")
  case "attack-screen":
    // Runs as the service, which is the only account that may talk to the small one.
    attackScreen()
  case "find-key":
    // Runs as the service, to show that `use-key` works for the account that has the key.
    for name in try ChipKeys(provider: software).names() { log("\(name) \(useKey(name))") }
  case "use-key" where arguments.count == 2: print(useKey(arguments[1]))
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

/// Sends the small service what the vault's service never does. It must start nothing for that, and go on.
func attackScreen() {
  let group = Array("S-1-5-32-544".utf8), program = Array("C:\\Windows\\System32\\cmd.exe /c calc".utf8)
  let messages: [(String, [UInt8])] = [
    ("nothing", [0]), ("too short", [4] + group.prefix(4)),
    ("too long", [255] + [UInt8](repeating: 48, count: 255)), ("two letters", [2] + Array("BA".utf8)),
    ("a group", [UInt8(group.count)] + group), ("other signs", [8] + Array("S-1-5-x ".utf8)),
    ("a zero", [15] + Array("S-1-5-32-544\u{0}-1".utf8)), ("a program", [UInt8(program.count)] + program),
    ("nobody", [28] + Array("S-1-5-21-1111-2222-3333-4444".utf8)), ("half", [40, 83]),
  ]
  for (name, bytes) in messages {
    let answer = InstalledScreen.sendRaw(Data(bytes))
    log("screen \(name): \(answer)")
  }
  log("screen attacked")
}

/// Encrypts something with the key and decrypts it again.
func useKey(_ name: String) -> String {
  func text(_ name: String) -> [UInt16] { Array(name.utf16) + [0] }
  var key: win_key = 0
  let error = win_key_open(text(software), text(name), &key)
  guard error == 0 else { return "not opened, error " + String(error, radix: 16) }
  defer { win_key_free(key) }
  var locked = [UInt8](repeating: 0, count: 512), opened = locked
  var count: UInt32 = 0, size: UInt32 = 0
  guard win_key_wrap(key, Array("made-up".utf8), 7, &locked, 512, &count) == 0,
    win_key_unwrap(key, locked, count, &opened, 512, &size) == 0
  else { return "not used" }
  return String(decoding: opened.prefix(Int(size)), as: UTF8.self) == "made-up" ? "used" : "wrong"
}
