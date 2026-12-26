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
  // Only windows-screen.ps1 uses keys, which the installed service does not offer.
  let (host, vault, accounts) = try PipeHost.installed(
    keys: keys, securityKeys: [.securityKey, .windowsHello])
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
  return host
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
  case "web-service" where arguments.count == 3:
    try WindowsService.run(name: WebAccount.name, sid: WebAccount.sid) {
      try WebHost(words: arguments[1], maximum: Int(arguments[2])!)
    }
    exit(0)
  case "open-web-service" where arguments.count == 3:
    // With the access that Windows gives by itself, to see that the spy notices it.
    try WindowsService.run(name: WebAccount.name, sid: WebAccount.sid) {
      let usual = Array("D:(A;;GA;;;SY)(A;;GA;;;\(WebAccount.sid))".utf16) + [0]
      guard win_limit_own_process(usual) == 0 else { throw Failure("Cannot open this program") }
      return try WebHost(words: arguments[1], maximum: Int(arguments[2])!)
    }
    exit(0)
  case "web-helper" where arguments.count == 2: try WebHelper.serve(arguments[1])
  case "web-spy" where arguments.count == 2: spy(arguments[1])
  case "arguments" where arguments.count > 1:
    // For LaunchTests: what arrived, one line for each.
    let lines = arguments.dropFirst(2).map { $0.replacingOccurrences(of: "\n", with: "\\n") + "\n" }
    try Data(lines.joined().utf8).write(to: URL(fileURLWithPath: arguments[1]))
    exit(0)
  case "variables" where arguments.count == 2:
    let all = ProcessInfo.processInfo.environment.map { "\($0.key)=\($0.value)\n" }
    try Data(all.joined().utf8).write(to: URL(fileURLWithPath: arguments[1]))
    exit(0)
  case "handle" where arguments.count == 3:
    // For LaunchTests: which file this number stands for here, if any.
    var info = win_file()
    let handle = win_handle(bitPattern: Int(arguments[2])!)
    let text = win_describe(handle, &info) == 0 ? "\(info.volume) \(info.number)" : "none"
    try Data("\(text)\n".utf8).write(to: URL(fileURLWithPath: arguments[1]))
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
  case "run": try Launch.replaceProgram(with: Array(arguments.dropFirst()), path: nil, environment: nil) {}
  case "web" where arguments.count == 4:
    // Runs as the service, which alone may ask the helper. Both at once, and in this order.
    log("web: " + web(arguments[1], arguments[2], Int(arguments[3])!))
  case "present" where arguments.count == 2:
    // Also while a screen is shown, which waits here for its question. A second one has to wait.
    func isHere() -> String { InstalledScreen().isPresent(arguments[1]).map(String.init) ?? "unknown" }
    let first = isHere(), shown = (0..<2).map { _ in try? InstalledScreen().open(for: arguments[1]) }
    Sleep(2000)
    // One of them is the small service.
    log("present: \(first), \(isHere()), \(programs("secret-screen.exe").count) programs")
    withExtendedLifetime(shown) {}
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
    ("nobody is here", [4, 28] + Array("S-1-5-21-1111-2222-3333-4444".utf8)), ("half a question", [4]),
  ]
  for (name, bytes) in messages {
    let answer = InstalledScreen.sendRaw(Data(bytes))
    log("screen \(name): \(answer)")
  }
  log("screen attacked")
}

/// What the service does for some requests to a website at the same time.
func web(_ method: String, _ url: String, _ count: Int) -> String {
  final class Answers: @unchecked Sendable { var all: [String] = [] }
  let answers = Answers(), done = DispatchSemaphore(value: 0), lock = NSLock()
  for _ in 0..<count {
    Task {
      let web = Web.helper(), url = URL(string: url)!, text: String
      if method == "GET" {
        do {
          let reply = try await web.fetch(url, "made-up-token", false)
          text = "fetched \(reply.status) \(reply.json ?? "nothing")"
        } catch { text = "refused: \(error)" }
      } else {
        text = "\((try? await web.send(url, method, Data("{}".utf8), "made-up-token")) ?? .notSent)"
      }
      lock.withLock { answers.all.append(text.replacingOccurrences(of: "\n", with: " ")) }
      done.signal()
    }
  }
  for _ in 0..<count { done.wait() }
  return answers.all.joined(separator: " | ")
}

/// The numbers of all running programs with this name.
func programs(_ name: String) -> [DWORD] {
  guard let all = CreateToolhelp32Snapshot(DWORD(TH32CS_SNAPPROCESS), 0) else { return [] }
  defer { CloseHandle(all) }
  var process = PROCESSENTRY32W(), numbers: [DWORD] = []
  process.dwSize = DWORD(MemoryLayout<PROCESSENTRY32W>.size)
  var goesOn = Process32FirstW(all, &process)
  while goesOn {
    let its = withUnsafeBytes(of: process.szExeFile) {
      String(decoding: $0.bindMemory(to: UInt16.self).prefix { $0 != 0 }, as: UTF16.self)
    }
    if its == name { numbers.append(process.th32ProcessID) }
    goesOn = Process32NextW(all, &process)
  }
  return numbers
}

/// The number and name of a program, or only the number.
func image(_ number: DWORD) -> String {
  guard let open = OpenProcess(0x1000, false, number) else { return "\(number)" }
  defer { CloseHandle(open) }
  var path = [UInt16](repeating: 0, count: 1000), count = DWORD(path.count)
  guard QueryFullProcessImageNameW(open, 0, &path, &count) else { return "\(number)" }
  return "\(number) "
    + (String(decoding: path.prefix(Int(count)), as: UTF16.self).split(separator: "\\").last ?? "")
}

/// Takes the place of a helper that a website has taken over. What it finds goes back as the answer.
func spy(_ number: String) -> Never {
  let pipe = win_pipe_adopt(win_handle(bitPattern: UInt(number)!)!)!
  var size = [UInt8](repeating: 0, count: 4)
  guard win_pipe_read(pipe, &size, 4, 5000) == 0 else { exit(1) }
  var request = [UInt8](repeating: 0, count: size.reversed().reduce(0) { $0 << 8 | Int($1) })
  guard win_pipe_read(pipe, &request, UInt32(request.count), 5000) == 0 else { exit(1) }
  // Until the other one is there too.
  Sleep(3000)
  var found: [String] = []
  /// Tries all numbers that Windows can have given, because a helper may not get a list. Returns how many of
  /// them exist and stay closed.
  func open(_ kind: String, _ rights: [DWORD], _ open: (DWORD, DWORD) -> HANDLE?) -> Int {
    var closed = 0
    for number in stride(from: DWORD(4), to: 100_000, by: 4) where number != GetCurrentProcessId() {
      for right in rights {
        if let handle = open(right, number) {
          found.append(
            "\(kind) \(kind == "process" ? image(number) : "") right \(String(right, radix: 16))")
          CloseHandle(handle)
        } else if GetLastError() == ERROR_ACCESS_DENIED {
          if right == rights[0] { closed += 1 }
        } else {
          break
        }
      }
    }
    return closed
  }
  // End, start a thread, change its memory, read, write, take handles, look at, change the rights.
  let programs = open("process", [0x1, 0x2, 0x8, 0x10, 0x20, 0x40, 0x400, 0x40000]) {
    OpenProcess($0, false, $1)
  }
  // End, stop, change its registers, let it use another token, change the rights. Reading the registers is
  // possible, as Commands.c says.
  let threads = open("thread", [0x1, 0x2, 0x10, 0x80, 0x40000]) { OpenThread($0, false, $1) }
  func text(_ text: String) -> [UInt16] { Array(text.utf16) + [0] }
  // Would get the next request instead of the service.
  let false1 = CreateNamedPipeW(text("\\\\.\\pipe\\SecretWeb"), 3, 0, 255, 0, 0, 0, nil)
  if let false1, false1 != INVALID_HANDLE_VALUE { found.append("a pipe with the service's name") }
  for path in [WindowsService.data.path, WindowsService.data.path + "/users/1000.account"] {
    if (try? FileManager.default.contentsOfDirectory(atPath: path)) != nil
      || FileManager.default.contents(atPath: path) != nil
    {
      found.append("the vault")
    }
  }
  for folder in ["ProgramData", "TEMP", "USERPROFILE", "PUBLIC"] {
    guard let folder = ProcessInfo.processInfo.environment[folder] else { continue }
    if FileManager.default.createFile(atPath: folder + "/secret-spy", contents: Data()) {
      found.append("a file in \(folder)")
    }
  }
  if VirtualAlloc(nil, 600 << 20, DWORD(MEM_COMMIT | MEM_RESERVE), DWORD(PAGE_READWRITE)) != nil {
    found.append("much memory")
  }
  var how = STARTUPINFOW(), made = PROCESS_INFORMATION()
  how.cb = DWORD(MemoryLayout<STARTUPINFOW>.size)
  var line = text("C:\\Windows\\System32\\cmd.exe /c exit")
  if CreateProcessW(nil, &line, nil, nil, false, 0, nil, nil, &how, &made) { found.append("another program") }
  let report =
    "spied on \(programs) programs and \(threads) threads, found "
    + (found.isEmpty ? "nothing" : Set(found).sorted().joined(separator: ", "))
  let json = try! JSONEncoder().encode(report).base64EncodedString()
  let answer = Array("{\"fetched\":{\"status\":200,\"json\":\"\(json)\"}}".utf8)
  let start = (0..<4).map { UInt8(truncatingIfNeeded: answer.count >> ($0 * 8)) }
  Sleep(3000)
  _ = win_pipe_write(pipe, start + answer, UInt32(answer.count + 4), 5000)
  _ = win_pipe_read(pipe, &size, 1, 5000)
  exit(0)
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
