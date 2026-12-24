import Foundation
import LinuxCalls
import VaultCore
import VaultLinux

// The two sides of the connection, for Integration/linux.sh. The real `secret` uses the same parts.

setvbuf(stdout, nil, Int32(_IOLBF), 0)

/// Lets the script attack this process at an exact moment.
func pause(_ stage: String) {
  // On a line of its own, even after what a crash handler writes.
  print("\n" + stage, getpid())
  _ = readLine()
}

/// Swift hides it. The real `secret` never uses it either.
@_silgen_name("fork") func forkProcess() -> pid_t

func attempt(_ work: () throws -> Void) -> Never {
  do { try work() } catch {
    print("refused:", error)
    exit(1)
  }
  exit(0)
}

let noNetwork = Web(
  fetch: { _, _, _ in throw Failure("No network") }, send: { _, _, _, _ in throw Failure("No network") })

let arguments = Array(CommandLine.arguments.dropFirst())
switch arguments.first {
case "listen" where arguments.count == 3:
  // Says who is recognised, and sends a made-up value to nobody else.
  attempt {
    let socket = try Connection.listen(arguments[1])
    chmod(arguments[1], 0o666)
    print("listening")
    while true {
      let connection = Connection(accept(socket, nil, nil))
      let isReal = (try? VerifiedCaller(connection.socket, group: gid_t(arguments[2])!)) != nil
      try? connection.send(Data((isReal ? "made-up-value" : "not recognised").utf8), seconds: 5)
    }
  }
case "hello" where arguments.count == 3:
  // What the real program does.
  attempt {
    _ = try ThisProgram.prepare()
    let connection = try ThisProgram.connect(to: arguments[1], account: UserID(arguments[2])!)
    print(String(decoding: try connection.receive(limit: 100, start: 5, seconds: 5), as: UTF8.self))
  }
case "steps" where arguments.count == 3, "bare-steps" where arguments.count == 3:
  // The same, slowly. `bare-steps` relies only on what Linux does by itself.
  attempt {
    let isBare = arguments[0] == "bare-steps"
    if !isBare { _ = try ThisProgram.prepare() }
    pause("started")
    let connection = try Connection.open(arguments[1], account: UserID(arguments[2])!)
    let value = try connection.receive(limit: 100, start: 5, seconds: 5)
    pause("connected")
    // Another thread must lose the group too.
    let thread = Thread { sleep(1000) }
    thread.start()
    if isBare { _ = secret_drop_group() } else { ThisProgram.giveUpGroup() }
    pause("dropped")
    withExtendedLifetime((connection, value)) {}
  }
case "fork" where arguments.count == 1:
  // A copy of the process that still has the group.
  attempt {
    if forkProcess() == 0 {
      pause("forked")
    } else {
      wait(nil)
    }
  }
case "child" where arguments.count == 5:
  // Starts another program after connecting, as `secret run` does.
  attempt {
    _ = try ThisProgram.prepare()
    let connection = try ThisProgram.connect(to: arguments[1], account: UserID(arguments[2])!)
    let child = Process()
    child.executableURL = URL(fileURLWithPath: arguments[3])
    child.arguments = [arguments[4], arguments[1], arguments[2]]
    try child.run()
    child.waitUntilExit()
    withExtendedLifetime(connection) {}
  }
case "files" where arguments.count == 3:
  // What a started program got from the one that started it.
  let connections = (0..<256).filter { file in
    var name = sockaddr_un()
    var size = socklen_t(MemoryLayout<sockaddr_un>.size)
    let isConnected = withUnsafeMutablePointer(to: &name) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getpeername(Int32(file), $0, &size) == 0 }
    }
    // Foundation has a pair of its own, without a name.
    return isConnected && withUnsafeBytes(of: name.sun_path) { $0.starts(with: arguments[1].utf8) }
  }
  print("group", getegid() == getgid() ? "gone" : "kept", "connections", connections.count)
case "number" where arguments.count == 3:
  // Without input and output, the connection must not take their place.
  attempt {
    _ = try ThisProgram.prepare()
    let connection = try ThisProgram.connect(to: arguments[1], account: UserID(arguments[2])!)
    exit(connection.socket > 2 ? 10 : 11)
  }
case "raw" where arguments.count == 3:
  // A changed copy, which checks nothing and only wants the value.
  attempt {
    let connection = try Connection.open(arguments[1], account: UserID(arguments[2])!)
    print(String(decoding: try connection.receive(limit: 100, start: 5, seconds: 5), as: UTF8.self))
  }
case "service" where arguments == ["service", "run"]:
  attempt { try LinuxService.serve(web: noNetwork) }
case "key" where arguments.count == 2:
  ThisProgram.giveUpGroup()
  attempt { print(try ServiceKey.setUp(lockedWith: arguments[1])) }
case "enroll" where arguments.count == 2:
  // Needs the same account, folder and key as the service.
  attempt {
    let environment = ProcessInfo.processInfo.environment
    guard let key = try ServiceKey.given(environment) else { throw Failure("No key") }
    let root = URL(fileURLWithPath: environment["STATE_DIRECTORY"]!)
    try key.enroll(UserID(arguments[1])!, in: Vault(root: root, sealing: true))
  }
case "ask" where arguments.count == 2:
  attempt {
    _ = try ThisProgram.prepare()
    let client = try ServiceClient.installed()
    client.seconds = 60
    switch arguments[1] {
    case "status": print(try client.exchange(.status))
    case "create": print(try client.exchange(.request(.propose(.create(Data("a made-up passphrase".utf8))))))
    default: print(try client.exchange(.request(.list(after: ""))))
    }
  }
case "terminal" where arguments.count == 2:
  print(
    LinuxComputer(hasChip: false).terminal(of: Int32(arguments[1])!).map { "leader \($0.leader)" } ?? "none")
default:
  fputs("Usage: see Integration/linux.sh\n", stderr)
  exit(64)
}
