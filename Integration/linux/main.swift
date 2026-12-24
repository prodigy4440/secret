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
    let connection = try ThisProgram.start(connectingTo: arguments[1], account: UserID(arguments[2])!).get()
    print(String(decoding: try connection.receive(limit: 100, start: 5, seconds: 5), as: UTF8.self))
  }
case "steps" where arguments.count == 3:
  // The same, slowly.
  attempt {
    let connection = try ThisProgram.start(connectingTo: arguments[1], account: UserID(arguments[2])!) {
      if $0 == .started {
        pause("started")
      } else {
        // Another thread must lose the group too. The change interrupts its sleep.
        Thread { while true { sleep(1000) } }.start()
        pause("connected")
      }
    }
    pause("dropped")
    withExtendedLifetime(connection) {}
  }
case "bare-steps" where arguments.count == 3:
  // Relies only on what Linux does by itself.
  attempt {
    pause("started")
    let connection = try Connection.open(arguments[1], account: UserID(arguments[2])!)
    let value = try connection.receive(limit: 100, start: 5, seconds: 5)
    pause("connected")
    _ = secret_drop_group()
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
  // Starts another program after connecting, whether that worked or not. Not with Foundation, which closes
  // files that were left open.
  attempt {
    let connection = try ThisProgram.start(connectingTo: arguments[1], account: UserID(arguments[2])!)
    // From another thread, because only one may have given up the group.
    let thread = Thread {
      let given = [arguments[3], arguments[4], arguments[1], arguments[2]]
      let words: [UnsafeMutablePointer<CChar>?] = given.map { strdup($0) } + [nil]
      let child = forkProcess()
      if child == 0 {
        execv(words[0]!, words)
        exit(2)
      }
      waitpid(child, nil, 0)
      exit(0)
    }
    thread.start()
    sleep(60)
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
    return isConnected && withUnsafeBytes(of: name.sun_path) { $0.starts(with: arguments[1].utf8) }
  }
  print(
    "group", getegid() == getgid() ? "gone" : "kept", "connections", connections.count, "variables",
    ProcessInfo.processInfo.environment.keys.sorted().joined(separator: " "))
case "number" where arguments.count == 3:
  // Without input and output, the connection must not take their place.
  attempt {
    let connection = try ThisProgram.start(connectingTo: arguments[1], account: UserID(arguments[2])!).get()
    exit(connection.socket > 2 ? 10 : 11)
  }
case "raw" where arguments.count == 3:
  // A changed copy, which checks nothing and only wants the value.
  attempt {
    let connection = try Connection.open(arguments[1], account: UserID(arguments[2])!)
    print(String(decoding: try connection.receive(limit: 100, start: 5, seconds: 5), as: UTF8.self))
  }
case "key" where arguments.count == 2:
  _ = secret_drop_group()
  attempt {
    // Where the simulated chip is. The real program drops every variable.
    let chip = ProcessInfo.processInfo.environment.filter { $0.key == "SYSTEMD_TPM2_DEVICE" }
    print(try ServiceKey.setUp(lockedWith: arguments[1], environment: chip))
  }
case "enroll" where arguments.count == 3:
  // Makes a vault with this many entries. Needs the same account, folder and key as the service. With
  // "endless" it says after each entry that it is saved, until somebody pulls the plug.
  attempt {
    let environment = ProcessInfo.processInfo.environment
    guard let key = try ServiceKey.given(environment["CREDENTIALS_DIRECTORY"]) else {
      throw Failure("No key")
    }
    let root = URL(fileURLWithPath: environment["STATE_DIRECTORY"]!)
    let vault = try Vault(root: root, sealing: true)
    let user = Peer(uid: UserID(arguments[1])!, connection: UUID())
    try key.enroll(user.uid, in: vault)
    let service = Service(
      vault: vault, web: .helper(), clock: Service.clock, date: Date.init, maximumEntries: 2000,
      computer: UnknownComputer())
    func send(_ message: ClientMessage) throws -> ServiceMessage {
      try Wire.decode(ServiceMessage.self, from: service.handle(Wire.encode(message), from: user))
    }
    let count = Int(arguments[2])
    for number in 0..<(count ?? 2000) {
      let add = ClientMessage.request(
        .add(
          name: "made-up/entry-\(number)", value: "made-up-value", description: "for a test", rule: "touch"))
      var reply = try send(add)
      if case .locked(let locks) = reply {
        _ = try send(.open(keys: key.open(locks, uid: user.uid)))
        reply = try send(add)
      }
      guard reply == .done else { throw Failure("\(reply)") }
      if count == nil { print("saved", number + 1) }
    }
    print("made", arguments[2])
  }
case "ask" where (2...4).contains(arguments.count):
  attempt {
    try Platform.prepare()
    guard let client = try Platform.connect(seconds: 60) else { return }
    switch arguments[1] {
    case "status": print(try client.send(.status))
    case "create":
      let create = ClientMessage.request(.propose(.create(Data("a made-up passphrase".utf8))))
      // An administrator names the user.
      print(try client.send(arguments.count == 3 ? .asUser(UserID(arguments[2])!, create) : create))
    case "confirm": print(try client.send(.confirm(uid: UserID(arguments[2])!, code: arguments[3])))
    case "setup":
      // Everything that an administrator does for a new vault, on one connection.
      let uid = UserID(arguments[2])!
      let create = ClientMessage.request(.propose(.create(Data("a made-up passphrase".utf8))))
      guard case .proposed(let code) = try client.send(.asUser(uid, create)),
        case .change = try client.send(.proposal(uid: uid, code: code))
      else { throw Failure("Not proposed") }
      print("confirmed", try client.send(.confirm(uid: uid, code: code)))
    default: print(try client.send(.request(.list(after: ""))))
    }
  }
case "web" where arguments.count == 3:
  // What the service does for a request to a website. Swift has too few threads to wait here on one.
  Task {
    let web = Web.helper(), url = URL(string: arguments[2])!
    if arguments[1] == "GET" {
      do {
        let reply = try await web.fetch(url, "made-up-token", false)
        print("fetched", reply.status, reply.json ?? "nothing")
      } catch { print("refused:", error) }
    } else {
      print((try? await web.send(url, arguments[1], Data("{}".utf8), "made-up-token")) ?? .notSent)
    }
    exit(0)
  }
  while true { sleep(1000) }
case "present" where arguments.count == 4:
  // Asks this often, with this time for each, and says once every answer that came and what took longest.
  let computer = LinuxComputer(hasChip: false, seconds: Double(arguments[3])!)
  var longest = 0.0
  let answers = (0..<Int(arguments[2])!).map { _ in
    let start = Service.clock()
    defer { longest = max(longest, Service.clock() - start) }
    return computer.isPresent(UserID(arguments[1])!).map { $0 ? "here" : "away" } ?? "unknown"
  }
  print(Set(answers).sorted().joined(separator: " "))
  fputs("longest \(Int(longest * 1000)) ms\n", stderr)
case "lists" where arguments.count == 3:
  // Asks for lists on this many connections for some seconds, and does nothing with them. So the service has
  // more to do than this program.
  attempt {
    let connections = try (0..<Int(arguments[1])!).map { _ in
      try Connection.open(LinuxService.socket, account: 0)
    }
    guard secret_drop_group() == 0 else { throw Failure("Cannot give up the group") }
    let request = try Wire.encode(ClientMessage.request(.list(after: "")))
    let end = Service.clock() + Double(arguments[2])!, all = DispatchGroup()
    final class Times: @unchecked Sendable {
      let lock = NSLock()
      var all: [Double] = []
    }
    let times = Times()
    for connection in connections {
      all.enter()
      Thread {
        defer { all.leave() }
        while Service.clock() < end {
          let start = Service.clock()
          guard (try? connection.send(request, seconds: 60)) != nil,
            let reply = try? connection.receive(limit: Wire.limit, start: 60, seconds: 60),
            reply.range(of: Data("made-up".utf8)) != nil
          else { return print("no list") }
          times.lock.withLock { times.all.append(Service.clock() - start) }
        }
      }.start()
    }
    all.wait()
    // The one in the middle, in microseconds.
    print("lists", times.all.count, "each", Int((times.all.sorted()[times.all.count / 2]) * 1e6))
  }
case "terminal" where arguments.count == 2:
  print(
    LinuxComputer(hasChip: false).terminal(of: Int32(arguments[1])!).map { "leader \($0.leader)" } ?? "none")
default:
  fputs("Usage: see Integration/linux.sh\n", stderr)
  exit(64)
}
