// Test program for vault-platform.sh. Uses no Keychain entries and no part of secret.
import AppKit
import CryptoKit
import Foundation
import IOKit

@objc protocol Look {
  func caller(reply: @escaping (String) -> Void)
  func isOpen(leader: Int32, started: String, reply: @escaping (Bool) -> Void)
  func state(reply: @escaping (String) -> Void)
}

/// When a process started, and whether it has a terminal. Nil if there is no such process.
func facts(_ pid: pid_t) -> (started: String, terminal: Bool)? {
  var name = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
  var info = kinfo_proc()
  var size = MemoryLayout<kinfo_proc>.stride
  guard sysctl(&name, 4, &info, &size, nil, 0) == 0, size > 0 else { return nil }
  let time = info.kp_proc.p_un.__p_starttime
  return ("\(time.tv_sec).\(time.tv_usec)", info.kp_eproc.e_tdev != -1)
}

/// Nil if macOS does not say.
func isLocked() -> Bool? {
  let root = IORegistryGetRootEntry(kIOMainPortDefault)
  defer { IOObjectRelease(root) }
  return IORegistryEntryCreateCFProperty(root, "IOConsoleLocked" as CFString, nil, 0)?
    .takeRetainedValue() as? Bool
}

/// Users who are logged in at the Mac itself. Nil if macOS does not say.
func consoleUsers() -> [UInt32]? {
  let root = IORegistryGetRootEntry(kIOMainPortDefault)
  defer { IOObjectRelease(root) }
  let users =
    IORegistryEntryCreateCFProperty(root, "IOConsoleUsers" as CFString, nil, 0)?
    .takeRetainedValue() as? [[String: Any]]
  return users?.filter { $0["kCGSSessionOnConsoleKey"] as? Bool == true }
    .compactMap { ($0["kCGSSessionUserIDKey"] as? NSNumber)?.uint32Value }
}

/// Seconds this Mac has slept since it started.
func asleep() -> Double {
  // The clock that stops during sleep comes first. Otherwise it can be ahead on a Mac that never slept.
  let awake = clock_gettime_nsec_np(CLOCK_UPTIME_RAW)
  let total = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)
  return total > awake ? Double(total - awake) / 1e9 : 0
}

final class Server: NSObject, Look, NSXPCListenerDelegate {
  func caller(reply: @escaping (String) -> Void) {
    let pid = NSXPCConnection.current()?.processIdentifier ?? 0
    let leader = getsid(pid)
    guard leader > 0, let first = facts(leader), let own = facts(pid) else { return reply("unknown") }
    reply("\(leader) \(first.started) \(own.terminal ? "terminal" : "none")")
  }
  func isOpen(leader: Int32, started: String, reply: @escaping (Bool) -> Void) {
    reply(facts(leader)?.started == started)
  }
  func state(reply: @escaping (String) -> Void) {
    let locked = isLocked().map { $0 ? "locked" : "unlocked" } ?? "unknown"
    let users = consoleUsers().map { $0.map(String.init).joined(separator: ",") } ?? "unknown"
    reply("account=\(geteuid()) screen=\(locked) users=\(users) slept=\(Int(asleep()))")
  }
  func listener(_ listener: NSXPCListener, shouldAcceptNewConnection new: NSXPCConnection) -> Bool {
    new.exportedInterface = NSXPCInterface(with: Look.self)
    new.exportedObject = self
    new.resume()
    return true
  }
}

func ask(_ name: String, _ question: (Look, @escaping (String) -> Void) -> Void) -> String {
  let connection = NSXPCConnection(machServiceName: name)
  connection.remoteObjectInterface = NSXPCInterface(with: Look.self)
  connection.resume()
  let done = DispatchSemaphore(value: 0)
  var answer = "no answer"
  let look = connection.remoteObjectProxyWithErrorHandler { _ in done.signal() } as! Look
  question(look) {
    answer = $0
    done.signal()
  }
  _ = done.wait(timeout: .now() + 8)
  return answer
}

/// A key like the one that opens the vault. It needs no fingerprint.
func createKey(_ file: String) throws {
  guard SecureEnclave.isAvailable else {
    print("no Secure Enclave")
    exit(4)
  }
  let key = try SecureEnclave.P256.KeyAgreement.PrivateKey()
  try key.dataRepresentation.write(to: URL(fileURLWithPath: file))
}

func useKey(_ file: String) -> String {
  do {
    let handle = try Data(contentsOf: URL(fileURLWithPath: file))
    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: handle)
    _ = try key.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PrivateKey().publicKey)
    return "works"
  } catch { return "fails" }
}

/// Pretends to be the passphrase window. Says which input it saw and what it accepted.
final class Window: NSObject, NSApplicationDelegate, NSWindowDelegate {
  private let field = NSSecureTextField(frame: NSRect(x: 20, y: 20, width: 360, height: 24))
  private var window: NSWindow!
  private let seconds: TimeInterval
  private let message: String
  private var blocked = 0
  private var accepted = 0
  private var known = ""

  init(seconds: TimeInterval, typing: Bool) {
    self.seconds = seconds
    message =
      typing
      ? "Type abc and press Return. This is a test, so never type a real passphrase."
      : "Do not type here. This window closes by itself after a few seconds."
  }

  func applicationDidFinishLaunching(_ note: Notification) {
    window = NSWindow(
      contentRect: NSRect(x: 0, y: 0, width: 400, height: 110), styleMask: [.titled, .closable],
      backing: .buffered, defer: false)
    window.title = "Test window for secret"
    let text = NSTextField(wrappingLabelWithString: message)
    text.frame = NSRect(x: 20, y: 55, width: 360, height: 40)
    window.contentView?.addSubview(text)
    window.contentView?.addSubview(field)
    window.delegate = self
    window.center()
    window.makeKeyAndOrderFront(nil)
    window.makeFirstResponder(field)
    NSApp.activate(ignoringOtherApps: true)
    NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [self] event in
      // Zero for the keyboard. Otherwise the process that made the event.
      guard event.cgEvent?.getIntegerValueField(.eventSourceUnixProcessID) == 0 else {
        blocked += 1
        return nil
      }
      if field.stringValue != known { return finish("changed") }
      if event.keyCode == 36 { return finish("typed") }
      accepted += 1
      // Handled here, so the text is known before anything else can change it.
      window.sendEvent(event)
      known = field.stringValue
      return nil
    }
    DispatchQueue.main.asyncAfter(deadline: .now() + seconds) { [self] in
      _ = finish(field.stringValue == known ? "time" : "changed")
    }
    print("ready")
    fflush(stdout)
  }
  func windowWillClose(_ note: Notification) { _ = finish("closed") }

  private func finish(_ why: String) -> NSEvent? {
    // Only what this test asks for is ever printed.
    print("end=\(why) blocked=\(blocked) accepted=\(accepted) right=\(known == "abc" ? "yes" : "no")")
    exit(0)
  }
}

/// Tries to put text into another program's window, first as key presses and then directly.
func intrude(_ pid: pid_t) {
  let source = CGEventSource(stateID: .hidSystemState)
  for down in [true, false, true, false] {
    let event = CGEvent(keyboardEventSource: source, virtualKey: 7, keyDown: down)
    // Only to the test window, never to whatever is in front.
    event?.postToPid(pid)
    usleep(50_000)
  }
  let program = AXUIElementCreateApplication(pid)
  var field: CFTypeRef?
  let found = AXUIElementCopyAttributeValue(program, kAXFocusedUIElementAttribute as CFString, &field)
  var direct = "not allowed"
  if found == .success, let field {
    let status = AXUIElementSetAttributeValue(
      field as! AXUIElement, kAXValueAttribute as CFString, "intruder" as CFString)
    direct = status == .success ? "set" : "refused"
  }
  print("allowed=\(AXIsProcessTrusted() ? "yes" : "no") direct=\(direct)")
}

let args = CommandLine.arguments
switch args.count > 1 ? args[1] : "" {
case "serve" where args.count == 3:
  let server = Server()
  let listener = NSXPCListener(machServiceName: args[2])
  listener.delegate = server
  listener.resume()
  withExtendedLifetime(server) { RunLoop.main.run() }
case "caller" where args.count == 3: print(ask(args[2]) { $0.caller(reply: $1) })
case "open" where args.count == 5:
  print(
    ask(args[2]) { look, reply in
      look.isOpen(leader: Int32(args[3]) ?? 0, started: args[4]) { reply($0 ? "yes" : "no") }
    })
case "state" where args.count == 3: print(ask(args[2]) { $0.state(reply: $1) })
case "create-key" where args.count == 3: try createKey(args[2])
case "use-key" where args.count == 3: print(useKey(args[2]))
case "watch" where args.count == 5:
  // Runs as a background job. Each line says what the service and the chip do at that moment.
  let log = URL(fileURLWithPath: args[4])
  for _ in 0..<3600 {
    let line = ask(args[2]) { $0.state(reply: $1) } + " key=" + useKey(args[3]) + "\n"
    let old = (try? String(contentsOf: log, encoding: .utf8)) ?? ""
    try (old + line).write(to: log, atomically: true, encoding: .utf8)
    usleep(500_000)
  }
case "window" where args.count == 4:
  let app = NSApplication.shared
  app.setActivationPolicy(.accessory)
  let window = Window(seconds: Double(args[2]) ?? 60, typing: args[3] == "type")
  app.delegate = window
  withExtendedLifetime(window) { app.run() }
case "intrude" where args.count == 3: intrude(pid_t(args[2]) ?? 0)
default:
  print("Run this through vault-platform.sh")
  exit(2)
}
