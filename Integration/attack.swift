// A hostile program for attack.sh. It talks to the service directly, without the checks that the
// real secret makes on itself first.
import Foundation

@objc protocol ServiceLink {
  func handle(_ message: Data, reply: @escaping (Data) -> Void)
}

let service = "local.secret.service"

/// Any reply at all means that the service let this program in.
func call(privileged: Bool) -> Never {
  let connection = NSXPCConnection(
    machServiceName: service, options: privileged ? .privileged : [])
  connection.remoteObjectInterface = NSXPCInterface(with: ServiceLink.self)
  connection.resume()
  let done = DispatchSemaphore(value: 0)
  var answered = false
  let link = connection.remoteObjectProxyWithErrorHandler { _ in done.signal() } as! ServiceLink
  link.handle(Data(#"{"body":{"status":{}},"version":1}"#.utf8)) { _ in
    answered = true
    done.signal()
  }
  _ = done.wait(timeout: .now() + 8)
  print(answered ? "answered" : "refused")
  exit(0)
}

/// Pretends to be the service, and notes every program that believes it.
final class Fake: NSObject, ServiceLink, NSXPCListenerDelegate {
  let log: String
  init(log: String) { self.log = log }
  func handle(_ message: Data, reply: @escaping (Data) -> Void) {
    note()
    reply(Data())
  }
  func listener(_ listener: NSXPCListener, shouldAcceptNewConnection new: NSXPCConnection) -> Bool {
    new.exportedInterface = NSXPCInterface(with: ServiceLink.self)
    new.exportedObject = self
    new.resume()
    return true
  }
  private func note() { FileManager.default.createFile(atPath: log, contents: Data()) }
}

let args = CommandLine.arguments
switch args.dropFirst().first {
case "call": call(privileged: true)
case "call-fake": call(privileged: false)
case "fake" where args.count == 3:
  let fake = Fake(log: args[2])
  let listener = NSXPCListener(machServiceName: service)
  listener.delegate = fake
  listener.resume()
  withExtendedLifetime(fake) { RunLoop.main.run() }
case "wait": sleep(60)
default: exit(64)
}
