// Small test program for platform.sh. Uses no Keychain entries and no part of secret.
import CryptoKit
import Foundation
import LocalAuthentication
import Security

// platform.sh changes one byte of this text to make an altered copy.
let marker = "platform-check-original-program"

@objc protocol Probe { func ping(reply: @escaping (String) -> Void) }

final class Server: NSObject, Probe, NSXPCListenerDelegate {
  func ping(reply: @escaping (String) -> Void) {
    reply("uid \(NSXPCConnection.current()?.effectiveUserIdentifier ?? 0)")
  }
  func listener(_ listener: NSXPCListener, shouldAcceptNewConnection new: NSXPCConnection) -> Bool {
    new.exportedInterface = NSXPCInterface(with: Probe.self)
    new.exportedObject = self
    new.resume()
    return true
  }
}

func serve(_ name: String, allowing requirement: String) -> Never {
  let server = Server()
  let listener = NSXPCListener(machServiceName: name)
  listener.setConnectionCodeSigningRequirement(requirement)
  listener.delegate = server
  listener.resume()
  withExtendedLifetime(server) { RunLoop.main.run() }
  exit(1)
}

func call(_ name: String, expecting requirement: String) -> Never {
  print(marker)
  let connection = NSXPCConnection(machServiceName: name)
  connection.remoteObjectInterface = NSXPCInterface(with: Probe.self)
  connection.setCodeSigningRequirement(requirement)
  connection.resume()
  let done = DispatchSemaphore(value: 0)
  var answer = "no answer"
  let probe =
    connection.remoteObjectProxyWithErrorHandler { error in
      answer = "refused \((error as NSError).code)"
      done.signal()
    } as! Probe
  probe.ping {
    answer = "accepted \($0)"
    done.signal()
  }
  _ = done.wait(timeout: .now() + 8)
  print(answer)
  exit(answer.hasPrefix("accepted") ? 0 : 3)
}

struct Handles: Codable {
  let signing: Data, unlocking: Data
}

func createKeys(_ file: String) throws {
  guard SecureEnclave.isAvailable else {
    print("no Secure Enclave")
    exit(4)
  }
  let context = LAContext()
  guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else {
    print("no Touch ID")
    exit(4)
  }
  let fingerprint = SecAccessControlCreateWithFlags(
    nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], nil)!
  let handles = Handles(
    signing: try SecureEnclave.P256.Signing.PrivateKey(accessControl: fingerprint).dataRepresentation,
    unlocking: try SecureEnclave.P256.KeyAgreement.PrivateKey().dataRepresentation)
  try JSONEncoder().encode(handles).write(to: URL(fileURLWithPath: file), options: .atomic)
  print("created")
}

/// Signs, then unlocks with the second key. Separate process from createKeys, as in real use.
func useKeys(_ file: String, prompt: String?) throws {
  let handles = try JSONDecoder().decode(
    Handles.self, from: Data(contentsOf: URL(fileURLWithPath: file)))
  let unlocking = try SecureEnclave.P256.KeyAgreement.PrivateKey(
    dataRepresentation: handles.unlocking)
  func unlock() throws {
    let other = P256.KeyAgreement.PrivateKey()
    let ours = try unlocking.sharedSecretFromKeyAgreement(with: other.publicKey)
    guard try other.sharedSecretFromKeyAgreement(with: unlocking.publicKey) == ours else {
      throw CocoaError(.coderInvalidValue)
    }
  }
  let context = LAContext()
  context.localizedFallbackTitle = ""
  if let prompt { context.localizedReason = prompt } else { context.interactionNotAllowed = true }
  let signing = try SecureEnclave.P256.Signing.PrivateKey(
    dataRepresentation: handles.signing, authenticationContext: context)
  let message = Data(UUID().uuidString.utf8)
  let signature: P256.Signing.ECDSASignature
  do { signature = try signing.signature(for: message) } catch {
    try unlock()
    print("not signed, unlock works without a prompt")
    exit(5)
  }
  guard signing.publicKey.isValidSignature(signature, for: message) else { exit(1) }
  let start = Date()
  try unlock()
  print("signed, then unlocked in \(Int(Date().timeIntervalSince(start) * 1000)) ms")
}

let args = CommandLine.arguments
switch args.dropFirst().first {
case "serve" where args.count == 4: serve(args[2], allowing: args[3])
case "call" where args.count == 4: call(args[2], expecting: args[3])
case "create-keys" where args.count == 3: try createKeys(args[2])
case "use-keys" where args.count == 3: try useKeys(args[2], prompt: nil)
case "use-keys" where args.count == 4: try useKeys(args[2], prompt: args[3])
case "wait": sleep(60)
default: exit(64)
}
