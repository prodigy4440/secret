// Replaces Sources/VaultMac/Platform.swift in the CI build, which has no Touch ID.
import CryptoKit
import Foundation
import Security
import VaultCore

package enum Platform {
  package static let marker = "secret-fixture-software-keys"
  package static func check() throws {}
  /// The pretend user types this file's content into the passphrase window, if there is one.
  fileprivate static var typed: Data? {
    setting["FIXTURE_PASSPHRASE"].map { Data($0.utf8) }
      ?? FileManager.default.contents(atPath: "/private/tmp/\(marker)-passphrase")
  }
  package static var hasChip: Bool {
    setting["FIXTURE_NO_CHIP"] == nil && access("/private/tmp/\(marker)-no-chip", F_OK) != 0
  }
  package static var hasTouchID: Bool {
    hasChip && setting["FIXTURE_NO_TOUCH"] == nil
      && access("/private/tmp/\(marker)-no-touch-id", F_OK) != 0
  }

  private static let setting = ProcessInfo.processInfo.environment
  private static var hosts: [ServiceHost] = []

  /// A pretend website, controlled by files that the test and the service can both reach.
  package static let browserHelper = CommandLine.arguments[0]
  /// Tests start the helper themselves.
  package static func checkBrowser() throws {}

  package static let web: Web = {
    let folder =
      setting["FIXTURE_SERVICE"].map {
        URL(fileURLWithPath: $0).deletingLastPathComponent().appendingPathComponent("web")
      } ?? URL(fileURLWithPath: "/private/tmp/\(marker)-web")
    func file(_ name: String) -> String? {
      try? String(contentsOf: folder.appendingPathComponent(name), encoding: .utf8)
    }
    func log(_ line: String) async throws {
      let fd = open(folder.appendingPathComponent("sent").path, O_WRONLY | O_APPEND | O_CREAT, 0o666)
      guard fd >= 0 else { throw Failure("No pretend website") }
      _ = (line + "\n").withCString { write(fd, $0, strlen($0)) }
      close(fd)
      if let seconds = file("seconds").flatMap(Double.init) {
        try await Task.sleep(nanoseconds: UInt64(seconds * 1e9))
      }
    }
    let json: [String: Any] = ["status": "ok", "plan": ["name": "pro"], "email": "private-field"]
    var web = Web()
    web.fetch = { url, token, _ in
      try await log("GET \(url) \(token)")
      if file("outcome") == "rejected" { throw Failure("Request rejected") }
      return Broker.Reply(status: 200, json: json)
    }
    web.send = { url, method, body, token in
      // CI uses one real address, to check that the service's account can reach the internet.
      if url.host == "api.github.com" {
        return try await Sender().send(url, method: method, body: body, token: token)
      }
      try await log("\(method) \(url) \(token) \(String(decoding: body ?? Data(), as: UTF8.self))")
      switch file("outcome") {
      case "rejected": return .rejected(status: 409)
      case "not_sent": return .notSent
      case "unknown": return .unknown(status: nil)
      default: return .succeeded(status: 200, reply: .json(json))
      }
    }
    return web
  }()

  /// isolated.py runs the service inside this program. Otherwise uses the installed one.
  package static func connect(seconds: TimeInterval) throws -> ServiceClient? {
    guard let path = setting["FIXTURE_SERVICE"] else {
      return Installer.exists(Installer.record) ? try ServiceClient.installed(seconds: seconds) : nil
    }
    if path == "none" { return nil }
    if path == "hang" {
      // Nothing ever answers, as with a service that is stuck.
      let silent = NSXPCListener.anonymous()
      let client = ServiceClient(
        connection: NSXPCConnection(listenerEndpoint: silent.endpoint), requirement: nil)
      client.seconds = seconds
      return client
    }
    if path == "broken" { throw Failure("Simulated service problem") }
    let vault = try Vault(root: URL(fileURLWithPath: path), sealing: sealing)
    let service = Service(vault: vault)
    if !vault.isEnrolled(uid: getuid()) {
      if hasChip {
        try vault.enroll(EnclaveKeys.create(touchID: hasTouchID || typed == nil), uid: getuid())
        if !hasTouchID, let typed { try setPassphrase(typed, service) }
      } else {
        try create(in: service)
      }
    }
    let new = ServiceHost(service: service, listener: .anonymous(), requirement: nil)
    new.start()
    hosts.append(new)
    let client = ServiceClient(
      connection: NSXPCConnection(listenerEndpoint: new.listener.endpoint), requirement: nil)
    client.asks = seconds >= 30
    return client
  }

  /// What setup does without a chip: the user proposes a vault, and the administrator confirms it.
  private static func create(in service: Service) throws {
    func send(_ message: ClientMessage, _ uid: UserID) throws -> ServiceMessage {
      try Wire.decode(
        ServiceMessage.self,
        from: service.handle(Wire.encode(message), from: Peer(uid: uid, connection: UUID())))
    }
    guard case .proposed(let code) = try send(.request(.propose(.create(PassphraseWindow.new()))), getuid()),
      try send(.confirm(uid: getuid(), code: code), 0) == .done
    else { throw Failure("The pretend vault was not created") }
  }

  /// What `service enroll --passphrase` does in two halves.
  private static func setPassphrase(_ passphrase: Data, _ service: Service) throws {
    let user = Peer(uid: getuid(), connection: UUID())
    func send(_ message: ClientMessage, from peer: Peer) throws -> ServiceMessage {
      try Wire.decode(ServiceMessage.self, from: service.handle(Wire.encode(message), from: peer))
    }
    let change = ClientMessage.request(.propose(.passphrase(passphrase)))
    var reply = try send(change, from: user)
    if case .locked(let locks) = reply {
      let keys = try locks.map { try EnclaveKeys.unlock($0.lock, handle: $0.unlockingHandle, for: .index) }
      _ = try send(.open(keys: keys), from: user)
      reply = try send(change, from: user)
    }
    guard case .proposed(let code) = reply,
      try send(.confirm(uid: getuid(), code: code), from: Peer(uid: 0, connection: UUID())) == .done
    else { throw Failure("The pretend passphrase was not set: \(reply)") }
  }

  /// Shows what the user would see.
  fileprivate static func prompt(_ text: String, _ cancellation: Cancellation?) throws {
    FileHandle.standardError.write(Data("Service prompt: \(text)\n".utf8))
    let closed = DispatchSemaphore(value: 0)
    cancellation?.onCancel { closed.signal() }
    let delay = setting["FIXTURE_PROMPT_SECONDS"].flatMap(Double.init) ?? 0
    if closed.wait(timeout: .now() + delay) == .success {
      FileHandle.standardError.write(Data("Prompt closed\n".utf8))
      throw Denied("Authentication failed")
    }
    // "1", or a part of the prompts to refuse.
    if let part = setting["FIXTURE_SERVICE_DENY"], part == "1" || text.contains(part) {
      throw Denied("Authentication failed")
    }
    if setting["FIXTURE_SERVICE_DIES"] != nil { hosts.forEach { $0.stop() } }
  }

  /// A test must not depend on whether somebody is using this Mac. Terminals are the real ones.
  package static let computer: any Computer = TestComputer()
  private struct TestComputer: Computer {
    private let real = MacComputer()
    func terminal(of process: Int32) -> Terminal? { real.terminal(of: process) }
    func isPresent(_ uid: UserID) -> Bool? { access("/private/tmp/\(marker)-away", F_OK) != 0 }
    func secondsAsleep() -> Double { 0 }
    var hasChip: Bool { Platform.hasChip }
    var usesTouchID: Bool { real.usesTouchID }
  }

  /// Tests can keep the files of v0.7.0, as releases do for now. launchd passes no settings to the
  /// service, so service.sh uses a file.
  package static let sealing =
    setting["FIXTURE_PLAIN"] == nil && access("/private/tmp/\(marker)-plain", F_OK) != 0

  /// service.sh names a stage, and whether to fail, stop dead or wait there.
  static func reached(_ stage: Installer.Stage) throws {
    let plan = try? String(contentsOfFile: "/private/tmp/\(marker)-stage", encoding: .utf8)
    if plan == "fail \(stage.rawValue)" { throw Failure("Stopped at \(stage.rawValue)") }
    if plan == "kill \(stage.rawValue)" { kill(getpid(), SIGKILL) }
    if plan == "wait \(stage.rawValue)" { sleep(6) }
  }
}

package enum PassphraseWindow {
  static func ask(_ text: String, note: String?, seconds: TimeInterval) throws -> Data {
    FileHandle.standardError.write(Data("Passphrase window: \(text)\n".utf8))
    // Nobody types the same wrong passphrase twice into one window.
    guard note == nil, let typed = Platform.typed else { throw Denied("Authentication failed") }
    return typed
  }
  package static func new(hasChip: Bool = true) throws -> Data {
    guard let typed = Platform.typed else { throw Denied("Nothing was typed") }
    return typed
  }
}

package enum EnclaveKeys {
  package static func create(touchID: Bool = true) throws -> UserKeys {
    let signing = touchID ? try createSigning() : (key: Data(), handle: Data())
    let unlocking = P256.KeyAgreement.PrivateKey()
    return UserKeys(
      signing: signing.key, signingHandle: signing.handle,
      unlocking: unlocking.publicKey.x963Representation, unlockingHandle: unlocking.rawRepresentation)
  }
  package static func createSigning() throws -> (key: Data, handle: Data) {
    let key = P256.Signing.PrivateKey()
    return (key.publicKey.x963Representation, key.rawRepresentation)
  }
  package static func prove(
    _ challenge: Challenge, request: Data, uid: uid_t, seconds: TimeInterval = 60,
    cancellation: Cancellation? = nil
  ) throws -> Proof {
    guard access("/private/tmp/\(Platform.marker)-cancel", F_OK) != 0 else {
      throw Denied("Authentication failed")
    }
    try Platform.prompt(challenge.text + (challenge.note.map { " (\($0))" } ?? ""), cancellation)
    if challenge.takesPassphrase, let typed = Platform.typed {
      // Nobody types the same wrong passphrase twice into one window.
      guard challenge.note == nil else { throw Denied("Authentication failed") }
      return Proof(
        id: challenge.id, passphrase: typed,
        keys: try challenge.locks.map { try unlock($0, handle: challenge.unlockingHandle) })
    }
    let signing = try P256.Signing.PrivateKey(rawRepresentation: challenge.signingHandle)
    let statement = try Approval.statement(challenge, request: request, uid: uid)
    return Proof(
      id: challenge.id, signature: try signing.signature(for: statement).rawRepresentation,
      keys: try challenge.locks.map { try unlock($0, handle: challenge.unlockingHandle) })
  }
  package static func unlock(_ lock: Data, handle: Data, for purpose: Lock.Purpose = .entry) throws
    -> Data
  {
    // As if this Mac could not open what it has just saved.
    if purpose == .entry, ProcessInfo.processInfo.environment["FIXTURE_WRONG_KEY"] != nil {
      return Data(count: 32)
    }
    if handle.isEmpty { return Data() }
    let key = try P256.KeyAgreement.PrivateKey(rawRepresentation: handle)
    return try Lock.key(key.publicKey, lock: lock, for: purpose) {
      try key.sharedSecretFromKeyAgreement(with: $0)
    }
  }
}
