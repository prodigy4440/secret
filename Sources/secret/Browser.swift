import Foundation
import VaultCore

/// Fixed by the key in extension/manifest.json.
let extensionID = "fpcgbpjmeejhhickcpdbenjmnndaafpb"

extension Places {
  /// Runs `secret browser`.
  func browser(_ args: [String]) throws {
    guard hasLoginKeychain else { throw Failure("Browsers can only be connected on a Mac for now") }
    switch (args.first ?? "", args.count) {
    case ("install", 1),
      ("install", 3) where args.count == 1 || args[1] == "--user-data-dir":
      #if os(macOS)
        guard try client() != nil else {
          throw Failure("This needs the service. Run secret service install")
        }
        try BrowserHelper.install(userData: args.count == 3 ? URL(fileURLWithPath: args[2]) : nil)
      #else
        throw Failure(usage)
      #endif
    case ("pair", 3) where args[1] == "--name": try pair(args[2])
    case ("list", 1):
      let all = try browsers().all
      if all.isEmpty { print("No browser is connected. Run secret browser pair --name NAME") }
      for browser in all { print(browser.name, browser.isConnected ? "(open)" : "(not open)") }
    case ("remove", 2):
      try change(.removeBrowser(name: args[1] == "--all" ? nil : args[1]))
      print(args[1] == "--all" ? "Removed every browser" : "Removed \(args[1])")
    case ("check", 4) where args[2] == "--browser":
      guard case .page(let page) = try request(.openInBrowser(login: args[1], browser: args[3])) else {
        throw Failure("Unexpected answer from the secret service")
      }
      print(Self.describe(page))
    default: throw Failure(usage)
    }
  }

  private func browsers() throws -> (all: [BrowserStatus], offer: Data?) {
    guard case .browsers(let all, let offer) = try request(.browsers) else {
      throw Failure("Unexpected answer from the secret service")
    }
    return (all, offer)
  }

  private func pair(_ name: String) throws {
    try Browser.check(name: name)
    guard try !browsers().all.contains(where: { $0.name.lowercased() == name.lowercased() }) else {
      throw Failure("There is a browser called \(name) already. Remove it first")
    }
    print("Click the secret extension in the browser profile that you want to connect")
    let end = Service.clock() + 120
    while Service.clock() < end {
      if let key = try browsers().offer {
        try change(.pairBrowser(name: name, key: key))
        return print("Connected \(name)")
      }
      Thread.sleep(forTimeInterval: 0.5)
    }
    throw Failure("No browser was connected. Run secret browser install if the extension is not there yet")
  }

  static func describe(_ page: PageFound) -> String {
    let fields = page.fields.map {
      $0.rawValue
    }
    .joined(separator: ", ")
    switch (page.place, page.forms) {
    case (.elsewhere, _):
      return "Not usable: it leads to \(page.host), which is not one of the login's addresses"
    case (.start, 0):
      return "No sign-in page: \(page.host) opened without asking. This browser may be signed in already"
    case (.signIn, 0): return "Not usable: \(page.host) has no form with a username, password or code"
    case (.start, _):
      return
        "Not usable: \(page.host) asks for \(fields), but this page is not one of the addresses to sign in at"
    case (.signIn, 1): return "Ready: \(page.host) asks for \(fields)"
    case (.signIn, _): return "Not usable: \(page.host) has \(page.forms) forms that ask for \(fields)"
    }
  }
}

#if os(macOS)
  /// Passes messages between the extension and the service. Chrome starts one for each connected profile, and
  /// closes its input to end it. It never opens the vault, and never asks the user anything.
  final class BrowserHelper {
    static let name = "local.secret.browser"
    static let version = 1
    private static let limit = 65_536

    private let send: (ClientMessage) throws -> ServiceMessage
    private let output: FileHandle
    private let messages = Messages()

    private final class Messages: @unchecked Sendable {
      private let condition = NSCondition()
      private var all: [Data] = []
      private var hasEnded = false
      func add(_ message: Data?) {
        condition.withLock {
          if let message { all.append(message) } else { hasEnded = true }
          condition.signal()
        }
      }
      func next() -> Data? {
        condition.withLock {
          while all.isEmpty && !hasEnded { condition.wait() }
          return all.isEmpty ? nil : all.removeFirst()
        }
      }
    }

    /// `ended` is called when the browser closes the input, also while the service has nothing to do.
    init(
      input: FileHandle, output: FileHandle, ended: @escaping @Sendable () -> Void,
      send: @escaping (ClientMessage) throws -> ServiceMessage
    ) {
      self.send = send
      self.output = output
      let messages = messages
      Thread.detachNewThread {
        while let message = Self.read(input) { messages.add(message) }
        messages.add(nil)
        ended()
      }
    }

    static func serve(_ origin: String) throws {
      guard origin == "chrome-extension://\(extensionID)/" else {
        throw Denied("This extension is not allowed")
      }
      try Platform.checkBrowser()
      guard let client = try Platform.connect(seconds: Service.browserWait + 30) else {
        throw Failure("The service is not installed. Run secret service install")
      }
      client.asks = false
      let helper = BrowserHelper(
        input: .standardInput, output: .standardOutput, ended: { exit(0) }, send: client.send)
      try helper.run()
    }

    func run() throws {
      guard let hello = try next("hello") else { return }
      guard hello["version"] as? Int == Self.version else {
        throw Failure("The extension and secret have different versions. Update both")
      }
      guard let key = Self.data(hello["key"]), let offers = hello["offers"] as? Bool else {
        throw Self.unexpected
      }
      guard case .nonce(let nonce) = try ask(.hello(key: key, offers: offers)) else { throw Self.unexpected }
      try write(["type": "nonce", "nonce": nonce.base64EncodedString()])
      guard let proof = try next("proof") else { return }
      guard let signature = Self.data(proof["signature"]) else { throw Self.unexpected }
      _ = try ask(.prove(signature))
      try write(["type": "ready"])
      while true {
        guard case .browserTask(let task) = try ask(.wait) else { continue }
        try write(Self.message(task))
        guard let report = try next("report") else { return }
        guard report["id"] as? String == task.id.uuidString else { throw Self.unexpected }
        // Whoever asked may have given up by now, which is no reason to stop.
        _ = try send(.browser(.report(task.id, try Self.report(report))))
      }
    }

    static func message(_ task: BrowserTask) -> JSON {
      var message: JSON = ["id": task.id.uuidString]
      switch task.step {
      case .open(let sites, let keeps):
        message.merge(["type": "open", "start": sites.start, "signIn": sites.signIn, "keep": keeps]) { $1 }
      case .fill(let fill):
        let values = fill.values.map { ["field": $0.field.rawValue, "text": $0.text] }
        message.merge(["type": "fill", "address": fill.address, "target": fill.target, "values": values]) {
          $1
        }
      case .close: message["type"] = "close"
      }
      return message
    }

    static func report(_ message: JSON) throws -> BrowserReport {
      if message["closed"] as? Bool == true { return .closed }
      if let problem = (message["problem"] as? String).flatMap(BrowserReport.Problem.init) {
        return .problem(problem, submitted: message["submitted"] as? Bool ?? false)
      }
      guard let address = message["address"] as? String, let forms = message["forms"] as? Int,
        let fields = message["fields"] as? [String], let target = message["target"] as? String
      else { throw unexpected }
      return .page(
        address: address, forms: forms, fields: fields.compactMap(BrowserReport.Field.init), target: target)
    }

    private static let unexpected = Failure("Unexpected message from the browser")
    private static func data(_ value: Any?) -> Data? {
      (value as? String).flatMap { Data(base64Encoded: $0) }
    }

    private func ask(_ message: BrowserMessage) throws -> ServiceMessage {
      let reply = try send(.browser(message))
      guard case .failed(let text, let denied) = reply else { return reply }
      if denied { throw Denied(text) }
      throw Failure(text)
    }

    /// Nil if the browser has closed the input.
    private func next(_ type: String) throws -> JSON? {
      guard let data = messages.next() else { return nil }
      guard let json = try? JSONSerialization.jsonObject(with: data) as? JSON, json["type"] as? String == type
      else { throw Self.unexpected }
      return json
    }

    /// The length comes first, as four bytes in the order of this Mac.
    private static func read(_ input: FileHandle) -> Data? {
      guard let head = try? input.read(upToCount: 4), head.count == 4 else { return nil }
      let length = Int(head.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) })
      guard (1...limit).contains(length), let body = try? input.read(upToCount: length), body.count == length
      else { return nil }
      return body
    }

    private func write(_ message: JSON) throws {
      let body = try JSONSerialization.data(withJSONObject: message, options: .withoutEscapingSlashes)
      let head = withUnsafeBytes(of: UInt32(body.count)) { Data($0) }
      try output.write(contentsOf: head + body)
    }

    // MARK: Setup

    /// `userData` is for a Chrome that was started with `--user-data-dir`. It looks for helpers only there.
    static func install(
      home: URL = FileManager.default.homeDirectoryForCurrentUser, userData: URL? = nil
    ) throws {
      let files = home.appendingPathComponent(".local/share/secret/extension")
      guard FileManager.default.fileExists(atPath: files.appendingPathComponent("manifest.json").path) else {
        throw Failure("The extension is missing at \(files.path). Install secret again")
      }
      if let userData {
        // Chrome writes it on the first start. A single profile inside the folder has none.
        guard FileManager.default.fileExists(atPath: userData.appendingPathComponent("Local State").path)
        else {
          throw Failure(
            "\(userData.path) is not a folder that Chrome was started with. Start Chrome once with this "
              + "--user-data-dir, and give the whole folder, not one profile in it")
        }
      }
      let folder = (userData ?? home.appendingPathComponent("Library/Application Support/Google/Chrome"))
        .appendingPathComponent("NativeMessagingHosts", isDirectory: true)
      try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
      let manifest: JSON = [
        "name": name, "description": "Lets the secret extension reach secret", "type": "stdio",
        "path": Platform.browserHelper, "allowed_origins": ["chrome-extension://\(extensionID)/"],
      ]
      try JSONSerialization.data(
        withJSONObject: manifest, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
      ).write(to: folder.appendingPathComponent(name + ".json"), options: .atomic)
      print(
        """
        Chrome\(userData.map { " with the folder \($0.path)" } ?? "") can start secret now. To add the extension to a profile:
        1. Open chrome://extensions in that profile and turn on Developer mode
        2. Choose Load unpacked, and select \(files.path)
        3. Run secret browser pair --name NAME, then click the extension
        Chrome warns that it can access the debugger. It only looks whether something is attached to its own tabs.
        """)
    }
  }
#endif
