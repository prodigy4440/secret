// Compiled only by integration.sh instead of Store.swift. No Keychain calls.
import Foundation
import Security
import VaultCore

package struct Store {
  package let native: Bool
  package let audit = Audit()
  package init(native: Bool = false) { self.native = native }
  package func agent(_ pid: pid_t) throws -> Client {
    Self.setting["FIXTURE_AGENT"].flatMap { Client(rawValue: $0) } ?? .codex
  }
  package func checkEndpoint(_ url: URL, name: String) async throws {
    guard name == "fixture/broker", url.absoluteString == "https://example.invalid" else {
      throw Denied("Bad target")
    }
  }
  package func review(_ text: String) throws {
    if FileManager.default.fileExists(atPath: "fixture-review-refused") { throw Denied("Refused") }
    FileHandle.standardError.write(Data("Fixture review requested\n\(text)\n".utf8))
    // Closing the real window stops the main run loop. The command must still finish.
    DispatchQueue.main.sync { CFRunLoopStop(CFRunLoopGetMain()) }
    Thread.sleep(
      forTimeInterval: Self.setting["FIXTURE_REVIEW_SECONDS"].flatMap(Double.init) ?? 0.3)
  }
  /// Pretend service response. Only approved fields may reach the agent.
  package func fetchEndpoint(_ url: URL, name: String) async throws -> Broker.Reply {
    try await checkEndpoint(url, name: name)
    return Broker.Reply(
      status: 200, json: ["status": "ok", "plan": ["name": "pro"], "email": "private-field"])
  }
  /// Records what would be sent, then returns the outcome the test asked for.
  package func sendAction(
    _ url: URL, method: String, body: Data?, name: String, begin: () throws -> Void
  ) async throws -> Outcome {
    guard name == "fixture/broker" else { throw Denied("Bad target") }
    // Stands in for a slow Keychain read after the user approved.
    if let delay = ProcessInfo.processInfo.environment["FIXTURE_READ_SECONDS"].flatMap(Double.init) {
      FileHandle.standardError.write(Data("Reading credential\n".utf8))
      try await Task.sleep(nanoseconds: UInt64(delay * 1e9))
    }
    try begin()
    let line = "\(method) \(url) \(String(decoding: body ?? Data(), as: UTF8.self))\n"
    let old = (try? String(contentsOfFile: "fixture-sent", encoding: .utf8)) ?? ""
    try (old + line).write(toFile: "fixture-sent", atomically: true, encoding: .utf8)
    if let delay = ProcessInfo.processInfo.environment["FIXTURE_SEND_SECONDS"].flatMap(Double.init) {
      try await Task.sleep(nanoseconds: UInt64(delay * 1e9))
    }
    switch try? String(contentsOfFile: "fixture-outcome", encoding: .utf8) {
    case "rejected": return .rejected(status: 409)
    case "not_sent": return .notSent
    case "unknown": return .unknown(status: nil)
    case "empty": return .succeeded(status: 204, reply: .empty)
    case "withheld": return .succeeded(status: 200, reply: .withheld)
    default:
      let json: [String: Any] = ["status": "ok", "plan": ["name": "pro"], "email": "private-field"]
      return .succeeded(status: 200, reply: .json(json))
    }
  }
  package func confirm(_ reason: String, seconds: TimeInterval = 60, cancellation: Cancellation? = nil) throws
  {
    guard biometrics else { throw Denied("Biometric authentication unavailable") }
    FileHandle.standardError.write(Data("Prompt: \(reason)\n".utf8))
    if let cancellation, seconds == 30 {
      let closed = DispatchSemaphore(value: 0)
      cancellation.onCancel { closed.signal() }
      let delay = ProcessInfo.processInfo.environment["FIXTURE_PROMPT_SECONDS"].flatMap(Double.init)
      if closed.wait(timeout: .now() + (delay ?? 0)) == .success {
        FileHandle.standardError.write(Data("Prompt closed\n".utf8))
        throw Denied("Cancelled")
      }
      return
    }
    if Self.setting["FIXTURE_DENY"] != nil { throw Denied("Refused") }
    guard
      Self.setting["FIXTURE_STORE"] != nil || reason.hasPrefix("Allow ")
        || reason.hasPrefix("GET https://example.invalid ")
        || reason.hasPrefix("Read status, plan.name, missing from https://example.invalid ")
        || reason.hasPrefix("unprotect fixture/locked ") || reason.hasPrefix("rotate fixture/locked ")
    else {
      throw Denied("Simulated biometric cancellation")
    }
    FileHandle.standardError.write(Data("Fixture confirmation requested\n".utf8))
    let closed = DispatchSemaphore(value: 0)
    cancellation?.onCancel { closed.signal() }
    let delay = Self.setting["FIXTURE_PROMPT_SECONDS"].flatMap(Double.init) ?? 0
    if closed.wait(timeout: .now() + delay) == .success {
      FileHandle.standardError.write(Data("Prompt closed\n".utf8))
      throw Denied("Cancelled")
    }
  }
  /// A store in a JSON file, for backup and restore tests.
  private static let setting = ProcessInfo.processInfo.environment
  private var stored: [String: [String: String]]? {
    get throws {
      guard let path = Self.setting["FIXTURE_STORE"] else { return nil }
      return try JSONDecoder().decode(
        [String: [String: String]].self, from: Data(contentsOf: URL(fileURLWithPath: path)))
    }
  }
  package var biometrics: Bool { Self.setting["FIXTURE_NO_TOUCH"] == nil }
  package func create(_ entry: BackupEntry) throws -> Bool {
    guard var entries = try stored else { throw Failure("Expected a file store") }
    if Self.setting["FIXTURE_FAIL_CREATE"] == entry.name { throw Failure("Simulated failure") }
    if Self.setting["FIXTURE_DENY_CREATE"] == entry.name { throw Denied("Simulated refusal") }
    let appears = Self.setting["FIXTURE_APPEARS"] == entry.name
    guard entries[entry.name] == nil else { return false }
    entries[entry.name] = [
      "value": appears ? "appeared" : entry.value, "description": entry.description,
      "rule": entry.rule,
    ]
    try JSONEncoder().encode(entries).write(
      to: URL(fileURLWithPath: Self.setting["FIXTURE_STORE"]!))
    return !appears
  }
  package func checkBackend() throws { if native { throw Failure("Native unavailable in fixture") } }
  package func names() throws -> [String] {
    if let stored = try stored {
      // The same name in two keychains.
      let twice = Self.setting["FIXTURE_TWICE"].map { [$0] } ?? []
      return (stored.keys + twice).sorted()
    }
    let entries = ["fixture/dev", "fixture/broker"]
    return ProcessInfo.processInfo.environment["FIXTURE_MISSING_DEV"] == "1"
      ? entries.filter { $0 != "fixture/dev" } : entries
  }
  package func attributes(_ name: String) throws -> [String: Any] {
    if let stored = try stored {
      guard let entry = stored[name] else { throw Failure("Unknown fixture") }
      return [
        kSecAttrGeneric as String: Data(entry["rule"]!.utf8),
        kSecAttrComment as String: entry["description"]!,
        kSecAttrModificationDate as String: Date(
          timeIntervalSince1970: entry["modified"] == nil ? 0 : 1),
      ]
    }
    if ["fixture/locked", "fixture/cancel", "fixture/prod/key"].contains(name) {
      return [kSecAttrGeneric as String: Data("touch".utf8)]
    }
    guard try names().contains(name) else { throw Failure("Unknown fixture") }
    if name == "fixture/broker" {
      let rotated = FileManager.default.fileExists(atPath: "fixture-rotated")
      let changed = FileManager.default.fileExists(atPath: "fixture-url-changed")
      let url = changed ? "https://changed.invalid" : "https://example.invalid"
      return [
        kSecAttrGeneric as String: Data(url.utf8),
        kSecAttrModificationDate as String: Date(timeIntervalSince1970: rotated ? 1 : 0),
      ]
    }
    return [:]
  }
  package func read(_ name: String) throws -> String {
    if let stored = try stored {
      if Self.setting["FIXTURE_DENY"] != nil { fatalError("Read before approval") }
      if Self.setting["FIXTURE_FAIL_READ"] == name { throw Denied("Simulated refusal") }
      // Another program changes the store while the backup is reading it.
      var changed = stored
      if Self.setting["FIXTURE_ROTATES"] == name { changed[name]?["modified"] = "yes" }
      if let added = Self.setting["FIXTURE_ADDS"] {
        changed[added] = ["value": "later", "description": "", "rule": ""]
      }
      if changed != stored {
        try JSONEncoder().encode(changed).write(
          to: URL(fileURLWithPath: Self.setting["FIXTURE_STORE"]!))
      }
      return stored[name]?["value"] ?? ""
    }
    guard name == "fixture/dev" else { fatalError("Unauthorized read") }
    return "fixture-value"
  }
  package func save(_ name: String, _ value: String, replace: Bool, description: String? = nil) throws {
    if var entries = try stored {
      guard replace || entries[name] == nil else { throw Failure("Exists") }
      entries[name] = [
        "value": value, "description": description ?? entries[name]?["description"] ?? "",
        "rule": entries[name]?["rule"] ?? "",
      ]
      return try put(entries)
    }
    guard !replace, name == "fixture/new", value.count == 32, description == nil else {
      throw Failure("Expected a new 32-character entry")
    }
  }
  package func delete(_ name: String) throws {
    guard var entries = try stored, entries.removeValue(forKey: name) != nil else { fatalError() }
    try put(entries)
  }
  private func put(_ entries: [String: [String: String]]) throws {
    try JSONEncoder().encode(entries).write(
      to: URL(fileURLWithPath: Self.setting["FIXTURE_STORE"]!))
  }
  package func update(_ name: String, _ changes: [String: Any]) throws {
    if var entries = try stored {
      guard var entry = entries.removeValue(forKey: name) else { throw Failure("Unknown fixture") }
      if let value = changes[kSecValueData as String] as? Data {
        entry["value"] = String(decoding: value, as: UTF8.self)
      }
      if let rule = changes[kSecAttrGeneric as String] as? Data {
        entry["rule"] = String(decoding: rule, as: UTF8.self)
      }
      if let text = changes[kSecAttrComment as String] as? String { entry["description"] = text }
      let new = changes[kSecAttrAccount as String] as? String ?? name
      guard entries[new] == nil else { throw Failure("The specified item already exists in the keychain.") }
      entries[new] = entry
      return try put(entries)
    }
    if name == "fixture/locked", changes.count == 1,
      changes[kSecAttrGeneric as String] as? Data == Data()
    {
      return
    }
    if ["fixture/dev", "fixture/locked"].contains(name), changes.count == 1,
      changes[kSecValueData as String] as? Data == Data("replacement".utf8)
    {
      return
    }
    guard name == "fixture/dev", changes.count == 1,
      changes[kSecAttrComment as String] as? String == "demo"
    else {
      throw Failure("Expected a metadata-only update")
    }
  }
}
