import Foundation
import VaultCore

func emitJSON<T: Encodable>(_ value: T) throws {
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
  try FileHandle.standardOutput.write(contentsOf: encoder.encode(value) + Data([10]))
}

func password(length: Int) throws -> String {
  guard (16...512).contains(length) else { throw Failure("Use 16 to 512 characters") }
  let alphabet = Array("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")
  var random = SystemRandomNumberGenerator()
  return String((0..<length).map { _ in alphabet.randomElement(using: &random)! })
}

struct Diagnostics: Encodable {
  /// Nil where there is no login Keychain.
  let keychain: Bool?
  let biometrics: Bool
  let skills: [String: Bool]
  /// Why the vault cannot be used, where credentials are nowhere else.
  let vaultProblem: String?
  /// How the user can approve something, where that is not only Touch ID or a passphrase.
  let approving: [String]?
  let accountWarning: String?

  init(store: Store, places: Places) {
    keychain = hasLoginKeychain ? (try? store.names()) != nil : nil
    biometrics = Platform.hasBiometrics
    accountWarning = secret.accountWarning
    do {
      if !hasLoginKeychain { _ = try places.entries() }
      approving = hasLoginKeychain ? nil : try places.waysToApprove()
      vaultProblem = nil
    } catch { (vaultProblem, approving) = ("\(error)", nil) }
    skills = Dictionary(
      uniqueKeysWithValues: Agents().status().filter { $0.name != "orca" }.map {
        ($0.name, $0.skill == "present")
      })
  }
}

struct ProfileCheck: Encodable {
  let missing: [String]
  /// Also has authenticator codes, which cannot be used in a profile either.
  let brokerOnly: [String]
  private let codes: Set<String>
  private enum CodingKeys: CodingKey { case missing, brokerOnly }
  var ready: Bool { missing.isEmpty && brokerOnly.isEmpty }

  func label(_ name: String) -> String { codes.contains(name) ? "Authenticator code:" : "Broker only:" }

  init(refs: [String: String], store: Store, places: Places) throws {
    let required = Set(refs.values)
    let login = Set(try store.names())
    // Refuses the same entries as run: damaged ones, and those in both places.
    for name in required { _ = try places.isIsolated(name) }
    // An entry that is only in the service needs the service to answer.
    let isolated = required.isSubset(of: login) ? [] : try places.entries()
    let rules = Dictionary(uniqueKeysWithValues: isolated.map { ($0.name, $0.rule) })
    codes = Set(isolated.filter { $0.kind == .code }.map(\.name))
    let names = login.union(rules.keys)
    missing = required.subtracting(names).sorted()
    brokerOnly = try required.intersection(names).filter {
      let rule = try login.contains($0) ? store.policy($0) : rules[$0]!
      return EntryKind(rule: rule) != .password
    }.sorted()
  }
}

// Only preflight commands consume --json. Forward child arguments unchanged to run.
/// Looks for a newer release. Returns the latest tag, or the reason it could not look. Only a Mac makes
/// the request; elsewhere the command points at the releases page instead of reaching the network here.
func checkForUpdate() async -> (latest: String?, reason: String?) {
  #if os(macOS)
    guard Web.isSafe() else {
      return (nil, "cannot check for updates (proxy or certificate settings in effect)")
    }
    guard let data = try? await Web.publicGet(ReleaseCheck.url),
      let tag = ReleaseCheck.latest(using: { _ in data })
    else { return (nil, "could not check for updates right now") }
    return (tag, nil)
  #else
    return (nil, "check the latest release at \(ReleaseCheck.releasesPage)")
  #endif
}

func preflight(_ input: [String], store: Store, places: Places) async throws -> Int32? {
  guard let command = input.first,
    ["doctor", "list", "search", "exists", "validate", "review", "version", "--version"].contains(command)
  else { return nil }
  var args = Array(input.dropFirst())
  let json = args.last == "--json"
  if json { args.removeLast() }
  switch (command, args.count) {
  case ("version", 0), ("--version", 0):
    if json { try emitJSON(["version": version]) } else { print("secret \(version)") }
  case ("version", 1) where args.first == "--check":
    let (latest, reason) = await checkForUpdate()
    if json {
      try emitJSON(ReleaseCheck.report(current: version, latest: latest))
    } else {
      print(ReleaseCheck.describe(current: version, latest: latest, reason: reason))
    }
  case ("review", 0) where !store.native:
    let review = places.review()
    if json { try emitJSON(review) } else { print(review.lines().joined(separator: "\n")) }
    return review.unreadable.isEmpty ? 0 : 1
  case ("doctor", 0):
    let report = Diagnostics(store: store, places: places)
    if json {
      try emitJSON(report)
    } else {
      if let keychain = report.keychain {
        print(
          "Keychain metadata:",
          keychain ? "available" : "unavailable — check your login Keychain and sandbox")
      }
      if hasLoginKeychain { print("Biometrics:", report.biometrics ? "available" : "unavailable") }
      if let approving = report.approving {
        print(
          "Approving with:",
          approving.isEmpty ? "nothing. Run \(Words.enroll)" : approving.joined(separator: ", "))
      }
      if let warning = report.accountWarning { print("Warning: \(warning)") }
      for key in report.skills.keys.sorted() {
        print("\(key) global skill:", report.skills[key] == true ? "found" : "missing")
      }
      if let problem = report.vaultProblem {
        print("Vault: \(problem)")
      } else if Platform.sealing {
        places.recommendVault()
      }
    }
    return report.keychain == false || report.vaultProblem != nil ? 1 : 0
  case ("list", 0...1), ("search", 1):
    let term = args.first ?? ""
    let entries = try places.allNames().filter {
      command == "list" ? $0.hasPrefix(term) : $0.localizedCaseInsensitiveContains(term)
    }
    if json { try emitJSON(entries) } else { for entry in entries { print(places.label(entry)) } }
    if command == "list" { places.reportDamaged() }
  case ("exists", 1):
    try validate(args[0])
    let found = try places.contains(args[0])
    if json { try emitJSON(["exists": found]) }
    return found ? 0 : 2
  case ("validate", 1):
    let refs = try mappings(args) { try String(contentsOfFile: ".secret.toml", encoding: .utf8) }
    let report = try ProfileCheck(refs: refs, store: store, places: places)
    if json {
      try emitJSON(report)
    } else {
      for name in report.missing { print("Missing:", name) }
      for name in report.brokerOnly { print(report.label(name), name) }
      if report.ready { print("All references available") }
    }
    return report.ready ? 0 : 2
  default: throw Failure(usage)
  }
  return 0
}
