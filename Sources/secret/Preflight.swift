import Foundation
import LocalAuthentication

let version = "0.2.0-dev"

func emitJSON<T: Encodable>(_ value: T) throws {
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
  FileHandle.standardOutput.write(try encoder.encode(value) + Data([10]))
}

func password(length: Int) throws -> String {
  guard (16...512).contains(length) else { throw Failure("Use 16 to 512 characters") }
  let alphabet = Array("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")
  var random = SystemRandomNumberGenerator()
  return String((0..<length).map { _ in alphabet.randomElement(using: &random)! })
}

struct Diagnostics: Encodable {
  let keychain: Bool
  let biometrics: Bool
  let skills: [String: Bool]

  init(store: Store) {
    keychain = (try? store.names()) != nil
    biometrics = LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    let fm = FileManager.default
    let home = fm.homeDirectoryForCurrentUser
    let roots = ["claude": ".claude", "codex": ".agents", "omp": ".omp/agent"]
    skills = roots.mapValues {
      fm.isReadableFile(atPath: home.appendingPathComponent($0 + "/skills/secret/SKILL.md").path)
    }
  }
}

struct ProfileCheck: Encodable {
  let missing: [String]
  let brokerOnly: [String]
  var ready: Bool { missing.isEmpty && brokerOnly.isEmpty }

  init(refs: [String: String], store: Store) throws {
    let names = Set(try store.names())
    let required = Set(refs.values)
    missing = required.subtracting(names).sorted()
    brokerOnly = try required.intersection(names).filter {
      let rule = try store.policy($0)
      return !rule.isEmpty && rule != "touch"
    }.sorted()
  }
}

// Only preflight commands consume --json. Forward child arguments unchanged to run.
func preflight(_ input: [String], store: Store) throws -> Int32? {
  guard let command = input.first,
    ["doctor", "list", "search", "exists", "validate", "version", "--version"].contains(command)
  else { return nil }
  var args = Array(input.dropFirst())
  let json = args.last == "--json"
  if json { args.removeLast() }
  switch (command, args.count) {
  case ("version", 0), ("--version", 0):
    if json { try emitJSON(["version": version]) } else { print("secret \(version)") }
  case ("doctor", 0):
    let report = Diagnostics(store: store)
    if json {
      try emitJSON(report)
    } else {
      print(
        "Keychain metadata:",
        report.keychain ? "available" : "unavailable — check your login Keychain and sandbox")
      print("Biometrics:", report.biometrics ? "available" : "unavailable")
      for key in report.skills.keys.sorted() {
        print("\(key) global skill:", report.skills[key] == true ? "found" : "missing")
      }
    }
    return report.keychain ? 0 : 1
  case ("list", 0...1), ("search", 1):
    let term = args.first ?? ""
    let entries = try store.names().filter {
      command == "list" ? $0.hasPrefix(term) : $0.localizedCaseInsensitiveContains(term)
    }
    if json { try emitJSON(entries) } else { for entry in entries { print(entry) } }
  case ("exists", 1):
    try validate(args[0])
    let found = try store.names().contains(args[0])
    if json { try emitJSON(["exists": found]) }
    return found ? 0 : 2
  case ("validate", 1):
    let refs = try mappings(args) { try String(contentsOfFile: ".secret.toml", encoding: .utf8) }
    let report = try ProfileCheck(refs: refs, store: store)
    if json {
      try emitJSON(report)
    } else {
      for name in report.missing { print("Missing:", name) }
      for name in report.brokerOnly { print("Broker only:", name) }
      if report.ready { print("All references available") }
    }
    return report.ready ? 0 : 2
  default: throw Failure(usage)
  }
  return 0
}
