// Compiled only by integration.sh instead of Store.swift. No Keychain calls.
import Foundation
import Security

struct Failure: Error, CustomStringConvertible {
  let description: String
  init(_ message: String) { description = message }
}
struct Store {
  func names() throws -> [String] { ["fixture/dev", "fixture/broker"] }
  func attributes(_ name: String) throws -> [String: Any] {
    guard try names().contains(name) else { throw Failure("Unknown fixture") }
    if name == "fixture/broker" {
      return [kSecAttrGeneric as String: Data("https://example.invalid".utf8)]
    }
    return [:]
  }
  func read(_ name: String) throws -> String {
    guard name == "fixture/dev" else { fatalError("Unauthorized read") }
    return "fixture-value"
  }
  func save(_ name: String, _ value: String, replace: Bool, description: String? = nil) throws {
    guard !replace, name == "fixture/new", value.count == 32, description == nil else {
      throw Failure("Expected a new 32-character entry")
    }
  }
  func delete(_ name: String) throws { fatalError() }
  func update(_ name: String, _ changes: [String: Any]) throws {
    if name == "fixture/dev", changes.count == 1,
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
