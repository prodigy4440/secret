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
    fatalError()
  }
  func delete(_ name: String) throws { fatalError() }
  func update(_ name: String, _ changes: [String: Any]) throws { fatalError() }
}
