import Foundation
import VaultCore

/// Which agent seems to have started this program. Linux has no signature of its maker, and any program can take
/// its name. So this only keeps the rules of two honest agents apart, and every text marks the agent unverified.
enum Agent {
  struct Ancestor {
    let name: String
    let arguments: [String]
    let parent: Int32
    let isOwn: Bool
  }

  static func find(from process: Int32, _ look: (Int32) -> Ancestor?) throws -> Client {
    var process = process
    for _ in 0..<8 {
      guard process > 1, let one = look(process), one.isOwn else { break }
      // An agent written in JavaScript is the first argument of the program that runs it.
      let names = [one.name] + one.arguments.prefix(2).map { ($0 as NSString).lastPathComponent }
      if let client = names.lazy.compactMap(Client.init).first { return client }
      process = one.parent
    }
    throw Denied("Not started by a known agent (\(Client.allCases.map(\.rawValue).joined(separator: ", ")))")
  }

  static func look(_ process: Int32) -> Ancestor? {
    func read(_ name: String) -> Data? { FileManager.default.contents(atPath: "/proc/\(process)/\(name)") }
    guard let status = read("status"), let line = read("cmdline") else { return nil }
    var facts: [Substring: Substring] = [:]
    for fact in String(decoding: status, as: UTF8.self).split(separator: "\n") {
      guard let colon = fact.firstIndex(of: ":") else { continue }
      facts[fact[..<colon]] = fact[fact.index(after: colon)...].drop { $0 == "\t" }
    }
    guard let name = facts["Name"], let parent = facts["PPid"].flatMap({ Int32($0) }),
      let user = facts["Uid"]?.split(separator: "\t").first
    else { return nil }
    return Ancestor(
      name: String(name), arguments: line.split(separator: 0).map { String(decoding: $0, as: UTF8.self) },
      parent: parent, isOwn: user == "\(getuid())")
  }
}

extension Platform {
  package static func agent(_ process: Int32) throws -> Client { try Agent.find(from: process, Agent.look) }
}

extension Client {
  package func verifyExecutable(_ url: URL) throws {
    throw Denied("found, but not verified. Linux has no signature that tells who made it")
  }
}
