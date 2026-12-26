import Foundation
import VaultCore
import WindowsCalls

/// Which agent seems to have started this program, by the names of the programs above it. Any program can take
/// such a name, or change another program of the same user. So this only keeps the rules of two honest agents
/// apart, and every text marks the agent unverified.
enum Agent {
  static func find(
    from process: Int32, among all: [Int32: win_process], file: (Int32) -> String? = Self.file
  ) throws -> Client {
    var next = all[process] == nil ? nil : process
    for _ in 0..<8 {
      guard let one = next, let path = file(one) else { break }
      let name = UserPath.split(path).name.lowercased()
      if name.hasSuffix(".exe"), let client = Client(rawValue: String(name.dropLast(4))) { return client }
      next = WindowsComputer.shell(of: one, among: all)?.leader
    }
    throw Denied("Not started by a known agent (\(Client.allCases.map(\.rawValue).joined(separator: ", ")))")
  }

  static func file(_ process: Int32) -> String? {
    guard let number = UInt32(exactly: process) else { return nil }
    let (error, path) = readText(32_768) { win_process_file(number, &$0, UInt32($0.count)) }
    return error == 0 ? path : nil
  }
}

extension Platform {
  package static func agent(_ process: Int32) throws -> Client {
    try Agent.find(from: process, among: WindowsComputer.processes())
  }
}

extension Client {
  package func verifyExecutable(_ url: URL) throws {
    throw Denied("found, but not verified. Another program could still control it")
  }
}
