import Foundation
import LinuxCalls
import VaultCore

/// A program of the system that ends by itself. It gets no variables except those that this program kept.
enum Command {
  struct Failed: Error, CustomStringConvertible {
    let program: String
    let errors: String
    var description: String {
      let reason = errors.split(separator: "\n").last.map { ": " + $0 } ?? ""
      return "\(program) failed\(reason)"
    }
  }

  static func run(
    _ program: String, _ arguments: [String], input: Data = Data(), environment: [String: String] = [:]
  ) throws -> (status: Int32, output: Data, errors: String) {
    let process = Process(), output = Pipe(), errors = Pipe()
    process.executableURL = URL(fileURLWithPath: program)
    process.arguments = arguments
    process.environment = environment.merging(["PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"])
    { $1 }
    // The current one may be closed to this user, and then nothing would start.
    process.currentDirectoryURL = URL(fileURLWithPath: "/")
    // In memory only. With a pipe, a program that ends without reading everything would end this one too.
    let file = secret_memory_file()
    guard file >= 0 else { throw Failure("Cannot start \(program)") }
    let given = FileHandle(fileDescriptor: file, closeOnDealloc: true)
    try given.write(contentsOf: input)
    try given.seek(toOffset: 0)
    process.standardInput = given
    process.standardOutput = output
    process.standardError = errors
    do { try process.run() } catch { throw Failure("Cannot start \(program)") }
    // Both at once, because a program waits while nobody reads one of them.
    final class Text: @unchecked Sendable { var data = Data() }
    let text = Text(), done = DispatchSemaphore(value: 0)
    Thread {
      text.data = (try? errors.fileHandleForReading.readToEnd()) ?? Data()
      done.signal()
    }.start()
    let result = try output.fileHandleForReading.readToEnd() ?? Data()
    done.wait()
    process.waitUntilExit()
    let status = process.terminationReason == .exit ? process.terminationStatus : -1
    return (status, result, String(decoding: text.data, as: UTF8.self))
  }

  @discardableResult
  static func check(
    _ program: String, _ arguments: [String], input: Data = Data(), environment: [String: String] = [:]
  ) throws -> Data {
    let result = try run(program, arguments, input: input, environment: environment)
    guard result.status == 0 else { throw Failed(program: program, errors: result.errors) }
    return result.output
  }
}
