import Foundation
import VaultCore

/// A program started with only the environment and files it needs. It stays in the terminal's
/// foreground group, so `sudo` can ask for a password.
package final class Command {
  package let input: FileHandle
  let output: FileHandle
  private let pid: pid_t

  package init(_ path: String, _ arguments: [String], quiet: Bool = false) throws {
    var toChild: [Int32] = [-1, -1]
    var fromChild: [Int32] = [-1, -1]
    guard pipe(&toChild) == 0 else { throw Failure("Cannot start \(path)") }
    guard pipe(&fromChild) == 0 else {
      toChild.forEach { close($0) }
      throw Failure("Cannot start \(path)")
    }
    var files: posix_spawn_file_actions_t?
    posix_spawn_file_actions_init(&files)
    defer { posix_spawn_file_actions_destroy(&files) }
    posix_spawn_file_actions_adddup2(&files, toChild[0], 0)
    posix_spawn_file_actions_adddup2(&files, fromChild[1], 1)
    if quiet {
      posix_spawn_file_actions_addopen(&files, 2, "/dev/null", O_WRONLY, 0)
    } else {
      posix_spawn_file_actions_adddup2(&files, 2, 2)
    }
    var options: posix_spawnattr_t?
    posix_spawnattr_init(&options)
    defer { posix_spawnattr_destroy(&options) }
    var none = sigset_t()
    sigemptyset(&none)
    posix_spawnattr_setsigmask(&options, &none)
    posix_spawnattr_setflags(
      &options, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGMASK))
    func strings(_ list: [String]) -> [UnsafeMutablePointer<CChar>?] {
      list.map { strdup($0) } + [nil]
    }
    let argv = strings([path] + arguments)
    let environment = strings(["PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"])
    defer { (argv + environment).forEach { free($0) } }
    var child: pid_t = 0
    let status = posix_spawn(&child, path, &files, &options, argv, environment)
    close(toChild[0])
    close(fromChild[1])
    guard status == 0 else {
      close(toChild[1])
      close(fromChild[0])
      throw Failure("Cannot start \(path)")
    }
    // A program that stops early must not end this one with SIGPIPE.
    _ = fcntl(toChild[1], F_SETNOSIGPIPE, 1)
    pid = child
    input = FileHandle(fileDescriptor: toChild[1], closeOnDealloc: true)
    output = FileHandle(fileDescriptor: fromChild[0], closeOnDealloc: true)
  }

  /// The next line, or nil when the program closes its output.
  package func line() -> String? {
    var line = Data()
    while let byte = try? output.read(upToCount: 1), !byte.isEmpty {
      if byte[byte.startIndex] == 10 { return String(decoding: line, as: UTF8.self) }
      line.append(byte)
      if line.count > 4096 { return nil }
    }
    return nil
  }

  /// Waits for the end. A program stopped by a signal counts as failed.
  package func wait() -> Int32 {
    var status: Int32 = 0
    while waitpid(pid, &status, 0) < 0 { if errno != EINTR { return -1 } }
    return status & 0x7f == 0 ? (status >> 8) & 0xff : -1
  }

  /// `quiet` hides error messages, for questions where "not found" is a normal answer.
  static func run(
    _ path: String, _ arguments: [String], input: Data = Data(), quiet: Bool = false
  ) throws -> (status: Int32, output: Data) {
    let command = try Command(path, arguments, quiet: quiet)
    DispatchQueue.global().async {
      try? command.input.write(contentsOf: input)
      try? command.input.close()
    }
    let output = (try? command.output.readToEnd()) ?? Data()
    return (command.wait(), output)
  }

  @discardableResult
  package static func check(
    _ path: String, _ arguments: [String], input: Data = Data(), quiet: Bool = false
  ) throws -> String {
    let result = try run(path, arguments, input: input, quiet: quiet)
    guard result.status == 0 else {
      throw Failure("\(URL(fileURLWithPath: path).lastPathComponent) \(arguments.first ?? "") failed")
    }
    return String(decoding: result.output, as: UTF8.self)
  }
}
