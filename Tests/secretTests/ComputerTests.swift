import Foundation
import VaultCore
import XCTest

@testable import VaultMac

/// What macOS really says about terminals. The rules that use it are tested with a pretend computer.
final class ComputerTests: XCTestCase {
  private let computer = MacComputer()

  /// Runs a shell in a new terminal. It prints its process number and that of a program it starts.
  private func terminal() throws -> (script: Process, shell: Int32, child: Int32) {
    let script = Process(), output = Pipe()
    script.executableURL = URL(fileURLWithPath: "/usr/bin/script")
    script.arguments = ["-q", "/dev/null", "/bin/sh", "-c", "sleep 30 & echo $$ $!; wait"]
    script.standardInput = FileHandle.nullDevice
    script.standardOutput = output
    try script.run()
    var text = ""
    while !text.utf8.contains(10) {
      let part = output.fileHandleForReading.availableData
      guard !part.isEmpty else { break }
      text += String(decoding: part, as: UTF8.self)
    }
    // Without input, the terminal can first show the end of input as ^D.
    let numbers = text.split { !$0.isNumber }.compactMap { Int32($0) }
    guard numbers.count == 2 else { throw Failure("Unexpected: \(text)") }
    return (script, numbers[0], numbers[1])
  }

  func testProgramsInOneTerminalShareIt() throws {
    let first = try terminal(), second = try terminal()
    defer { for one in [first, second] { kill(one.child, SIGKILL); one.script.terminate() } }
    let found = try XCTUnwrap(computer.terminal(of: first.child))
    XCTAssertEqual(found.leader, first.shell)
    XCTAssertEqual(computer.terminal(of: first.shell), found)
    let other = try XCTUnwrap(computer.terminal(of: second.child))
    XCTAssertNotEqual(other, found)
    XCTAssertNotEqual(other.device, found.device)

    kill(first.child, SIGKILL)
    kill(first.shell, SIGKILL)
    first.script.waitUntilExit()
    let end = Date().addingTimeInterval(5)
    while computer.terminal(of: first.shell) != nil, Date() < end { usleep(20_000) }
    XCTAssertNil(computer.terminal(of: first.shell))
    XCTAssertNil(computer.terminal(of: first.child))
  }

  func testNoTerminal() throws {
    // launchd has none, and neither does a number that is no process.
    XCTAssertNil(computer.terminal(of: 1))
    XCTAssertNil(computer.terminal(of: 0))
    XCTAssertNil(computer.terminal(of: -1))
    XCTAssertNil(computer.terminal(of: 99_999_999))
  }

  func testNobodyElseIsPresent() {
    XCTAssertNotEqual(computer.isPresent(4_000_000), true)
    XCTAssertGreaterThanOrEqual(computer.secondsAsleep(), 0)
    XCTAssertLessThan(abs(computer.secondsAsleep() - computer.secondsAsleep()), 1)
  }
}
