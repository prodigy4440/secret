import Foundation
import VaultCore
import XCTest

@testable import VaultLinux

/// What Linux really says about terminals. The rules that use it are tested with a pretend computer.
final class ComputerTests: XCTestCase {
  private let computer = LinuxComputer(hasChip: false)

  /// Runs a shell in a new terminal. It prints its process number and that of a program it starts.
  private func terminal() throws -> (script: Process, shell: Int32, child: Int32) {
    let script = Process(), output = Pipe()
    script.executableURL = URL(fileURLWithPath: "/usr/bin/script")
    script.arguments = ["-qc", "sh -c 'sleep 30 & echo $$ $!; wait'", "/dev/null"]
    script.standardInput = Pipe()
    script.standardOutput = output
    try script.run()
    var text = ""
    while !text.utf8.contains(10) {
      let part = output.fileHandleForReading.availableData
      guard !part.isEmpty else { break }
      text += String(decoding: part, as: UTF8.self)
    }
    let numbers = text.split { !$0.isNumber }.compactMap { Int32($0) }
    guard numbers.count == 2 else { throw Failure("Unexpected: \(text)") }
    return (script, numbers[0], numbers[1])
  }

  func testProgramsInOneTerminalShareIt() throws {
    let first = try terminal(), second = try terminal()
    defer { for one in [first, second] { kill(one.child, SIGKILL); one.script.terminate() } }
    let found = try XCTUnwrap(computer.terminal(of: first.child))
    XCTAssertEqual(found.leader, getsid(first.child))
    XCTAssertEqual(computer.terminal(of: first.shell), found)
    XCTAssertEqual(computer.terminal(of: found.leader), found)
    let other = try XCTUnwrap(computer.terminal(of: second.child))
    XCTAssertNotEqual(other, found)
    XCTAssertNotEqual(other.device, found.device)

    for process in [first.child, first.shell, found.leader] { kill(process, SIGKILL) }
    first.script.waitUntilExit()
    let end = Date().addingTimeInterval(60)
    while computer.terminal(of: found.leader) != nil, Date() < end { usleep(20_000) }
    XCTAssertNil(computer.terminal(of: found.leader))
    XCTAssertNil(computer.terminal(of: first.child))
  }

  /// So the service never waits for logind while it keeps others waiting.
  func testItIsAskedWithoutTheLock() { XCTAssertTrue(computer.takesLongToAsk) }

  func testNoTerminal() {
    for process in [0, -1, 99_999_999] as [Int32] { XCTAssertNil(computer.terminal(of: process)) }
  }

  /// A program chooses its own name, which comes before the facts in the same line.
  func testANameCannotPretendToBeFacts() {
    let line = "42 (x) S 1 1 1 34816 (y) S 1 7 7 34817 7 0 0 0 0 0 0 0 0 0 20 0 1 0 5555 0 0"
    let facts = LinuxComputer.facts(in: line)
    XCTAssertEqual(facts?.leader, 7)
    XCTAssertEqual(facts?.device, 34817)
    XCTAssertEqual(facts?.started, "5555")
    XCTAssertNil(LinuxComputer.facts(in: "42 (x) S 1"))
    XCTAssertNil(LinuxComputer.facts(in: ""))
  }

  func testTheClocks() {
    XCTAssertGreaterThanOrEqual(computer.secondsAsleep(), 0)
    XCTAssertLessThan(abs(computer.secondsAsleep() - computer.secondsAsleep()), 1)
    let before = Service.clock()
    usleep(20_000)
    XCTAssertGreaterThan(Service.clock(), before + 0.015)
  }
}
