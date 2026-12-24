import Foundation
import VaultCore
import WindowsCalls
import XCTest

@testable import VaultWindows

final class ComputerTests: XCTestCase {
  private let computer = WindowsComputer(keys: ChipKeys()) { $0 == 1001 ? true : nil }

  /// A shell that runs a program for a while.
  private func shell() throws -> (shell: Process, child: Int32) {
    let shell = Process()
    shell.executableURL = URL(fileURLWithPath: "C:\\Windows\\System32\\cmd.exe")
    shell.arguments = ["/c", "ping -n 60 127.0.0.1 >nul"]
    try shell.run()
    var child: Int32?
    _ = eventually {
      child = WindowsComputer.processes().values.first {
        $0.parent == UInt32(shell.processIdentifier)
      }.map { Int32($0.number) }
      return child != nil
    }
    return (shell, try XCTUnwrap(child))
  }

  func testASessionBelongsToTheShell() throws {
    let first = try shell(), second = try shell()
    defer {
      for one in [first, second] {
        one.shell.terminate()
        _ = try? windows("taskkill", "/F", "/PID", "\(one.child)")
      }
    }
    let found = try XCTUnwrap(computer.terminal(of: first.child))
    XCTAssertEqual(found.leader, first.shell.processIdentifier)
    // `Sessions` asks about the shell itself.
    XCTAssertEqual(computer.terminal(of: found.leader), found)
    XCTAssertEqual(computer.terminal(of: first.child), found)
    XCTAssertNotEqual(computer.terminal(of: second.child), found)

    first.shell.terminate()
    XCTAssertTrue(eventually { computer.terminal(of: found.leader) == nil })
    XCTAssertNotNil(WindowsComputer.processes()[first.child])
    XCTAssertNil(computer.terminal(of: first.child), "its shell is gone")
  }

  /// Windows gives the number of a program that has ended to a new one, which could so join a session.
  func testANewerProgramWithTheShellsNumberIsNotTheShell() {
    func process(_ number: UInt32, _ parent: UInt32, session: UInt32 = 1, started: Int64) -> win_process {
      var one = win_process()
      (one.number, one.parent, one.session, one.started) = (number, parent, session, started)
      return one
    }
    let own = process(20, 10, started: 500)
    func shell(_ other: win_process) -> Int32? {
      WindowsComputer.shell(of: 20, among: [10: other, 20: own])?.leader
    }
    XCTAssertEqual(shell(process(10, 1, started: 400)), 10)
    XCTAssertNil(shell(process(10, 1, started: 501)), "newer")
    XCTAssertNil(shell(process(10, 1, session: 2, started: 400)), "somebody else's session")
  }

  func testNoShell() {
    for process in [Int32(0), -1, 99_999_999] { XCTAssertNil(computer.terminal(of: process)) }
  }

  func testWhoIsHere() {
    XCTAssertEqual(computer.isPresent(1001), true)
    XCTAssertNil(computer.isPresent(1000))
    XCTAssertTrue(computer.takesLongToAsk, "asks another service")
  }

  func testTimeAsleep() {
    let before = computer.secondsAsleep()
    XCTAssertGreaterThanOrEqual(before, 0)
    Thread.sleep(forTimeInterval: 1.5)
    XCTAssertLessThan(abs(computer.secondsAsleep() - before), 0.5, "this computer did not sleep")
    let clock = Service.clock()
    Thread.sleep(forTimeInterval: 0.2)
    XCTAssertGreaterThan(Service.clock(), clock)
  }
}
