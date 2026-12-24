import Foundation
import XCTest

@testable import VaultCore
@testable import VaultLinux

/// With a real controlling terminal, so this program starts itself again in one.
final class ControllingTerminalTests: XCTestCase {
  private static let part = "SECRET_TEST_PART"

  /// Runs only in the second program.
  func testHelper() throws {
    guard let part = ProcessInfo.processInfo.environment[Self.part] else { return }
    let terminal = try ControllingTerminal()
    if part == "hidden" {
      terminal.show("got \(try terminal.hidden("Passphrase: ") {}.utf8.count)")
    } else {
      try terminal.withKeys { typed in
        terminal.show("Waiting")
        while try typed() == nil { usleep(10_000) }
      }
    }
  }

  private func start(_ part: String) throws -> (Process, terminal: Int32, person: Int32) {
    var ends: (Int32, Int32) = (-1, -1)
    guard openpty(&ends.0, &ends.1, nil, nil, nil) == 0 else { throw POSIXError(.EIO) }
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/setsid")
    process.arguments = [
      "--ctty", "--wait", "/proc/self/exe".resolved, "VaultLinuxTests.ControllingTerminalTests/testHelper",
    ]
    process.environment = ProcessInfo.processInfo.environment.merging([Self.part: part]) { $1 }
    process.standardInput = FileHandle(fileDescriptor: ends.1)
    process.standardOutput = FileHandle.nullDevice
    process.standardError = FileHandle.nullDevice
    try process.run()
    return (process, ends.1, ends.0)
  }
  private func isNormal(_ file: Int32) -> Bool {
    var mode = termios()
    let wanted = tcflag_t(ECHO | ICANON | ISIG)
    return tcgetattr(file, &mode) == 0 && mode.c_lflag & wanted == wanted
  }
  private func read(_ file: Int32, until text: String) -> String {
    var all = "", buffer = [UInt8](repeating: 0, count: 1000)
    let end = Date() + 60
    while !all.contains(text), Date() < end {
      var input = pollfd(fd: file, events: Int16(POLLIN), revents: 0)
      guard poll(&input, 1, 200) > 0 else { continue }
      let count = Glibc.read(file, &buffer, buffer.count)
      guard count > 0 else { break }
      all += String(decoding: buffer.prefix(count), as: UTF8.self)
    }
    return all
  }

  func testStandardInputIsNotAsked() throws {
    let (process, terminal, person) = try start("hidden")
    XCTAssertTrue(read(person, until: "Passphrase: ").hasSuffix("Passphrase: "))
    XCTAssertFalse(isNormal(terminal))
    _ = "made-up\r".withCString { write(person, $0, 8) }
    let shown = read(person, until: "got 7")
    XCTAssertTrue(shown.contains("got 7"), shown)
    XCTAssertFalse(shown.contains("made-up"))
    process.waitUntilExit()
    XCTAssertTrue(isNormal(terminal))
  }

  func testEverySignalPutsTheTerminalBack() throws {
    for part in ["hidden", "keys"] {
      for number in [SIGINT, SIGTERM, SIGHUP, SIGQUIT] {
        let (process, terminal, person) = try start(part)
        _ = read(person, until: part == "hidden" ? "Passphrase: " : "Waiting")
        XCTAssertFalse(isNormal(terminal))
        let group = tcgetpgrp(person)
        XCTAssertGreaterThan(group, 1)
        guard group > 1 else { return }
        // Stopping it would leave a terminal without echo. The system never stops this helper with these,
        // because nobody could continue it, so the test asks what it does with them.
        let status = try String(contentsOfFile: "/proc/\(group)/status", encoding: .utf8)
        let line = try XCTUnwrap(status.split(separator: "\n").first { $0.hasPrefix("SigIgn:") })
        let ignored = try XCTUnwrap(UInt64(line.dropFirst(7).trimmingCharacters(in: .whitespaces), radix: 16))
        for stop in [SIGTSTP, SIGTTIN, SIGTTOU] {
          XCTAssertNotEqual(ignored & (1 << UInt64(stop - 1)), 0, "\(stop)")
        }
        // This stop cannot be ignored. What is typed stays hidden afterwards.
        kill(group, SIGSTOP)
        usleep(50_000)
        kill(group, SIGCONT)
        usleep(50_000)
        XCTAssertTrue(process.isRunning)
        XCTAssertFalse(isNormal(terminal))
        kill(group, number)
        let end = Date() + 60
        while process.isRunning, Date() < end { usleep(10_000) }
        XCTAssertFalse(process.isRunning, "\(part) \(number)")
        kill(group, SIGKILL)
        process.waitUntilExit()
        XCTAssertTrue(isNormal(terminal), "\(part) \(number)")
        XCTAssertNotEqual(process.terminationStatus, 0)
        close(person)
        close(terminal)
      }
    }
  }

  /// As a tool does that is stopped while it reads a PIN.
  func testAChangedTerminalIsPutBack() throws {
    let person = try PretendTerminal(), terminal = person.terminal
    XCTAssertThrowsError(
      try terminal.restoring {
        var mode = termios()
        XCTAssertEqual(tcgetattr(terminal.file, &mode), 0)
        mode.c_lflag &= ~tcflag_t(ECHO)
        XCTAssertEqual(tcsetattr(terminal.file, TCSANOW, &mode), 0)
        XCTAssertFalse(person.isNormal)
        throw Denied("Stopped")
      })
    XCTAssertTrue(person.isNormal)
  }

  func testALongLineIsNotAnAnswer() throws {
    let person = try PretendTerminal()
    person.type(String(repeating: "y", count: 200) + "\n", after: "Answer: ")
    XCTAssertThrowsError(try person.terminal.line("Answer: "))
  }

  /// A new terminal can get the number of one that was just closed, whose reader may only be starting.
  func testAPretendTerminalReadsNoOther() throws {
    for _ in 0..<300 {
      _ = try PretendTerminal()
      let person = try PretendTerminal()
      person.type("made-up\n", after: "Answer: ")
      let terminal = person.terminal
      defer { close(terminal.file) }
      XCTAssertEqual(try terminal.line("Answer: "), "made-up")
    }
  }

  func testNotFromTheBackground() throws {
    // This program has no terminal of its own, or is not in front in this one.
    var ends: (Int32, Int32) = (-1, -1)
    XCTAssertEqual(openpty(&ends.0, &ends.1, nil, nil, nil), 0)
    defer {
      close(ends.0)
      close(ends.1)
    }
    XCTAssertThrowsError(try ControllingTerminal(String(cString: ttyname(ends.1)))) {
      XCTAssertEqual(($0 as? Denied)?.description, ServiceClient.noTerminal)
    }
  }
}

extension String {
  fileprivate var resolved: String {
    (try? FileManager.default.destinationOfSymbolicLink(atPath: self)) ?? self
  }
}
