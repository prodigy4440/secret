import Foundation
import VaultTesting
import XCTest

@testable import VaultCore
@testable import VaultWindows

/// What the commands need from Windows.
final class SystemTests: HostTestCase {
  private func text(_ work: () throws -> Void) -> String {
    do { try work() } catch { return "\(error)" }
    return "nothing was refused"
  }

  func testNothingIsApprovedInThisProgram() {
    let challenge = Challenge(
      id: UUID(), text: "made-up", nonce: Data(), expires: 0, signingHandle: Data(), unlockingHandle: Data(),
      locks: [])
    XCTAssertTrue(
      text { _ = try Platform.prove(challenge, request: Data()) }.contains("on its own separate screen"))
    XCTAssertTrue(text { try Platform.approveForAgent() }.contains("on its own separate screen"))
    XCTAssertFalse(Platform.agentsWait)
    XCTAssertFalse(Platform.hasBiometrics)
  }

  func testThereIsNoKeyringToExportTo() {
    XCTAssertEqual(
      text { _ = try Keyring() },
      "Exporting to a desktop keyring isn't available on Windows. Use secret backup FILE instead")
    var files: [String?] = []
    func service(_ words: String...) throws {
      try ServiceCommand.run(words, setUpVault: {}, offerImport: {}, takeAlong: { files.append($0) })
    }
    XCTAssertNoThrow(try service("export"))
    XCTAssertEqual(files, [nil])
    // Only the installer brings a version, and nothing is installed here.
    XCTAssertTrue(text { try service("install") }.contains("open the installer for Windows"))
    XCTAssertEqual(text { try service("uninstall", "--delete-credentials") }, "secret is not installed")
    // Otherwise Windows could never remove the rest after that.
    XCTAssertNoThrow(try service("package-remove"))
    XCTAssertTrue(text { try service("no-such-word") }.hasPrefix("secret service install | status"))
  }

  func testAProgramIsKnownByItsPlaceAndContent() throws {
    let folder = root.appendingPathComponent("programs")
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    let tool = folder.appendingPathComponent("tool.exe")
    try Data("MZ made up".utf8).write(to: tool)
    try Data("MZ made up".utf8).write(to: folder.appendingPathComponent("other.exe"))
    try Data("echo made up".utf8).write(to: folder.appendingPathComponent("script.cmd"))
    let search = native(folder)
    let check = try ProgramCheck("tool", search: search)
    XCTAssertTrue(check.program.path.hasSuffix(#"\programs\tool.exe"#), check.program.path)
    XCTAssertFalse(check.program.survivesUpdates)
    XCTAssertFalse(check.program.runsOthers)
    try check.program.check()
    try check.repeatCheck()
    XCTAssertNotEqual(try ProgramCheck("other", search: search).program.identity, check.program.identity)
    XCTAssertTrue(text { _ = try ProgramCheck("script", search: search) }.contains("is a script"))
    XCTAssertTrue(try ProgramCheck("cmd").program.runsOthers)
    try Data("MZ changed".utf8).write(to: tool)
    XCTAssertTrue(text { try check.repeatCheck() }.contains("changed after it was checked"))
  }

  func testACredentialForOneProgram() throws {
    try add("app/key")
    try vault.replaceSigning(
      screen.key.publicKey, handle: screen.key.credential, kind: screen.key.kind, uid: 1000)
    screen.answer = { _ in .key }
    let cmd = try ProgramCheck("cmd").program, ping = try ProgramCheck("ping").program
    let client = try client()
    XCTAssertEqual(
      try client.send(.request(.allowPrograms(name: "app/key", programs: [cmd], only: false))), .done)
    func run(_ program: Program) throws -> ServiceMessage {
      let purpose = ServiceRequest.Purpose.run(
        program: programLabel(program.path), identity: program.identity)
      return try client.send(.request(.read(names: ["app/key"], purpose: purpose)))
    }
    XCTAssertEqual(try run(cmd), .values(["made-up"]))
    guard case .failed(let text, _) = try run(ping) else { return XCTFail("Another program got it") }
    XCTAssertTrue(text.contains("cmd.exe") && text.contains("PING.EXE") || text.contains("ping.exe"), text)
  }

  /// The service asks while the command waits. Somebody who types a passphrase needs longer than the 30
  /// seconds that are enough elsewhere, but a command that must not wait still does not.
  func testACommandWaitsForAsLongAsTheUserIsAsked() {
    XCTAssertEqual(Platform.patience(30), 300)
    XCTAssertEqual(Platform.patience(45), 300)
    XCTAssertEqual(Platform.patience(600), 600)
    XCTAssertEqual(Platform.patience(5), 5)
    XCTAssertEqual(Platform.patience(2), 2)
  }

  /// Like `secret generate`: the service opens the entry itself, and the command never gets a key.
  func testANewEntryIsCheckedWithoutAKey() throws {
    let client = try client()
    func ask(_ request: ServiceRequest) throws -> ServiceMessage { try client.send(.request(request)) }
    XCTAssertEqual(try ask(.add(name: "app/new", value: "made-up", description: "", rule: "touch")), .done)
    guard case .lock(let lock, let handle) = try ask(.reopen(name: "app/new")) else {
      return XCTFail("No lock")
    }
    let key = try Platform.unlock(lock, handle: handle)
    XCTAssertEqual(key, Data())
    XCTAssertEqual(try ask(.verify(name: "app/new", value: "made-up", key: key)), .done)
    guard case .failed = try ask(.verify(name: "app/new", value: "other", key: key)) else {
      return XCTFail("Another value was accepted")
    }
  }

  /// Like `secret backup`, which names a file on a drive or in a network folder.
  func testABackupGetsEachValueAfterOneApproval() throws {
    try add("app/key")
    try vault.replaceSigning(
      screen.key.publicKey, handle: screen.key.credential, kind: screen.key.kind, uid: 1000)
    screen.answer = { _ in .key }
    for path in [#"C:\Users\made up\backup"#, #"\\server\share\backup"#] {
      let client = try client()
      func ask(_ request: ServiceRequest) throws -> ServiceMessage { try client.send(.request(request)) }
      // Not before the approval.
      guard case .failed = try ask(.exportValue(name: "app/key", key: Data())) else {
        return XCTFail("Exported without approval")
      }
      let reply = try ask(.export(login: 0, production: false, path: path))
      if case .failed(let text, _) = reply { XCTFail(text) }
      XCTAssertTrue(screen.questions.last?.text.contains(path) == true, screen.questions.last?.text ?? "none")
      XCTAssertEqual(try ask(.exportValue(name: "app/key", key: Data())), .values(["made-up"]))
    }
    let asked = screen.questions.count
    for path in ["backup", #"\backup"#, "C:backup", #"\\?\C:\backup"#, #"\\.\pipe\backup"#] {
      XCTAssertEqual(
        try client().send(.request(.export(login: 0, production: false, path: path))),
        .failed("Unsupported backup request", denied: false), path)
    }
    XCTAssertEqual(screen.questions.count, asked)
  }
}

final class InputLinesTests: XCTestCase {
  func testEachLineArrivesAtOnce() throws {
    let pipe = Foundation.Pipe(), arrived = DispatchSemaphore(value: 0)
    final class Lines: @unchecked Sendable { var all: [String] = [] }
    let lines = Lines()
    let input = InputLines(pipe.fileHandleForReading, rest: Data("ze".utf8))
    Thread {
      input.forEach {
        lines.all.append($0)
        arrived.signal()
        return true
      }
      arrived.signal()
    }.start()
    // The other end stays open, so nobody may wait for more.
    for (part, count) in [("ro\none\r\ntw", 2), ("o\n\n", 2)] {
      try pipe.fileHandleForWriting.write(contentsOf: Data(part.utf8))
      for _ in 0..<count { XCTAssertEqual(arrived.wait(timeout: .now() + 10), .success, part) }
    }
    try pipe.fileHandleForWriting.write(contentsOf: Data("last".utf8))
    try pipe.fileHandleForWriting.close()
    for _ in 0..<2 { XCTAssertEqual(arrived.wait(timeout: .now() + 10), .success) }
    XCTAssertEqual(lines.all, ["zero", "one", "two", "", "last"])
  }
}
