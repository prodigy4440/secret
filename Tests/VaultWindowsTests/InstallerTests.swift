import Foundation
import WinSDK
import XCTest

@testable import VaultCore
@testable import VaultWindows

/// Changing versions, with files that only say which version they are and services that only look at them.
final class InstallerTests: XCTestCase {
  /// What runs is the version whose file was there at the start.
  private final class PretendServices: Services {
    let bin: URL
    var running: String?
    var isRegistered = false
    /// Versions that do not start, and what each can read.
    var broken: Set<String> = []
    var readable: [String: Int] = [:]
    init(_ bin: URL) { self.bin = bin }

    func register() throws { isRegistered = true }
    func start() throws {
      guard isRegistered else { throw Failure("No service") }
      let version = try String(contentsOf: bin.appendingPathComponent("secret.exe"), encoding: .utf8)
      guard !broken.contains(version) else { throw Failure("It crashed") }
      running = version
    }
    func stop() throws { running = nil }
    func remove() throws { isRegistered = false }
    func health() throws -> (version: String, readable: Int) {
      guard let running else { throw Failure("Not running") }
      return (running, readable[running] ?? 5)
    }
  }

  private var folder: URL!
  private var services: PretendServices!
  private var here: Installer!

  override func setUpWithError() throws {
    folder = temporaryFolder()
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    services = PretendServices(folder.appendingPathComponent("bin"))
    here = Installer(folder: folder, services: services) { [(user: 1000, entries: 4)] }
    here.seconds = 0
  }
  override func tearDown() { try? FileManager.default.removeItem(at: folder) }

  /// What the installer for Windows does. Each version also has a file of its own.
  private func bring(_ version: String) throws {
    try? FileManager.default.removeItem(at: here.package)
    try FileManager.default.createDirectory(at: here.package, withIntermediateDirectories: true)
    for name in ["secret.exe", "only-\(version).dll"] {
      try Data(version.utf8).write(to: here.package.appendingPathComponent(name))
    }
  }
  private func install(_ version: String) throws {
    try bring(version)
    try here.alone { try here.change(to: here.package, InstallRecord(version: version)) }
  }
  private func names(_ part: String = "") throws -> [String] {
    try FileManager.default.contentsOfDirectory(atPath: folder.appendingPathComponent(part).path).sorted()
  }
  private func check(_ version: String, line: UInt = #line) throws {
    XCTAssertEqual(services.running, version, line: line)
    XCTAssertEqual(try InstallRecord.read(here.bin).version, version, line: line)
    XCTAssertEqual(try names("bin"), ["only-\(version).dll", "record.json", "secret.exe"], line: line)
    XCTAssertFalse(here.isUnfinished, line: line)
  }

  func testInstallUpdateAndGoBack() throws {
    try install("1")
    try check("1")
    XCTAssertEqual(try names(), ["bin", "package"])
    XCTAssertNil(here.earlier)
    XCTAssertThrowsError(try here.goBack())
    try install("2")
    try check("2")
    XCTAssertEqual(try names(), ["bin", "package", "previous"])
    XCTAssertEqual(here.earlier?.version, "1")
    try here.goBack()
    try check("1")
    XCTAssertEqual(here.earlier?.version, "2")
    try here.goBack()
    try check("2")
    // The same version again repairs it, and going back stays possible.
    try FileManager.default.removeItem(at: here.bin.appendingPathComponent("only-2.dll"))
    try install("2")
    try check("2")
    XCTAssertEqual(here.earlier?.version, "1")
  }

  func testAVersionThatDoesNotWorkIsTakenBack() throws {
    services.broken = ["bad"]
    XCTAssertThrowsError(try install("bad")) {
      XCTAssertEqual("\($0)", "It crashed. secret was not installed")
    }
    XCTAssertEqual(try names(), ["package"])
    XCTAssertFalse(services.isRegistered)
    try install("1")
    XCTAssertThrowsError(try install("bad")) {
      XCTAssertEqual("\($0)", "It crashed. Version 1 is running again")
    }
    try check("1")
    // It starts, but one credential is missing.
    services.readable = ["blind": 4]
    XCTAssertThrowsError(try install("blind")) {
      XCTAssertTrue("\($0)".contains("cannot read all credentials"), "\($0)")
    }
    try check("1")
    XCTAssertNil(here.earlier)
  }

  /// Windows' installer can still fail, or somebody cancels it, after the new version is in use.
  func testWhatTheInstallerTakesBack() throws {
    func undo(_ version: String) throws { try here.alone { try here.undo(InstallRecord(version: version)) } }
    try install("1")
    try undo("1")
    XCTAssertEqual(try names(), ["package"])
    XCTAssertFalse(services.isRegistered)
    try undo("1")
    try install("1")
    try install("2")
    try undo("2")
    try check("1")
    // An update that failed by itself is back already, and this must not go back any further.
    services.broken = ["3"]
    XCTAssertThrowsError(try install("3"))
    try undo("3")
    try check("1")
  }

  func testAnInterruptionAnywhereCanBeRepaired() throws {
    for stage in Installer.Stage.allCases {
      try install("1")
      here.reached = { if $0 == stage { throw Installer.Interrupted() } }
      XCTAssertThrowsError(try install("2")) { XCTAssertTrue($0 is Installer.Interrupted) }
      here.reached = { _ in }
      try here.recover()
      try check(stage == .finished ? "2" : "1")
      try install("2")
      try check("2")
      XCTAssertEqual(here.earlier?.version, "1", "\(stage)")

      // Also for the first one.
      try here.uninstall()
      XCTAssertEqual(try names(), ["package"], "\(stage)")
      here.reached = { if $0 == stage { throw Installer.Interrupted() } }
      XCTAssertThrowsError(try install("1"))
      here.reached = { _ in }
      try install("1")
      try check("1")
      try here.uninstall()
    }
  }

  /// Windows does not let a running program go, but lets it have another name.
  func testAProgramThatRunsDoesNotStopAnUpdate() throws {
    try install("1")
    let program = here.bin.appendingPathComponent("tool.exe")
    try FileManager.default.copyItem(
      at: URL(fileURLWithPath: "C:\\Windows\\System32\\cmd.exe"), to: program)
    let running = Process()
    running.executableURL = program
    running.arguments = ["/c", "ping -n 60 127.0.0.1 >nul"]
    running.standardOutput = FileHandle.nullDevice
    try running.run()
    defer { running.terminate() }
    try install("2")
    try check("2")
    XCTAssertTrue(running.isRunning)
    XCTAssertEqual(try names(), ["bin", "package", "previous", "trash"])
    running.terminate()
    running.waitUntilExit()
    XCTAssertTrue(
      eventually { (try? self.here.recover()) != nil && (try? self.names().contains("trash")) == false })
  }

  /// Another program that looks at a file, such as an antivirus program. It lets others read and write the
  /// file, but not move or delete it.
  private func lookAt(_ file: URL, seconds: TimeInterval) throws {
    nonisolated(unsafe) let handle = try hold(file, sharing: 3)
    Thread {
      Thread.sleep(forTimeInterval: seconds)
      letGo(handle)
    }.start()
  }

  func testAFileThatIsInUseForAMomentStopsNothing() throws {
    try install("1")
    let program = here.bin.appendingPathComponent("secret.exe")
    here.reached = { if $0 == .stopped { try self.lookAt(program, seconds: 1) } }
    try install("2")
    try check("2")
    here.reached = { _ in }
    // Deleted with its folder, and not moved.
    try lookAt(folder.appendingPathComponent("previous/secret.exe"), seconds: 1)
    try here.uninstall()
    XCTAssertEqual(try names(), ["package"])
  }

  func testAFileThatStaysInUseStopsTheChange() throws {
    try install("1")
    let program = here.bin.appendingPathComponent("secret.exe")
    let handle = try hold(program, sharing: 3)
    here.tries = 3
    XCTAssertThrowsError(try install("2")) {
      XCTAssertTrue("\($0)".contains("Win32Error(code: 32)"), "\($0)")
      XCTAssertTrue("\($0)".contains("The earlier state is not back yet"), "\($0)")
    }
    letGo(handle)
    try here.recover()
    try check("1")
  }

  /// Windows' installer deletes these files next, and does not try again.
  func testThePackageCanBeDeletedAfterwards() throws {
    try bring("1")
    let program = here.package.appendingPathComponent("secret.exe")
    try lookAt(program, seconds: 1)
    XCTAssertThrowsError(try FileManager.default.removeItem(at: program))
    here.waitForPackage()
    XCTAssertEqual(try names("package"), ["only-1.dll", "secret.exe"])
    try FileManager.default.removeItem(at: program)
    // Somebody who never lets go does not stop it for ever.
    here.tries = 3
    let handle = try hold(here.package.appendingPathComponent("only-1.dll"), sharing: 3)
    defer { letGo(handle) }
    let start = Date()
    here.waitForPackage()
    XCTAssertLessThan(Date().timeIntervalSince(start), 1)
  }

  func testOneChangeAtATime() throws {
    try here.alone { XCTAssertThrowsError(try here.alone {}) }
    try here.alone {}
    XCTAssertEqual(try names(), [])
  }

  func testTheSearchPathKeepsEverythingElse() {
    let own = "C:\\Program Files\\secret\\bin"
    func changed(_ list: String, _ isThere: Bool) -> String? {
      SearchPath.changed(list, folder: own, isThere: isThere)
    }
    XCTAssertEqual(changed("%SystemRoot%;;C:\\a b", true), "%SystemRoot%;;C:\\a b;" + own)
    XCTAssertEqual(changed("C:\\a;", true), "C:\\a;" + own)
    XCTAssertEqual(changed("", true), own)
    for list in ["C:\\a;\(own)", "\(own.uppercased())\\;C:\\a", "\"\(own)\""] {
      XCTAssertNil(changed(list, true))
    }
    XCTAssertEqual(changed("C:\\a;\(own)\\;;C:\\b", false), "C:\\a;;C:\\b")
    XCTAssertNil(changed("C:\\a;\(own)2", false))
  }

  func testTheSearchPathKnowsItsFolderInEveryForm() throws {
    // Always there, and always with a short name.
    let own = "C:\\Program Files\\Common Files"
    let (error, short) = readText { GetShortPathNameW(wide(own), &$0, DWORD($0.count)) == 0 ? 1 : 0 }
    XCTAssertEqual(error, 0)
    XCTAssertTrue(short.contains("~"), short)
    func changed(_ list: String, _ isThere: Bool, _ folder: String = own) -> String? {
      SearchPath.changed(list, folder: folder, isThere: isThere)
    }
    let others = "%SystemRoot%;C:\\PROGRA~1;\\\\server\\a;;relative;C:\\gone\\a~1;\"C:/a b\""
    for form in [
      short, short + "\\", "\"\(short)\"", "C:/Program Files/Common Files/",
      "C:\\Program Files\\.\\x\\..\\Common Files",
      "%ProgramFiles%\\Common Files", "%SystemDrive%\\PROGRA~1\\Common Files",
    ] {
      XCTAssertNil(changed("\(others);\(form)", true), form)
      XCTAssertEqual(changed("\(others);\(form);C:\\b", false), "\(others);C:\\b", form)
    }
    XCTAssertEqual(changed(others, true), "\(others);\(own)")
    XCTAssertNil(changed(others, false))
    // An uninstallation has deleted the folder already.
    let gone = own + "\\secret-gone\\bin"
    XCTAssertEqual(changed("C:\\a;\(short)\\secret-gone\\bin", false, gone), "C:\\a")
    XCTAssertNil(changed("C:\\a;\(short)\\secret-gone\\bin2", false, gone))
  }
}

extension QuestionTests {
  func testAnAdministratorSeesHowTheServiceIs() throws {
    try add("app/key")
    try add("app/other")
    guard
      case .status(let version, _, let count) = try ServiceClient.health(name: pipeName + "Setup", owner: me)
    else { return XCTFail("No status") }
    XCTAssertEqual(version, VaultCore.version)
    let before = count
    // It counts what it can read, which is less once something is damaged.
    try Data("junk".utf8).write(to: records()[0])
    guard case .status(_, _, let after) = try ServiceClient.health(name: pipeName + "Setup", owner: me) else {
      return XCTFail("No status")
    }
    XCTAssertEqual(after, before - 1)
  }
}
