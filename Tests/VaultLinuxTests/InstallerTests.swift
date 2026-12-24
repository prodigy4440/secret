import Foundation
import VaultCore
import XCTest

@testable import VaultLinux

/// The parts of the installer that need no root. Integration/install.sh tries the whole.
final class InstallerTests: XCTestCase {
  private var folder = URL(fileURLWithPath: "/")

  override func setUpWithError() throws {
    folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
  }
  override func tearDown() { try? FileManager.default.removeItem(at: folder) }

  // MARK: The computer

  private func refusal(
    kernel: String = "6.8.0-40-generic", files: Set<String> = ["/run/systemd/system"], version: Int? = 255
  ) -> String {
    let computer = SuitableComputer(kernel: kernel, exists: { files.contains($0) }, version: { version })
    do { try computer.check() } catch { return "\(error)" }
    return ""
  }

  func testRefusesUnsuitableComputers() {
    XCTAssertEqual(refusal(), "")
    XCTAssertEqual(refusal(version: 250), "")
    XCTAssertTrue(refusal(kernel: "5.15.167.4-microsoft-standard-WSL2").contains("WSL"))
    XCTAssertTrue(refusal(files: ["/proc/sys/fs/binfmt_misc/WSLInterop"]).contains("WSL"))
    XCTAssertTrue(refusal(files: []).contains("needs systemd, which does not run"))
    XCTAssertTrue(refusal(version: 249).contains("systemd 250"))
    XCTAssertTrue(refusal(version: nil).contains("systemd 250"))
    #if !FIXTURE
      for mark in ["/run/systemd/container", "/run/.containerenv", "/.dockerenv"] {
        XCTAssertTrue(refusal(files: ["/run/systemd/system", mark]).contains("in a container"))
      }
    #endif
  }

  // MARK: Other programs

  func testAProgramMayEndWithoutReadingItsInput() throws {
    // More than fits into a pipe.
    let input = Data(repeating: 1, count: 200_000)
    XCTAssertEqual(try Command.run("/bin/true", [], input: input).status, 0)
    XCTAssertEqual(try Command.check("/bin/cat", [], input: input), input)
    XCTAssertEqual(try Command.check("/bin/cat", []), Data())
    let variables = try Command.check("/usr/bin/env", [], environment: ["A": "1", "PATH": "/tmp"])
    XCTAssertEqual(
      Set(String(decoding: variables, as: UTF8.self).split(separator: "\n")),
      ["A=1", "LC_ALL=C.UTF-8", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"])
  }

  // MARK: Newer credentials

  func testRefusesWhatANewerVersionSaved() throws {
    let file = folder.appendingPathComponent(DataFormat.name)
    XCTAssertNil(try DataFormat.found(in: folder))
    try DataFormat.take(folder)
    XCTAssertEqual(try DataFormat.found(in: folder), DataFormat.current)
    try DataFormat.take(folder)
    try DataFormat.check(folder)
    XCTAssertThrowsError(try DataFormat.check(folder, supported: DataFormat.current - 1))
    for newer in ["\(DataFormat.current + 1)\n", "", "anything", "99999999999999999999999"] {
      try Data(newer.utf8).write(to: file)
      XCTAssertThrowsError(try DataFormat.take(folder), newer) {
        XCTAssertTrue("\($0)".contains("newer version"), "\($0)")
      }
      XCTAssertEqual(try Data(contentsOf: file), Data(newer.utf8), "not changed")
    }
  }

  /// Otherwise an update that fails could not go back.
  func testRaisesTheNumberOnlyAfterTheUpdate() throws {
    final class Update: @unchecked Sendable { var isUnfinished = true }
    let update = Update()
    try DataFormat.take(folder) { update.isUnfinished }
    usleep(500_000)
    XCTAssertNil(try DataFormat.found(in: folder))
    update.isUnfinished = false
    let end = Date().addingTimeInterval(5)
    while try DataFormat.found(in: folder) == nil, Date() < end { usleep(50_000) }
    XCTAssertEqual(try DataFormat.found(in: folder), DataFormat.current)
  }

  func testDoesNotFollowALink() throws {
    let file = folder.appendingPathComponent(DataFormat.name)
    try FileManager.default.createSymbolicLink(
      at: file, withDestinationURL: URL(fileURLWithPath: "/etc/hostname"))
    XCTAssertThrowsError(try DataFormat.take(folder))
  }

  // MARK: Credentials that stay

  func testKnowsEverybodyWhoWasSetUp() throws {
    let known = folder.appendingPathComponent("known").path
    XCTAssertTrue(try Installer.vaults(in: folder.path, known: known).isEmpty)
    let user = folder.appendingPathComponent("users/1234")
    try FileManager.default.createDirectory(
      at: user.appendingPathComponent(Vault.arrivingName), withIntermediateDirectories: true)
    let found = try Installer.vaults(in: folder.path, known: known)
    XCTAssertEqual(found.map(\.user), [1234], "a new key would lock this user out")
    XCTAssertEqual(found.map(\.entries), [0])
    try FileManager.default.createDirectory(
      at: folder.appendingPathComponent("users/somebody"), withIntermediateDirectories: true)
    XCTAssertThrowsError(try Installer.vaults(in: folder.path, known: known), "never taken for nothing")
  }

  /// As with a disk that is not connected.
  func testNoticesVaultsThatAreMissing() throws {
    let data = folder.appendingPathComponent("data"), known = folder.appendingPathComponent("known")
    let user = data.appendingPathComponent("users/1234")
    func error() -> String {
      do { _ = try Installer.vaults(in: data.path, known: known.path) } catch { return "\(error)" }
      return ""
    }
    XCTAssertEqual(error(), "", "nothing was there before")
    for text in ["", "1234\n"] {
      try Data(text.utf8).write(to: known)
      XCTAssertTrue(error().contains("\(data.path) does not have all credentials"), error())
    }
    try FileManager.default.createDirectory(
      at: data.appendingPathComponent("users"), withIntermediateDirectories: true)
    XCTAssertTrue(error().contains("does not have all credentials"), "the service began again")
    try FileManager.default.createDirectory(at: user, withIntermediateDirectories: true)
    XCTAssertEqual(error(), "")
    try Data("somebody\n".utf8).write(to: known)
    XCTAssertTrue(error().contains("is damaged"), error())
  }

  func testOnlyWhatIsCertainlyMissingIsMissing() throws {
    let loop = folder.appendingPathComponent("loop").path
    XCTAssertFalse(Installer.exists(loop))
    try FileManager.default.createSymbolicLink(atPath: loop, withDestinationPath: loop)
    XCTAssertTrue(Installer.exists(loop + "/users"), "cannot be known")
    XCTAssertThrowsError(try Installer.vaults(in: loop, known: folder.path + "/known"))
  }

  // MARK: The files of a release

  private var release: URL {
    URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
      .deletingLastPathComponent().appendingPathComponent("Linux")
  }

  func testHasEveryUnitInItself() throws {
    let files = try FileManager.default.contentsOfDirectory(atPath: release.path).filter {
      !$0.hasPrefix(".")
    }
    XCTAssertEqual(Set(Installer.ownUnits.keys), Set(files))
    for (name, text) in Installer.ownUnits {
      XCTAssertEqual(try Data(contentsOf: release.appendingPathComponent(name)), Data(text), name)
    }
  }

  func testTouchesOnlyItsOwnUnits() {
    for name in [
      "secret.service", "secret.socket", "secret-web@.service", "secret-web.socket", Installer.rule,
    ] {
      XCTAssertTrue(Installer.isUnit(name), name)
    }
    for name in [
      "secretary.service", "secret.service.d", "secret.timer", "my-secret.service", "../secret.service",
    ] {
      XCTAssertFalse(Installer.isUnit(name), name)
    }
  }

  /// The units and the rule name what the installer makes. If they differed, the service would not start or
  /// nobody could approve with a finger.
  func testReleaseNamesTheSameAccount() throws {
    func text(_ name: String) throws -> String {
      try String(contentsOf: release.appendingPathComponent(name), encoding: .utf8)
    }
    let account = Installer.account
    XCTAssertTrue(try text(Installer.rule).contains("subject.user == \"\(account)\""))
    XCTAssertTrue(try text("secret.service").contains("\nUser=\(account)\nGroup=\(account)\n"))
    XCTAssertTrue(try text("secret.socket").contains("\nSocketUser=\(account)\n"))
    XCTAssertTrue(try text("secret.socket").contains("\nSocketGroup=\(Installer.group)\n"))
    XCTAssertTrue(try text("secret-web.socket").contains("\nSocketUser=\(account)\n"))
    for name in ["secret.service", "secret-web@.service"] {
      XCTAssertTrue(try text(name).contains("\nExecStart=\(Installer.program) service "))
    }
    for name in try FileManager.default.contentsOfDirectory(atPath: release.path)
    where ["service", "socket", "rules"].contains(URL(fileURLWithPath: name).pathExtension) {
      XCTAssertTrue(Installer.isUnit(name), "\(name) would not be installed")
    }
  }
}
