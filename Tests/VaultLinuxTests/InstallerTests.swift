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

  func testNoLineIsTooLongForAPackageManager() {
    let text = "One two three. " + String(repeating: "made-up words ", count: 20)
    let folded = ServiceCommand.folded(text)
    XCTAssertTrue(folded.split(separator: "\n").allSatisfy { $0.count <= 64 && !$0.hasSuffix(" ") })
    XCTAssertEqual(folded.split(whereSeparator: \.isWhitespace), text.split(whereSeparator: \.isWhitespace))
    XCTAssertEqual(ServiceCommand.folded("/a/very/long/path", width: 5), "/a/very/long/path")
    XCTAssertEqual(
      ServiceCommand.folded("one two\n  sudo rm /a\nthree", width: 5), "one\ntwo\n  sudo rm /a\nthree")
  }

  // MARK: Folders of the system

  /// What an installed Fedora 42 says, with one thing changed.
  private func whoCanWrite(
    mode: mode_t = 0o775, owner: uid_t = 0, group: gid_t = 0, members: String? = "", more: String = "",
    user: String? = nil, groups: String? = "1000 10", replacing change: (String, String) = ("", ""),
    without missing: String = ""
  ) -> String? {
    func changed(_ text: String) -> String {
      change.0.isEmpty ? text : text.replacingOccurrences(of: change.0, with: change.1)
    }
    let files = [
      "/etc/shells": "/bin/sh\n/bin/bash\n/usr/bin/sh\n/usr/bin/bash\n",
      "/etc/shadow": changed(
        "root:!::0:99999:7:::\nsync:*:20159:0:99999:7:::\nshutdown:*:20159:0:99999:7:::\n"
          + "halt:*:20159:0:99999:7:::\noperator:*:20159:0:99999:7:::\nmade-up:!:20159:0:99999:7:::\n"),
      "/etc/login.defs": changed("# UID_MIN 5\nUID_MIN\t\t\t 1000\n"),
    ]
    let accounts =
      changed(
        """
        root:x:0:0:Super User:/root:/bin/bash
        sync:x:5:0:sync:/sbin:/bin/sync
        shutdown:x:6:0:shutdown:/sbin:/sbin/shutdown
        halt:x:7:0:halt:/sbin:/sbin/halt
        operator:x:11:0:operator:/root:/usr/sbin/nologin
        admin:x:1000:1000::/home/admin:/bin/bash

        """) + more
    let system = RootGroup(
      file: { $0 == missing ? nil : files[$0] },
      ask: { program, arguments in
        if program == "/usr/bin/id" { return groups }
        if arguments == ["passwd"] { return missing == "accounts" ? nil : accounts }
        return members.map { "root:x:0:\($0)\n" }
      })
    return RootGroup.problem(mode: mode, owner: owner, group: group, for: user, system)
  }

  func testOnlyRootMayChangeTheFoldersAboveTheProgram() {
    XCTAssertNil(
      whoCanWrite(mode: 0o755, members: "somebody"), "the group cannot write, so it does not matter")
    XCTAssertNil(whoCanWrite(), "Fedora's own accounts")
    XCTAssertNotNil(whoCanWrite(mode: 0o757))
    XCTAssertNotNil(whoCanWrite(mode: 0o777))
    XCTAssertNotNil(whoCanWrite(group: 10), "another group")
    XCTAssertNotNil(whoCanWrite(mode: 0o755, owner: 1000))
  }

  func testNobodyElseMayBeInTheGroupOfRoot() {
    XCTAssertNil(whoCanWrite(members: "root"))
    XCTAssertTrue(whoCanWrite(members: "root,admin")?.contains("admin") == true)
    XCTAssertTrue(whoCanWrite(members: "sync")?.contains("sync") == true, "no exception for members")
    XCTAssertNotNil(whoCanWrite(members: nil))
    XCTAssertTrue(
      whoCanWrite(more: "person:x:1001:0::/home/person:/bin/bash\n")?.contains("person") == true)
    XCTAssertNil(whoCanWrite(user: "far"))
    XCTAssertTrue(whoCanWrite(user: "far", groups: "70000 0\n")?.contains("far") == true)
    XCTAssertTrue(whoCanWrite(user: "far", groups: nil)?.contains("far") == true)
  }

  func testAccountsOfTheSystemMustBeOutOfUse() {
    let extra = "made-up:x:12:0::/:/usr/sbin/nologin\n"
    XCTAssertNil(whoCanWrite(more: extra))
    for (name, line) in [
      ("sync", "sync:x:5:0:sync:/sbin:/bin/sync"),
      ("shutdown", "shutdown:x:6:0:shutdown:/sbin:/sbin/shutdown"),
      ("halt", "halt:x:7:0:halt:/sbin:/sbin/halt"),
      ("operator", "operator:x:11:0:operator:/root:/usr/sbin/nologin"),
    ] {
      func refused(_ from: String, _ to: String) {
        XCTAssertTrue(whoCanWrite(replacing: (from, to))?.contains(name) == true, "\(name): \(to)")
      }
      var parts = line.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
      let number = parts[2], shell = parts[6]
      parts[2] = "1000"
      refused(line, parts.joined(separator: ":"))
      parts[2] = number
      for usable in ["/bin/bash", ""] {
        parts[6] = usable
        refused(line, parts.joined(separator: ":"))
      }
      parts[6] = shell
      for password in ["", "$y$j9T$made-up", "x"] { refused("\n\(name):*:", "\n\(name):\(password):") }
      refused("\n\(name):*:20159:0:99999:7:::", "")
    }
    XCTAssertNotNil(whoCanWrite(replacing: ("\t 1000", "\t 10")), "operator has 11")
    XCTAssertNil(whoCanWrite(without: "/etc/login.defs"))
    for file in ["/etc/shadow", "/etc/shells", "accounts"] {
      XCTAssertNotNil(whoCanWrite(without: file), file)
    }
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
