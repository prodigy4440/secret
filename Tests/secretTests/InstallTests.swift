import XCTest

@testable import VaultCore
@testable import VaultMac
import VaultTesting
@testable import secret

final class InstallTests: XCTestCase {
  func testUndoRunsInReverseAndContinuesAfterErrors() {
    var order: [Int] = []
    var undo = Undo()
    undo.add { order.append(1) }
    undo.add { throw Failure("Broken") }
    undo.add { order.append(3) }
    XCTAssertEqual(undo.run(), 1)
    XCTAssertEqual(order, [3, 1])
    XCTAssertEqual(undo.run(), 0)
    XCTAssertEqual(order, [3, 1])
  }

  func testAccountIDIsFreeForUsersAndGroups() throws {
    XCTAssertEqual(try Installer.freeID(used: []), 390)
    XCTAssertEqual(try Installer.freeID(used: [390, 389, 501]), 388)
    XCTAssertThrowsError(try Installer.freeID(used: Set(200...390)))
  }

  func testLaunchFileRunsOnlyTheApprovedProgram() throws {
    let plist =
      try PropertyListSerialization.propertyList(
        from: Installer.launchFile(), format: nil) as! JSON
    XCTAssertEqual(
      Set(plist.keys),
      ["Label", "UserName", "GroupName", "ProgramArguments", "MachServices", "Umask"])
    XCTAssertEqual(plist["UserName"] as? String, "_secret")
    XCTAssertEqual(
      plist["ProgramArguments"] as? [String],
      ["/Library/Application Support/Secret/bin/secret", "service", "run"])
    XCTAssertEqual(plist["MachServices"] as? [String: Bool], ["local.secret.service": true])
  }

  func testFoldersOthersCanChangeAreRefused() throws {
    let root = FileManager.default.temporaryDirectory.resolvingSymlinksInPath()
      .appendingPathComponent(UUID().uuidString)
    let inner = root.appendingPathComponent("inner")
    try FileManager.default.createDirectory(at: inner, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: root) }
    chmod(root.path, 0o755)
    chmod(inner.path, 0o755)
    func check() throws { try Installer.checkFolders(inner.path, from: root.path, owner: getuid()) }
    XCTAssertNoThrow(try check())
    XCTAssertThrowsError(
      try Installer.checkFolders(inner.path, from: root.path, owner: getuid() + 1))
    for mode: mode_t in [0o775, 0o757] {
      chmod(root.path, mode)
      XCTAssertThrowsError(try check())
      chmod(root.path, 0o755)
    }
    // An access list can allow changes that the ordinary mode does not show.
    XCTAssertEqual(
      try Command.run("/bin/chmod", ["+a", "everyone allow add_file", inner.path]).status, 0)
    XCTAssertThrowsError(try check())
    try FileManager.default.removeItem(at: inner)
    // The target is a safe folder of ours, so only the link itself is wrong.
    let target = root.appendingPathComponent("target")
    try FileManager.default.createDirectory(at: target, withIntermediateDirectories: true)
    chmod(target.path, 0o755)
    XCTAssertNoThrow(
      try Installer.checkFolders(target.path, from: root.path, owner: getuid()))
    try FileManager.default.createSymbolicLink(at: inner, withDestinationURL: target)
    XCTAssertThrowsError(try check())
  }

  func testApprovalRecordAcceptsOnlyKnownContent() throws {
    let hash = String(repeating: "a1", count: 20)
    let other = String(repeating: "b2", count: 20)
    func record(_ format: Int = 1, hashes: [String], account: uid_t = 389) -> InstallRecord {
      InstallRecord(format: format, version: "0.6.0", hashes: hashes, account: account)
    }
    let good = record(hashes: [hash, other])
    XCTAssertEqual(try InstallRecord.decode(JSONEncoder().encode(good)), good)
    XCTAssertEqual(good.requirement, "cdhash H\"\(hash)\" or cdhash H\"\(other)\"")
    for bad in [
      record(2, hashes: [hash]), record(hashes: []), record(hashes: ["x\" or true or \""]),
      record(hashes: [hash, ""]), record(hashes: [hash], account: 0),
      record(hashes: [hash], account: 501),
    ] {
      XCTAssertThrowsError(try InstallRecord.decode(JSONEncoder().encode(bad)))
    }
  }

  func testUnhardenedProgramIsRefused() throws {
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: folder) }
    func sign(_ name: String, _ options: [String]) throws -> String {
      let copy = folder.appendingPathComponent(name).path
      try FileManager.default.copyItem(atPath: "/usr/bin/true", toPath: copy)
      XCTAssertEqual(
        try Command.run("/usr/bin/codesign", ["--force", "--sign", "-"] + options + [copy]).status, 0)
      return copy
    }
    // One hash for each processor type in the file.
    let hashes = try CodeHash.of(sign("good", ["--options", "runtime"]))
    XCTAssertEqual(hashes.map(\.count), [40, 40])
    XCTAssertEqual(Set(hashes).count, 2)
    XCTAssertThrowsError(try CodeHash.of(sign("plain", [])))
    let rights = folder.appendingPathComponent("rights.plist")
    try PropertyListSerialization.data(
      fromPropertyList: ["com.apple.security.get-task-allow": true], format: .xml, options: 0
    ).write(to: rights)
    XCTAssertThrowsError(
      try CodeHash.of(sign("debug", ["--options", "runtime", "--entitlements", rights.path])))
    XCTAssertThrowsError(try CodeHash.of("/nonexistent"))
    let changed = try sign("changed", ["--options", "runtime"])
    let file = try FileHandle(forUpdating: URL(fileURLWithPath: changed))
    try file.seek(toOffset: 20000)
    try file.write(contentsOf: Data("x".utf8))
    try file.close()
    XCTAssertThrowsError(try CodeHash.of(changed))
  }

  /// The part that runs as root before anything has been verified.
  func testOnlyTheProgramThatWasShownIsRun() throws {
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let safe = folder.appendingPathComponent("safe")
    try FileManager.default.createDirectory(at: safe, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: folder) }
    func build(_ text: String) throws -> (content: Data, requirement: String) {
      let source = folder.appendingPathComponent("\(text).c")
      let path = folder.path + "/" + text
      try Data(
        "#include <stdio.h>\nint main(int c, char **v) { printf(\"\(text) %s %s\\n\", v[1], v[2]); }".utf8
      )
      .write(to: source)
      try Command.check(
        "/usr/bin/xcrun", ["clang", "-arch", "arm64", "-arch", "x86_64", source.path, "-o", path])
      try Command.check("/usr/bin/codesign", ["--force", "--sign", "-", "--options", "runtime", path])
      let record = InstallRecord(format: 1, version: "", hashes: try CodeHash.of(path), account: 0)
      return (try Data(contentsOf: URL(fileURLWithPath: path)), record.requirement)
    }
    func run(_ content: Data, size: Int, _ requirement: String) throws -> (Int32, String) {
      let result = try Command.run(
        "/bin/sh",
        ["-c", Installer.script, "secret", safe.path, String(size), requirement, "admin-install"],
        input: content)
      XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: safe.path), [])
      return (result.status, String(decoding: result.output, as: UTF8.self))
    }
    let good = try build("good")
    let evil = try build("evil")
    var result = try run(good.content, size: good.content.count, good.requirement)
    XCTAssertEqual(result.0, 0)
    XCTAssertEqual(result.1, "good service admin-install\n")
    result = try run(evil.content, size: evil.content.count, good.requirement)
    XCTAssertNotEqual(result.0, 0)
    XCTAssertEqual(result.1, "")
    result = try run(good.content.dropLast(9000), size: good.content.count, good.requirement)
    XCTAssertNotEqual(result.0, 0)
    XCTAssertEqual(result.1, "")
    // One changed processor type is enough to refuse the whole file.
    let half = good.requirement.components(separatedBy: " or ")[0]
    result = try run(good.content, size: good.content.count, half)
    XCTAssertNotEqual(result.0, 0)
    XCTAssertEqual(result.1, "")
  }

  func testQuietCommandsHideExpectedErrors() throws {
    let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try Data().write(to: file)
    defer { try? FileManager.default.removeItem(at: file) }
    let log = open(file.path, O_WRONLY | O_APPEND)
    let saved = dup(2)
    dup2(log, 2)
    defer { close(log) }
    let noisy = try? Command.run("/bin/sh", ["-c", "echo shown >&2; exit 5"])
    let quiet = try? Command.run("/bin/sh", ["-c", "echo hidden >&2; exit 6"], quiet: true)
    dup2(saved, 2)
    close(saved)
    XCTAssertEqual(noisy?.status, 5)
    XCTAssertEqual(quiet?.status, 6)
    let text = try String(contentsOf: file, encoding: .utf8)
    XCTAssertTrue(text.contains("shown"))
    XCTAssertFalse(text.contains("hidden"))
  }

  func testCommandsPassInputAndCaptureOutput() throws {
    let echo = try Command.run("/bin/cat", [], input: Data("hello".utf8))
    XCTAssertEqual(echo.status, 0)
    XCTAssertEqual(String(decoding: echo.output, as: UTF8.self), "hello")
    XCTAssertEqual(try Command.run("/bin/sh", ["-c", "exit 7"]).status, 7)
    XCTAssertThrowsError(try Command.run("/nonexistent", []))
    XCTAssertThrowsError(try Command.check("/usr/bin/false", []))
  }
}

final class LinkTests: XCTestCase {
  var root: URL!
  var vault: Vault!
  var host: ServiceHost!
  let keys = SoftwareKeys()

  override func setUpWithError() throws {
    root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    vault = try Vault(root: root)
    try vault.enroll(keys.record, uid: getuid())
    host = ServiceHost(service: Service(vault: vault), listener: .anonymous(), requirement: nil)
    host.start()
  }
  override func tearDown() {
    host.stop()
    try? FileManager.default.removeItem(at: root)
  }

  func client() -> ServiceClient {
    ServiceClient(
      connection: NSXPCConnection(listenerEndpoint: host.listener.endpoint), requirement: nil)
  }
  func prove(_ challenge: Challenge, _ request: Data) throws -> Proof {
    try keys.proof(challenge, request: request, uid: getuid())
  }

  func testRequestsAndApprovalsCrossTheConnection() throws {
    let client = client()
    XCTAssertEqual(
      try client.perform(.add(name: "a", value: "v", description: "", rule: "touch"), prove: prove),
      .done)
    XCTAssertEqual(
      try client.perform(.read(names: ["a"], purpose: .show), prove: prove), .values(["v"]))
    XCTAssertEqual(
      try client.send(.status), .status(version: VaultCore.version, enrolled: true, entries: 1))
    XCTAssertEqual(try client.perform(.check, prove: prove), .done)
    XCTAssertThrowsError(try client.perform(.delete(name: "a")) { _, _ in throw Denied("Cancelled") })
    // Refusing on the client frees the waiting approval at once.
    XCTAssertEqual(try client.perform(.delete(name: "a"), prove: prove), .done)
    XCTAssertThrowsError(try client.perform(.delete(name: "a"), prove: prove)) {
      XCTAssertTrue($0 is Failure)
    }
  }

  func testClosingTheConnectionEndsItsApproval() throws {
    var client: ServiceClient? = client()
    _ = try client?.perform(.add(name: "a", value: "v", description: "", rule: "touch"), prove: prove)
    guard case .challenge = try client?.send(.request(.delete(name: "a"))) else {
      return XCTFail("No challenge")
    }
    client = nil
    let deadline = Date().addingTimeInterval(5)
    var history = ""
    while !history.contains("delete a denied"), Date() < deadline {
      Thread.sleep(forTimeInterval: 0.02)
      history = String(decoding: try vault.history(uid: getuid()), as: UTF8.self)
    }
    XCTAssertTrue(history.contains("delete a denied"), history)
  }

  func testIdleConnectionsCannotKeepOthersOut() throws {
    let limit = ServiceHost.maximumConnections
    let clients = (0..<limit).map { _ in client() }
    let add = ServiceRequest.add(name: "a", value: "v", description: "", rule: "touch")
    _ = try clients[0].perform(add, prove: prove)
    // The oldest one is waiting for the user, so it must stay.
    guard case .challenge = try clients[0].send(.request(.delete(name: "a"))) else {
      return XCTFail("No challenge")
    }
    for client in clients.dropFirst() { XCTAssertNoThrow(try client.send(.status)) }
    // Only a connection that was never closed may reopen what it added.
    _ = try clients[limit - 1].perform(
      .add(name: "b", value: "v", description: "", rule: "touch"), prove: prove)
    XCTAssertEqual(host.connections(uid: getuid()), limit)
    // Emergency revocation must get through, even if a program holds every connection.
    for _ in 0..<3 {
      XCTAssertEqual(try client().perform(.revoke(.all), prove: prove), .revoked(0))
      XCTAssertLessThanOrEqual(host.connections(uid: getuid()), limit)
    }
    XCTAssertEqual(try clients[0].send(.waiting), .done)
    XCTAssertNoThrow(try clients[limit - 1].perform(.reopen(name: "b"), prove: prove))
  }

  func testBusyReadersCannotKeepARevocationOut() throws {
    // Saving an entry takes a while, so everything else has to wait.
    let saving = DispatchSemaphore(value: 0)
    let finish = DispatchSemaphore(value: 0)
    host.stop()
    vault.reached = { step in
      guard step == .written else { return }
      saving.signal()
      _ = finish.wait(timeout: .now() + 20)
    }
    host = ServiceHost(service: Service(vault: vault), listener: .anonymous(), requirement: nil)
    host.start()
    let limit = ServiceHost.maximumConnections
    let all = DispatchGroup()
    let clients = (1..<limit).map { _ in client() }
    let adding = client()
    let revoking = client()
    var added: ServiceMessage?
    var revoked: ServiceMessage?
    let threads = { (work: @escaping () -> Void) in
      all.enter()
      Thread.detachNewThread {
        work()
        all.leave()
      }
    }
    threads {
      added = try? adding.send(
        .request(.add(name: "a", value: "v", description: "", rule: "touch")))
    }
    XCTAssertEqual(saving.wait(timeout: .now() + 5), .success)
    for client in clients { threads { _ = try? client.send(.request(.list(after: ""))) } }
    let deadline = Date().addingTimeInterval(5)
    while host.connections(uid: getuid()) < limit, Date() < deadline { usleep(5000) }
    XCTAssertEqual(host.connections(uid: getuid()), limit)
    usleep(200_000)
    threads { revoked = try? revoking.perform(.revoke(.all), prove: self.prove) }
    // It gets in while the service is still busy, in place of one reader.
    let soon = Date().addingTimeInterval(5)
    while host.accepted == limit, Date() < soon { usleep(5000) }
    XCTAssertEqual(host.accepted, limit + 1)
    finish.signal()
    XCTAssertEqual(all.wait(timeout: .now() + 20), .success)
    XCTAssertEqual(revoked, .revoked(0))
    // A change that is being made is never cut off.
    XCTAssertEqual(added, .done)
  }

  func testStoppedServiceIsReported() throws {
    let client = client()
    _ = try client.send(.status)
    host.stop()
    XCTAssertThrowsError(try client.send(.status))
  }
}
