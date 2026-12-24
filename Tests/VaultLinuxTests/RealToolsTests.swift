import Foundation
import XCTest

@testable import VaultCore
@testable import VaultLinux
@testable import VaultTesting

/// The distribution's own tools and services. Integration/linux-approval/test.sh prepares a container for
/// these, and nothing else runs them.
final class RealToolsTests: XCTestCase {
  private let user = Peer(uid: 1000, connection: UUID())
  private let admin = Peer(uid: 0, connection: UUID())
  private let use = ServiceRequest.read(names: ["app/key"], purpose: .show)
  private var service: Service!
  private var approver = Approver(isAtComputer: { false })

  override func setUpWithError() throws {
    guard ProcessInfo.processInfo.environment["SECRET_TEST_TOOLS"] != nil else {
      throw XCTSkip("Not prepared")
    }
    let computer = PretendComputer()
    computer.usesTouchID = false
    computer.hasChip = false
    computer.securityKeys = [.securityKey]
    computer.present = [user.uid]
    let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    service = Service(
      vault: try Vault(root: root, files: MemoryFiles.shared, cleaning: true, sealing: true),
      web: Web(fetch: { _, _, _ in throw Failure("No network") }, send: { _, _, _, _ in .notSent }),
      clock: Service.clock, date: Date.init, maximumEntries: 10, computer: computer)
    service.costs = { _ in SavedPassphrase.Cost.minimum }
    approver.uid = user.uid
  }

  /// Nil unplugs it. Integration/linux-approval/keys.py knows the words.
  private func plug(_ number: Int, _ words: String?) throws {
    let file = "/run/keys/\(number).key"
    if let words {
      try words.write(toFile: file, atomically: true, encoding: .utf8)
    } else {
      try? FileManager.default.removeItem(atPath: file)
    }
    for _ in 0..<200
    where FileManager.default.fileExists(atPath: "/run/keys/hidraw\(number)") != (words != nil) {
      usleep(10_000)
    }
  }
  private func later(_ seconds: Double, _ work: @escaping @Sendable () -> Void) {
    DispatchQueue.global().asyncAfter(deadline: .now() + seconds, execute: work)
  }
  private func client(_ peer: Peer) -> ServiceClient {
    ServiceClient(
      clock: Service.clock, openVault: { _ in throw Failure("No chip") },
      askPassphrase: { try self.approver.askPassphrase($0) },
      exchange: { message, _ in self.service.handle(message, from: peer) })
  }
  private func change(_ change: ApprovalSetup.Change) throws {
    let code = try ApprovalSetup(client: client(user), approver: approver).propose(change)
    try ApprovalSetup(client: client(admin), approver: approver).confirm(code, for: user.uid)
  }
  private func setUpKey() throws {
    try change(.newVault)
    XCTAssertEqual(try client(user).send(.unlock(Data("a made-up passphrase".utf8))), .done)
    let add = ServiceRequest.add(name: "app/key", value: "value-one", description: "", rule: "touch")
    XCTAssertEqual(try client(user).send(.request(add)), .done)
    try change(.securityKey)
  }
  private func approve(seconds: TimeInterval = 20) throws -> ServiceMessage {
    try client(user).perform(
      use, prove: { try approver.prove($0, request: $1, seconds: seconds) }, unlock: { _, _ in Data() })
  }
  private func assertRefused(_ text: String, line: UInt = #line, _ work: () throws -> ServiceMessage) {
    XCTAssertThrowsError(try work(), line: line) {
      XCTAssertTrue("\($0)".contains(text), "\($0)", line: line)
    }
  }

  private func unplugAll() throws {
    for number in 71...72 { try plug(number, nil) }
    try "1234".write(toFile: "/run/keys/pin", atomically: true, encoding: .utf8)
  }

  func testSecurityKeys() throws {
    try unplugAll()
    let tools = try SecurityKeyTools.installed()
    XCTAssertEqual(try tools.devices(), [])
    try plug(71, "right touch")
    XCTAssertEqual(try tools.devices(), ["/dev/hidraw71"])
    try setUpKey()
    XCTAssertEqual(try approve(), .values(["value-one"]))

    // Another key is plugged in too, or alone.
    try plug(72, "other touch")
    XCTAssertEqual(try tools.devices().sorted(), ["/dev/hidraw71", "/dev/hidraw72"])
    for _ in 0..<3 { XCTAssertEqual(try approve(), .values(["value-one"])) }
    XCTAssertEqual(try tools.has(Data(count: 64), on: "/dev/hidraw72"), false)
    XCTAssertThrowsError(
      try tools.signature(of: Data(count: 32), with: Data(count: 64), on: "/dev/hidraw72", seconds: 5)
    ) {
      XCTAssertEqual($0 as? SecurityKeyTools.Problem, .otherKey)
    }
    try plug(72, nil)

    // Nobody touches it.
    try plug(71, "right")
    assertRefused("in time") { try approve(seconds: 2) }
    // Unplugged while it waits, and plugged in again.
    later(1) { try? self.plug(71, nil) }
    later(3) { try? self.plug(71, "right touch") }
    XCTAssertEqual(try approve(), .values(["value-one"]))
  }

  func testThePIN() throws {
    try unplugAll()
    try plug(71, "right touch pin always")
    try setUpKey()
    XCTAssertEqual(try approve(), .values(["value-one"]))
    // A key with a PIN that wants it only for a new credential.
    try plug(71, "right touch pin")
    XCTAssertEqual(try approve(), .values(["value-one"]))
    try plug(71, "right touch pin always")
    try "9999".write(toFile: "/run/keys/pin", atomically: true, encoding: .utf8)
    assertRefused("not the right PIN") { try approve() }
    var mode = termios()
    let file = open("/dev/tty", O_RDWR)
    XCTAssertEqual(tcgetattr(file, &mode), 0)
    XCTAssertNotEqual(mode.c_lflag & tcflag_t(ECHO), 0)
    close(file)
  }

  /// The service's account asks about another user, and libfprint's virtual reader sees a finger.
  func testFingerprints() async throws {
    let alice = try XCTUnwrap(getpwnam("alice")).pointee.pw_uid,
      bob = try XCTUnwrap(getpwnam("bob")).pointee.pw_uid
    let reader = try XCTUnwrap(FingerprintReader.installed(isAtComputer: { _ in true }))
    func touch(_ finger: String) {
      later(1.5) { try? finger.write(toFile: "/run/keys/scan", atomically: true, encoding: .utf8) }
    }
    touch("alice-finger")
    var answer = try await reader.recognises(alice, isWanted: { true })
    XCTAssertTrue(answer)
    touch("bob-finger")
    answer = try await reader.recognises(alice, isWanted: { true })
    XCTAssertFalse(answer)
    do {
      _ = try await reader.recognises(bob, isWanted: { true })
      XCTFail("bob has no finger")
    } catch { XCTAssertTrue("\(error)".contains("no finger on this computer"), "\(error)") }
    // Ended in the middle, and the reader is free again.
    let end = Date() + 1
    do {
      _ = try await reader.recognises(alice, isWanted: { Date() < end })
      XCTFail("It ended")
    } catch { XCTAssertTrue("\(error)".contains("ended"), "\(error)") }
    touch("alice-finger")
    answer = try await reader.recognises(alice, isWanted: { true })
    XCTAssertTrue(answer)
  }
}
