import Foundation
import VaultCore
import XCTest

@testable import VaultLinux

final class ServiceKeyTests: XCTestCase {
  private var folder: URL!

  override func setUpWithError() throws {
    folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try DiskFiles().makeFolder(folder)
  }
  override func tearDown() { try? FileManager.default.removeItem(at: folder) }

  func testEveryUserHasTheirOwnKeyAndItStaysTheSame() throws {
    let key = ServiceKey(secret: Data(repeating: 7, count: 32))
    XCTAssertEqual(try key.keys(for: 1000), try key.keys(for: 1000))
    XCTAssertNotEqual(try key.keys(for: 1000).unlocking, try key.keys(for: 1001).unlocking)
    let other = ServiceKey(secret: Data(repeating: 8, count: 32))
    XCTAssertNotEqual(try key.keys(for: 1000).unlocking, try other.keys(for: 1000).unlocking)
    // Changing how it is derived would lose every vault.
    XCTAssertEqual(
      try key.keys(for: 1000).unlocking.base64EncodedString(),
      "BGpsmEhMYXUPhZZKrAXUiVlD36aSoe8KMDwsF4Z4NCBm8by95UgMfwO2C59XjpRl9nf2pzkkDePOrmzDZo18NCI=")
  }

  func testWhatSystemdGives() throws {
    XCTAssertNil(try ServiceKey.given(nil))
    XCTAssertNil(try ServiceKey.given(folder.path), "no chip")
    let file = folder.appendingPathComponent(ServiceKey.name)
    try Data(repeating: 7, count: 32).write(to: file)
    XCTAssertEqual(
      try ServiceKey.given(folder.path)?.keys(for: 1000),
      try ServiceKey(secret: Data(repeating: 7, count: 32)).keys(for: 1000))
    for wrong in [0, 31, 33] {
      try Data(repeating: 7, count: wrong).write(to: file)
      XCTAssertThrowsError(try ServiceKey.given(folder.path), "damaged is not the same as missing")
    }
  }

  /// A passphrase is only for a computer that really has no chip.
  func testAChipThatCannotBeUsedIsNotLeftOutSilently() throws {
    let file = folder.appendingPathComponent(ServiceKey.name)
    let chip = folder.appendingPathComponent("chip")
    XCTAssertEqual(
      try ServiceKey.setUp(at: file, lockedWith: "impossible", chip: chip.path),
      .passphrase("This computer has no security chip"))
    try Data().write(to: chip)
    XCTAssertThrowsError(try ServiceKey.setUp(at: file, lockedWith: "impossible", chip: chip.path)) {
      XCTAssertTrue("\($0)".contains("could not use it"), "\($0)")
    }
    XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: folder.path), ["chip"])
  }

  func testAFailedStartIsExplained() {
    XCTAssertEqual(ServiceKey.problem(in: "Result=exit-code\nExecMainStatus=243\n"), ServiceKey.unopened)
    XCTAssertEqual(
      ServiceKey.problem(in: "ExecMainStatus=243\nResult=start-limit-hit\n"), ServiceKey.unopened)
    XCTAssertTrue(ServiceKey.leftOver.contains("A key from an earlier installation is still there"))
    XCTAssertTrue(ServiceKey.leftOver.contains("\n  sudo rm /etc/credstore.encrypted/secret.index-key\n"))
    XCTAssertNil(ServiceKey.problem(in: "Result=success\nExecMainStatus=0\n"))
    XCTAssertNil(ServiceKey.problem(in: "Result=exit-code\nExecMainStatus=1\n"))
    XCTAssertNil(ServiceKey.problem(in: ""))
  }
}
