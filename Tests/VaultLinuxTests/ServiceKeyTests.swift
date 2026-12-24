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
    XCTAssertNil(try ServiceKey.given([:]))
    let environment = ["CREDENTIALS_DIRECTORY": folder.path]
    XCTAssertNil(try ServiceKey.given(environment), "no chip")
    let file = folder.appendingPathComponent(ServiceKey.name)
    try Data(repeating: 7, count: 32).write(to: file)
    XCTAssertEqual(
      try ServiceKey.given(environment)?.keys(for: 1000),
      try ServiceKey(secret: Data(repeating: 7, count: 32)).keys(for: 1000))
    for wrong in [0, 31, 33] {
      try Data(repeating: 7, count: wrong).write(to: file)
      XCTAssertThrowsError(try ServiceKey.given(environment), "damaged is not the same as missing")
    }
  }

  func testAFailedStartIsExplained() {
    XCTAssertEqual(ServiceKey.problem(in: "Result=exit-code\nExecMainStatus=243\n"), ServiceKey.unopened)
    XCTAssertEqual(
      ServiceKey.problem(in: "ExecMainStatus=243\nResult=start-limit-hit\n"), ServiceKey.unopened)
    XCTAssertNil(ServiceKey.problem(in: "Result=success\nExecMainStatus=0\n"))
    XCTAssertNil(ServiceKey.problem(in: "Result=exit-code\nExecMainStatus=1\n"))
    XCTAssertNil(ServiceKey.problem(in: ""))
  }
}
