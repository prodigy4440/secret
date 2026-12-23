import Foundation
import Security
import XCTest

@testable import VaultCore
@testable import VaultMac
@testable import secret

final class ProtectionTests: XCTestCase {
  func testRemovalEligibility() {
    XCTAssertNoThrow(try checkRemovable(name: "app/dev/token", rule: "touch", native: false))
    for (name, rule, native) in [
      ("app/dev", "", false), ("prod/token", "touch", false),
      ("app/PRODUCTION/key", "touch", false), ("key", "https://example.org", false),
      ("key", "touch", true),
    ] {
      XCTAssertThrowsError(try checkRemovable(name: name, rule: rule, native: native))
    }
  }

  func testSeparatedServices() throws {
    let legacy = try Store().creationAttributes("token")
    let store = Store(native: true)
    let protected = try store.creationAttributes("token")
    XCTAssertEqual(legacy[kSecAttrService as String] as? String, "local.secret.cli.v1")
    XCTAssertNil(legacy[kSecUseDataProtectionKeychain as String])
    XCTAssertNil(legacy[kSecAttrAccessControl as String])
    XCTAssertEqual(protected[kSecAttrService as String] as? String, "local.secret.native.v1")
    XCTAssertEqual(protected[kSecUseDataProtectionKeychain as String] as? Bool, true)
    XCTAssertNotNil(protected[kSecAttrAccessControl as String])
    XCTAssertNil(store.query("token")[kSecAttrAccessControl as String])
    XCTAssertNil(protected[kSecAttrSynchronizable as String])
  }
}
