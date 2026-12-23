import XCTest

@testable import VaultCore
@testable import VaultMac
@testable import secret

final class DecoyCommandTests: XCTestCase {
  /// Until v0.8.0 is complete, a release treats this like any unknown command.
  func testReleasesDoNotKnowDecoys() throws {
    XCTAssertFalse(Platform.sealing)
    let places = Places(Store())
    let (args, login) = try places.run(["decoy", "add", "app/a"])
    XCTAssertEqual(args, ["decoy", "add", "app/a"])
    XCTAssertFalse(login)
    places.mentionAlerts()
    XCTAssertFalse(places.hasLooked)
    XCTAssertFalse(usage.contains("decoy"))
    XCTAssertFalse(commands.contains("decoy"))
  }
}
