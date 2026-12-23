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

  func testOnlyTheNewestAlertsAreShown() {
    let alerts = (1...7).map { number in
      Notice(
        name: number == 6 ? "" : "app/\(number)",
        uses: Uses(
          count: number, first: 0, last: number * 1000, use: "run", program: number == 7 ? "sh" : nil))
    }
    func lines(
      _ count: Int, dropped: Int = 0, lost: Bool = false, unreadable: Bool = false, all: Bool = false
    ) -> [String] {
      Places.lines(
        Array(alerts.prefix(count)), dropped: dropped, lost: lost, unreadable: unreadable, all: all)
    }
    XCTAssertEqual(lines(0), [])
    XCTAssertEqual(lines(5).filter { $0.hasPrefix("ALERT") }.count, 5)
    XCTAssertFalse(lines(5).contains { $0.contains("more") })
    let some = lines(7)
    XCTAssertTrue(some[0].hasPrefix("ALERT: 7 requests for the decoy app/7, last "))
    XCTAssertTrue(some[0].contains("called \"sh\", which can be false"))
    XCTAssertTrue(some[1].hasPrefix("ALERT: a backup was requested 6 times, last "))
    XCTAssertTrue(some[4].contains("app/3"))
    XCTAssertEqual(some[5], "and 2 more. See secret decoy list")
    XCTAssertTrue(some[6].contains("secret decoy clear"))
    XCTAssertEqual(lines(7, all: true).filter { $0.hasPrefix("ALERT") }.count, 7)
    XCTAssertFalse(lines(7, all: true).contains { $0.contains("more") })
    for all in [false, true] {
      let some = lines(7, dropped: 12, all: all)
      XCTAssertEqual(some.contains("and 2 more. See secret decoy list"), !all)
      XCTAssertEqual(
        some.dropLast().last, "ALERT: 12 older requests for decoys, which are no longer listed")
    }
    XCTAssertEqual(
      lines(0, unreadable: true),
      [
        "ALERT: the alerts about decoys cannot be read now. To stop this, run secret decoy clear"
      ])
    XCTAssertEqual(lines(0, lost: true).first, "ALERT: earlier alerts about decoys were damaged")
  }
}
