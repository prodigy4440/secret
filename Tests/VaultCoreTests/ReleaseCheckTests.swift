import XCTest

@testable import VaultCore

final class ReleaseCheckTests: XCTestCase {
  func testParsesTag() {
    let data = Data(#"{"tag_name":"v0.8.3","name":"x"}"#.utf8)
    XCTAssertEqual(ReleaseCheck.latest(using: { _ in data }), "v0.8.3")
  }

  func testToleratesJunk() {
    for bad in ["", "{", "[]", "null", #"{"tag_name":""}"#, #"{"tag_name":1}"#, #"{"other":1}"#] {
      XCTAssertNil(ReleaseCheck.latest(using: { _ in Data(bad.utf8) }), bad)
    }
    // Oversized responses are refused.
    XCTAssertNil(ReleaseCheck.latest(using: { _ in Data(count: 1_048_577) }))
    // A fetch that fails (for example an unsafe environment) is tolerated.
    XCTAssertNil(ReleaseCheck.latest(using: { _ in throw Failure("refused") }))
  }

  func testIsNewer() {
    XCTAssertTrue(ReleaseCheck.isNewer("v0.8.4", than: "0.8.3"))
    XCTAssertTrue(ReleaseCheck.isNewer("0.9.0", than: "0.8.9"))
    XCTAssertTrue(ReleaseCheck.isNewer("v1.0.0", than: "0.9.9"))
    XCTAssertFalse(ReleaseCheck.isNewer("0.8.3", than: "0.8.3"))
    XCTAssertFalse(ReleaseCheck.isNewer("0.8.2", than: "0.8.3"))
    XCTAssertFalse(ReleaseCheck.isNewer("v0.8.3", than: "0.8.3"))
    // A non-numeric suffix does not make an equal version look newer.
    XCTAssertFalse(ReleaseCheck.isNewer("0.8.3-beta", than: "0.8.3"))
  }

  func testReport() {
    let newer = ReleaseCheck.report(current: "0.8.3", latest: "v0.8.4")
    XCTAssertEqual(newer, ReleaseCheck.VersionReport(version: "0.8.3", latest: "v0.8.4", newer: true))
    let same = ReleaseCheck.report(current: "0.8.3", latest: "v0.8.3")
    XCTAssertEqual(same, ReleaseCheck.VersionReport(version: "0.8.3", latest: "v0.8.3", newer: false))
    let unknown = ReleaseCheck.report(current: "0.8.3", latest: nil)
    XCTAssertEqual(unknown, ReleaseCheck.VersionReport(version: "0.8.3", latest: nil, newer: false))
  }

  func testDescribe() {
    XCTAssertEqual(
      ReleaseCheck.describe(current: "0.8.3", latest: "0.8.3", reason: nil), "secret 0.8.3 is the latest")
    let ahead = ReleaseCheck.describe(current: "0.8.3", latest: "v0.8.4", reason: nil)
    XCTAssertTrue(ahead.contains("a newer version is available: v0.8.4"), ahead)
    XCTAssertTrue(ahead.contains(ReleaseCheck.releasesPage), ahead)
    // An older-or-equal latest still reads as up to date.
    XCTAssertEqual(
      ReleaseCheck.describe(current: "0.8.3", latest: "0.8.2", reason: nil), "secret 0.8.3 is the latest")
    // A reason means the check could not run; it is shown verbatim.
    XCTAssertEqual(
      ReleaseCheck.describe(current: "0.8.3", latest: nil, reason: "cannot check (proxy settings in effect)"),
      "secret 0.8.3 — cannot check (proxy settings in effect)")
  }
}
