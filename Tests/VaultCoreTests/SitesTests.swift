import XCTest

@testable import VaultCore

final class SitesTests: XCTestCase {
  func testAddressesGetOneForm() throws {
    let sites = try Sites(
      start: "https://app.example.com", signIn: ["https://sso.example.com:8443/realms/staff"])
    XCTAssertEqual(sites.start, "https://app.example.com/")
    XCTAssertEqual(sites.signIn, ["https://sso.example.com:8443/realms/staff/"])
    XCTAssertEqual(
      try Sites(start: "https://a.example/login", signIn: []).signIn, ["https://a.example/login/"])
    XCTAssertEqual(try Sites(start: "https://a.example", signIn: []).signIn, ["https://a.example/"])
  }

  func testOtherSpellingsAreRefused() throws {
    let label = String(repeating: "a", count: 64)
    for address in [
      "", "/", "https://", "https:///", "http://a.example/", "HTTPS://a.example/", "ftp://a.example/",
      "https://A.example/", "https://a..example/", "https://.example/", "https://a.example./",
      "https://-a.example/", "https://a-.example/", "https://\(label).example/", "https://a_b.example/",
      "https://me@a.example/", "https://me:pw@a.example/", "https://[::1]/", "https://a.example:/",
      "https://a.example:443/", "https://a.example:0/", "https://a.example:080/",
      "https://a.example:65536/", "https://a.example/?a=b", "https://a.example/#a", "https://a.example/%2e",
      "https://a.example//b", "https://a.example/a/../b", "https://a.example/./b", "https://a.example/..",
      "https://a.example\\b/", "https://a.example/a b", "https://a.example/a\n", " https://a.example/",
      "https://ä.example/", "https://a.example/ä", "https://a.example/\u{212A}", "https://a.example/\u{37E}",
      "https://a.example/\u{202E}", "https://a.example/" + String(repeating: "a", count: 256),
    ] {
      XCTAssertThrowsError(try Sites(start: address, signIn: ["https://a.example/"]), address)
      XCTAssertThrowsError(try Sites(start: "https://a.example/", signIn: [address]), address)
    }
  }

  func testTheNumberOfAddressesIsLimited() throws {
    let many = (1...6).map { "https://a\($0).example/" }
    XCTAssertNoThrow(try Sites(start: "https://a.example/", signIn: Array(many.prefix(5))))
    XCTAssertThrowsError(try Sites(start: "https://a.example/", signIn: many))
    XCTAssertThrowsError(
      try Sites(start: "https://a.example/", signIn: ["https://a.example/b", "https://a.example/b/"]))
  }

  func testTheCommandWorksInAShell() throws {
    let sites = try Sites(start: "https://a.example/it's", signIn: ["https://b.example/$x"])
    XCTAssertEqual(
      sites.options, #"--start 'https://a.example/it'\''s' --sign-in 'https://b.example/$x/'"#)
  }
}
