import XCTest

@testable import VaultCore
import VaultTesting
#if canImport(VaultMac)
  @testable import VaultMac
#endif

final class SealedServiceLoginTests: ServiceLoginTests {
  override var sealing: Bool { true }

  func testTheVaultIsEncrypted() { XCTAssertTrue(vault.sealing) }
}

class ServiceLoginTests: ServiceTestCase {
  private let stored =
    "otpauth://totp/secret?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=30"

  private func addLogin(_ name: String, username: String? = "me@example.com", code: Bool = true) throws {
    XCTAssertEqual(
      try send(
        .request(
          .add(
            name: name + "/password", value: "value-\(name)", description: "note", rule: "touch",
            username: username))), .done)
    if code { try add(name + "/otp", stored, rule: "otp") }
  }
  private func entries() throws -> [String: IsolatedEntry] {
    guard case .entries(let entries, _, _) = try send(.request(.list(after: ""))) else { return [:] }
    return Dictionary(uniqueKeysWithValues: entries.map { ($0.name, $0) })
  }
  private func username(_ name: String) throws -> String? { try entries()[name]?.username }
  private func allow(_ name: String) throws {
    let start = Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down))
    try approve(
      .allow(
        AccessRule(
          id: UUID(), agent: .claude, workspace: Workspace(path: "/w", device: 1, inode: 1), name: name,
          url: nil, minutes: 0, created: start, expires: start.addingTimeInterval(3600))))
  }
  private func grants() throws -> [String] {
    guard case .grants(let rules, _, _) = try send(.request(.grants(after: ""))) else { return ["?"] }
    return rules.map(\.name)
  }
  private func restart() throws {
    vault = try openVault()
    service = Service(vault: vault, uptime: { self.now }, computer: PretendComputer())
  }

  // MARK: Usernames

  func testUsernameSurvivesEveryOtherChange() throws {
    try addLogin("site", code: false)
    XCTAssertEqual(try username("site/password"), "me@example.com")
    try approve(.rotate(name: "site/password", value: "value-two"))
    try approve(.describe(name: "site/password", text: "other"))
    try approve(.protect(name: "site/password", rule: "touch"))
    try approve(.rename(name: "site/password", to: "work/password"))
    XCTAssertEqual(try username("work/password"), "me@example.com")
    XCTAssertEqual(try approve(read("work/password")), .values(["value-two"]))
  }

  func testChangingTheUsername() throws {
    try add("site/password")
    let set = ServiceRequest.setUsername(name: "site/password", username: "zoé \"z\"")
    let asked = try challenge(set)
    XCTAssertEqual(asked.text, "change the username of site/password to \"zoé 'z'\"")
    XCTAssertNil(try username("site/password"))
    XCTAssertEqual(try send(.proof(proof(asked, set))), .done)
    let accent = ServiceRequest.setUsername(name: "site/password", username: "a\"\u{301}")
    XCTAssertEqual(try challenge(accent).text, "change the username of site/password to \"a'\u{301}\"")
    _ = try send(.cancel)
    XCTAssertEqual(try username("site/password"), "zoé \"z\"")
    XCTAssertEqual(try approve(read("site/password")), .values(["value-one"]))
    let remove = ServiceRequest.setUsername(name: "site/password", username: "")
    XCTAssertEqual(try challenge(remove).text, "remove the username of site/password")
    _ = try send(.cancel)
    try approve(remove)
    XCTAssertNil(try username("site/password"))
  }

  /// v0.6.0 wrote files without this detail, and must be able to read those that do not need it.
  func testEntriesWithoutAUsernameAreSavedAsBefore() throws {
    try plainOnly()
    try add("a")
    try addLogin("b", username: "", code: false)
    try addLogin("c", code: false)
    try approve(.setUsername(name: "c/password", username: ""))
    for name in ["a", "b/password", "c/password"] {
      let json = try JSONSerialization.jsonObject(with: Data(disk: entryFile(name))) as! JSON
      let details =
        try JSONSerialization.jsonObject(with: Data(base64Encoded: json["details"] as! String)!) as! JSON
      XCTAssertEqual(
        Set(details.keys), ["uid", "name", "description", "rule", "created", "modified", "revision"], name)
    }
  }

  func testChangedUsernameOnDiskIsNoticed() throws {
    try plainOnly()
    try addLogin("site", code: false)
    var json = try JSONSerialization.jsonObject(with: Data(disk: entryFile("site/password"))) as! JSON
    let details = String(decoding: Data(base64Encoded: json["details"] as! String)!, as: UTF8.self)
    XCTAssertTrue(details.contains("me@example.com"))
    json["details"] = Data(details.replacingOccurrences(of: "me@", with: "no@").utf8).base64EncodedString()
    try JSONSerialization.data(withJSONObject: json).save(to: entryFile("site/password"))
    assertFailed(try approve(read("site/password")), "damaged")
  }

  func testOnlyPasswordsHaveUsernames() throws {
    try add("token", "tok_1", rule: "https://api.example.com/me")
    try add("code", stored, rule: "otp")
    for name in ["token", "code"] {
      assertDenied(try send(.request(.setUsername(name: name, username: "me"))))
    }
    for (value, rule) in [("tok_1", "https://api.example.com/me"), (stored, "otp")] {
      assertFailed(
        try send(.request(.add(name: "n", value: value, description: "", rule: rule, username: "me"))))
    }
    try addLogin("site", code: false)
    assertDenied(
      try send(.request(.protect(name: "site/password", rule: "https://api.example.com/me"))), "username")
    for text in ["a\nb", "a\u{202E}b", String(repeating: "u", count: 1025)] {
      assertFailed(try send(.request(.setUsername(name: "site/password", username: text))), "username")
      assertFailed(
        try send(.request(.add(name: "n", value: "v", description: "", rule: "touch", username: text))),
        "username")
    }
  }

  func testUsernameIsNeverLostByLeaving() throws {
    try add("plain")
    try addLogin("site", code: false)
    assertDenied(
      try send(.request(.read(names: ["plain", "site/password"], purpose: .move))), "username")
    // The list has the username, so a backup can include it.
    XCTAssertEqual(
      try challenge(.export(login: 0, production: false, path: fullPath("/b"))).text,
      "Export all 2 credentials (2 isolated) to \(fullPath("/b"))")
    _ = try send(.cancel)
    try approve(.setUsername(name: "site/password", username: ""))
    XCTAssertEqual(
      try approve(.read(names: ["site/password"], purpose: .move)), .values(["value-site"]))
  }

  func testLongUsernamesArriveInPages() throws {
    let long = String(repeating: "\"", count: 1024)
    for number in 0..<300 {
      let reply = try send(
        .request(
          .add(name: "n\(1000 + number)", value: "v", description: "", rule: "touch", username: long)))
      XCTAssertEqual(reply, .done)
    }
    var found: [IsolatedEntry] = []
    var pages = 0
    var more = true
    while more {
      let reply = try send(.request(.list(after: found.last?.name ?? "")))
      guard case .entries(let page, _, let next) = reply, !page.isEmpty else {
        return XCTFail("\(String(describing: reply).prefix(200))")
      }
      found += page
      pages += 1
      more = next
    }
    XCTAssertEqual(found.count, 300)
    XCTAssertGreaterThan(pages, 1)
    XCTAssertTrue(found.allSatisfy { $0.username == long })
  }

  // MARK: Addresses

  private let staff = "https://sso.example.com/realms/staff/"
  private func sites(_ signIn: String...) throws -> Sites {
    try Sites(start: "https://app.example.com/", signIn: signIn.isEmpty ? [staff] : signIn)
  }
  private func sites(of name: String) throws -> Sites? { try entries()[name]?.sites }

  func testAddressesNeedAnApprovalThatNamesThem() throws {
    try addLogin("site", code: false)
    let set = ServiceRequest.setSites(name: "site/password", sites: try sites())
    guard sealing else { return assertFailed(try send(.request(set))) }
    // Whatever the mode, because it decides where the password can go.
    XCTAssertEqual(try approve(.limit(name: "site/password", to: Limits(mode: .open))), .done)
    let text = "let site/password be filled in only at \(staff), starting from https://app.example.com/"
    let asked = try challenge(set)
    XCTAssertEqual(asked.text, text)
    XCTAssertNil(try sites(of: "site/password"))
    XCTAssertEqual(try send(.proof(proof(asked, set))), .done)
    XCTAssertEqual(try sites(of: "site/password"), try sites())
    let remove = ServiceRequest.setSites(name: "site/password", sites: nil)
    let removal = try challenge(remove)
    XCTAssertEqual(removal.text, "remove the addresses of site/password")
    XCTAssertEqual(try send(.proof(proof(removal, remove))), .done)
    XCTAssertNil(try sites(of: "site/password"))
    let history = try vault.history(uid: alice.uid)
    XCTAssertFalse(String(decoding: history, as: UTF8.self).contains("example.com"))
  }

  func testAddressesSurviveEveryOtherChange() throws {
    guard sealing else { return }
    try addLogin("site")
    try approve(.setSites(name: "site/password", sites: sites()))
    try approve(.setUsername(name: "site/password", username: "other"))
    try approve(.rotate(name: "site/password", value: "value-two"))
    try approve(.describe(name: "site/password", text: "other"))
    try approve(.limit(name: "site/password", to: Limits(mode: .session, minutes: 5)))
    try approve(.renameLogin(from: "site", to: "work", code: true))
    try restart()
    XCTAssertEqual(try sites(of: "work/password"), try sites())
    XCTAssertEqual(try username("work/password"), "other")
    XCTAssertEqual(try approve(read("work/password")), .values(["value-two"]))
  }

  func testOnlyPasswordsOfLoginsHaveAddresses() throws {
    guard sealing else { return }
    try addLogin("site")
    try add("token")
    try add("web/password", "tok_1", rule: "https://api.example.com/me")
    for name in ["site/otp", "token", "web/password", "missing/password"] {
      assertFailed(try send(.request(.setSites(name: name, sites: sites()))))
      assertFailed(try send(.request(.setSites(name: name, sites: nil))))
    }
    for rule in ["https://api.example.com/me", "otp"] {
      let value = rule == "otp" ? stored : "tok_1"
      assertFailed(
        try send(
          .request(.add(name: "new/password", value: value, description: "", rule: rule, sites: sites()))),
        "addresses")
    }
    XCTAssertEqual(try names(), ["site/otp", "site/password", "token", "web/password"])
  }

  /// A program can send the service anything.
  func testTheServiceChecksAddressesItself() throws {
    guard sealing else { return }
    try addLogin("site", code: false)
    let good = try JSONEncoder().encode(sites())
    let text = String(decoding: good, as: UTF8.self).replacingOccurrences(of: "\\/", with: "/")
    for (old, new) in [
      ("https://sso", "http://sso"), ("realms/staff/", "realms/staff"), ("realms/staff/", "realms/%2e%2e/"),
      ("sso.example.com", "sso.example.com@evil.example"), ("app.example.com/", "app.example.com"),
    ] {
      let changed = text.replacingOccurrences(of: old, with: new)
      XCTAssertNotEqual(changed, text)
      let bad = try JSONDecoder().decode(Sites.self, from: Data(changed.utf8))
      assertFailed(try send(.request(.setSites(name: "site/password", sites: bad))))
      assertFailed(
        try send(
          .request(.add(name: "b/password", value: "v", description: "", rule: "touch", sites: bad))))
    }
    XCTAssertEqual(try names(), ["site/password"])
  }

  func testAddressesAreNeverLostByLeaving() throws {
    guard sealing else { return }
    try add("site/password")
    try approve(.setSites(name: "site/password", sites: sites()))
    assertDenied(try send(.request(.read(names: ["site/password"], purpose: .move))), "--start \"\"")
    assertDenied(
      try send(.request(.protect(name: "site/password", rule: "https://api.example.com/me"))),
      "--start \"\"")
    try approve(.rename(name: "site/password", to: "loose"))
    XCTAssertEqual(try sites(of: "loose"), try sites())
    assertDenied(try send(.request(.read(names: ["loose"], purpose: .move))), "ends in /password")
  }

  func testRecordsWithLaterAddressFieldsAreLeftAlone() throws {
    let details = { (sites: String) in
      let sites = sites.isEmpty ? "" : #""sites":\#(sites),"#
      return try StoredEntry.Details.decodeForTest(
        #"{"uid":501,"name":"a/password","description":"","rule":"touch",\#(sites)"created":1,"modified":1,"#
          + #""revision":"1544995E-EC78-4EE5-8E7C-05DDF49CB1AC"}"#)
    }
    XCTAssertNil(try details("").sites)
    XCTAssertEqual(
      try details(#"{"start":"https://a.example/","signIn":["https://a.example/"]}"#).sites?.start,
      "https://a.example/")
    XCTAssertThrowsError(
      try details(#"{"start":"https://a.example/","signIn":["https://a.example/"],"new":1}"#)
    ) { XCTAssertTrue($0 is NeedsNewerVersion, "\($0)") }
    for bad in [#"{"start":"https://a.example/","signIn":[]}"#, #"{"start":"http://a.example/"}"#] {
      XCTAssertThrowsError(try details(bad)) { XCTAssertTrue($0 is Damaged, "\($0)") }
    }
  }

  // MARK: Whole logins

  func testRenamingALogin() throws {
    try addLogin("site")
    try allow("site/password")
    try allow("site/otp")
    let rename = ServiceRequest.renameLogin(from: "site", to: "work/site", code: true)
    let asked = try challenge(rename)
    XCTAssertEqual(asked.text, "rename the login site to work/site")
    XCTAssertEqual(try send(.proof(proof(asked, rename))), .done)
    XCTAssertEqual(try names(), ["work/site/otp", "work/site/password"])
    let entry = try XCTUnwrap(entries()["work/site/password"])
    XCTAssertEqual(entry.username, "me@example.com")
    XCTAssertEqual(entry.description, "note")
    XCTAssertEqual(try approve(read("work/site/password")), .values(["value-site"]))
    guard case .code = try approve(.code(name: "work/site/otp", purpose: .show)) else {
      return XCTFail("No code")
    }
    XCTAssertEqual(try grants(), [])
  }

  func testDeletingALogin() throws {
    try addLogin("site")
    try addLogin("other", code: false)
    try allow("site/otp")
    let delete = ServiceRequest.deleteLogin(name: "site", code: true)
    XCTAssertEqual(try challenge(delete).text, "delete the login site, its password and its code")
    _ = try send(.cancel)
    XCTAssertEqual(try names().count, 3)
    XCTAssertEqual(try approve(delete), .done)
    XCTAssertEqual(try names(), ["other/password"])
    XCTAssertEqual(try grants(), [])
    let last = ServiceRequest.deleteLogin(name: "other", code: false)
    XCTAssertEqual(try challenge(last).text, "delete the login other and its password")
    _ = try send(.cancel)
    XCTAssertEqual(try approve(last), .done)
    XCTAssertEqual(try names(), [])
  }

  /// The caller says whether there is a code, so that nobody approves less than what happens.
  func testCallerMustKnowAboutTheCode() throws {
    try addLogin("with")
    try addLogin("without", code: false)
    for (name, code) in [("with", false), ("without", true)] {
      assertFailed(try send(.request(.deleteLogin(name: name, code: code))))
      assertFailed(try send(.request(.renameLogin(from: name, to: "new", code: code))))
    }
    // A password under that name is not part of the login, and stays.
    try add("without/otp")
    assertFailed(try send(.request(.deleteLogin(name: "without", code: true))), "added or removed")
    assertFailed(
      try send(.request(.renameLogin(from: "without", to: "new", code: true))), "added or removed")
    XCTAssertEqual(try approve(.renameLogin(from: "without", to: "new", code: false)), .done)
    XCTAssertEqual(try names(), ["new/password", "with/otp", "with/password", "without/otp"])
  }

  func testChangesDuringThePromptCancelIt() throws {
    let other = Peer(uid: alice.uid, connection: UUID())
    for request in [
      ServiceRequest.deleteLogin(name: "site", code: false),
      .renameLogin(from: "site", to: "new", code: false),
    ] {
      try addLogin("site", code: false)
      let asked = try challenge(request)
      try add("site/otp", stored, rule: "otp", from: other)
      assertFailed(try send(.proof(proof(asked, request))))
      XCTAssertEqual(try names(), ["site/otp", "site/password"])
      try approve(.deleteLogin(name: "site", code: true))
    }
    for taken in ["new/password", "new/otp"] {
      try addLogin("site")
      let request = ServiceRequest.renameLogin(from: "site", to: "new", code: true)
      let asked = try challenge(request)
      try add(taken, from: other)
      assertFailed(try send(.proof(proof(asked, request))), "already exists")
      XCTAssertEqual(try names(), [taken, "site/otp", "site/password"])
      try approve(.delete(name: taken))
      try approve(.deleteLogin(name: "site", code: true))
    }
  }

  func testTakenNamesAndOtherKinds() throws {
    try addLogin("site", code: false)
    try add("taken/otp", stored, rule: "otp")
    // The other code would silently become part of this login.
    assertFailed(try send(.request(.renameLogin(from: "site", to: "taken", code: false))), "exists")
    try add("broker/password", "tok_1", rule: "https://api.example.com/me")
    try add("code/password", stored, rule: "otp")
    for name in ["broker", "code", "missing"] {
      assertFailed(try send(.request(.deleteLogin(name: name, code: false))))
      assertFailed(try send(.request(.renameLogin(from: name, to: "new", code: false))))
    }
    for name in ["site", "a b", "", "../a", String(repeating: "n", count: 72)] {
      assertFailed(try send(.request(.renameLogin(from: "site", to: name, code: false))))
    }
  }

  func testLongestNamesFitThePrompts() throws {
    let name = String(repeating: "n", count: 71)
    let other = String(repeating: "m", count: 71)
    try addLogin(name, username: String(repeating: "é", count: 500))
    let text = String(repeating: "\u{65}\u{301}", count: 300)
    for request in [
      ServiceRequest.setUsername(name: name + "/password", username: text),
      .renameLogin(from: name, to: other, code: true), .deleteLogin(name: other, code: true),
    ] {
      XCTAssertLessThanOrEqual(try challenge(request).text.utf8.count, 200)
      _ = try send(.cancel)
      now += 100
      XCTAssertEqual(try approve(request), .done)
    }
  }

  func testCrashNeverLosesPartOfALogin() throws {
    struct Crash: Error {}
    var crashes = 0
    for stop in 1...40 {
      try addLogin("site")
      var left = stop
      vault.reached = { _ in
        left -= 1
        // Nothing more reaches the disk, as after a real crash.
        if left <= 0 { throw Crash() }
      }
      service = Service(vault: vault, uptime: { self.now }, computer: PretendComputer())
      let reply = try approve(.renameLogin(from: "site", to: "new", code: true))
      try restart()
      let found = try names()
      let complete = ["site", "new"].filter {
        found.contains($0 + "/password") && found.contains($0 + "/otp")
      }
      XCTAssertFalse(complete.isEmpty, "\(stop): \(found)")
      if reply == .done { XCTAssertEqual(found, ["new/otp", "new/password"]) } else { crashes += 1 }
      for name in complete {
        XCTAssertEqual(try username(name + "/password"), "me@example.com")
        XCTAssertEqual(try approve(read(name + "/password")), .values(["value-site"]))
      }
      for name in found { try approve(.delete(name: name)) }
      now += 100
      if left > 0 { break }
    }
    // Two files saved and two removed, in two steps each. An encrypted vault also saves two notes.
    XCTAssertEqual(crashes, sealing ? 12 : 8)
  }

  /// Such as a full disk, when the service itself keeps running.
  func testFailedRenameIsUndoneOrExplained() throws {
    struct Problem: Error {}
    try addLogin("site")
    let rename = ServiceRequest.renameLogin(from: "site", to: "new", code: true)
    for (step, number) in [(Vault.Step.written, 1), (.placed, 1), (.written, 2), (.placed, 2)] {
      var count = 0
      vault.reached = {
        count += $0 == step ? 1 : 0
        if $0 == step && count == number { throw Problem() }
      }
      service = Service(vault: vault, uptime: { self.now }, computer: PretendComputer())
      assertFailed(try approve(rename))
      XCTAssertEqual(try names(), ["site/otp", "site/password"], "\(step) \(number)")
    }
    vault.reached = { if $0 == .deleting { throw Problem() } }
    service = Service(vault: vault, uptime: { self.now }, computer: PretendComputer())
    assertFailed(try approve(rename), "secret login delete site --yes")
    try restart()
    XCTAssertEqual(try names(), ["new/otp", "new/password", "site/otp", "site/password"])
    XCTAssertEqual(try approve(.deleteLogin(name: "site", code: true)), .done)
    XCTAssertEqual(try approve(read("new/password")), .values(["value-site"]))
  }

  func testStoppedDeleteCanBeRunAgain() throws {
    struct Crash: Error {}
    try addLogin("site")
    vault.reached = { if $0 == .deleted { throw Crash() } }
    service = Service(vault: vault, uptime: { self.now }, computer: PretendComputer())
    assertFailed(try approve(.deleteLogin(name: "site", code: true)), "Run the command again")
    try restart()
    XCTAssertEqual(try names(), ["site/password"])
    XCTAssertEqual(try approve(.deleteLogin(name: "site", code: false)), .done)
    XCTAssertEqual(try names(), [])
  }

  func testHistoryNamesEveryPart() throws {
    try addLogin("site")
    try approve(.setUsername(name: "site/password", username: "secret-user"))
    try approve(.renameLogin(from: "site", to: "new", code: true))
    try approve(.deleteLogin(name: "new", code: true))
    let text = String(decoding: try vault.history(uid: alice.uid), as: UTF8.self)
    for line in [
      "username site/password", "rename site/password", "rename site/otp", "rename new/password",
      "rename new/otp", "delete new/password", "delete new/otp",
    ] { XCTAssertTrue(text.contains(" \(line) success"), line) }
    XCTAssertFalse(text.contains("secret-user"))
    XCTAssertFalse(text.contains("me@example.com"))
  }
}

extension StoredEntry.Details {
  /// As a record with these details would be read.
  fileprivate static func decodeForTest(_ text: String) throws -> StoredEntry.Details {
    let entry: [String: Any] = [
      "version": 1, "details": Data(text.utf8).base64EncodedString(), "lock": "", "box": "",
    ]
    return try StoredEntry.decode(JSONSerialization.data(withJSONObject: entry), uid: 501).details
  }
}
