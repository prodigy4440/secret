#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
import VaultTesting
import XCTest

@testable import VaultCore

/// The service with browsers. A key of a test stands in for the one of the extension.
final class BrowserTests: ServiceTestCase {
  override var sealing: Bool { true }
  private let start = "https://app.example.com/", staff = "https://sso.example.com/realms/staff/"
  private let browser = P256.Signing.PrivateKey()

  private func helper() -> Peer { Peer(uid: alice.uid, connection: UUID()) }
  private func say(_ message: BrowserMessage, from peer: Peer) throws -> ServiceMessage {
    try send(.browser(message), from: peer)
  }
  /// Like a browser that has just started the helper.
  @discardableResult
  private func connect(_ key: P256.Signing.PrivateKey? = nil, offers: Bool = false, uid: UserID? = nil) throws
    -> Peer
  {
    let key = key ?? browser, peer = Peer(uid: uid ?? alice.uid, connection: UUID())
    guard
      case .nonce(let nonce) = try say(
        .hello(key: key.publicKey.x963Representation, offers: offers), from: peer)
    else { throw Failure("No nonce") }
    let signature = try key.signature(for: Browser.statement(nonce)).rawRepresentation
    XCTAssertEqual(try say(.prove(signature), from: peer), .done)
    return peer
  }
  private func browsers() throws -> (all: [BrowserStatus], offer: Data?) {
    guard case .browsers(let all, let offer) = try send(.request(.browsers)) else { throw Failure("No list") }
    return (all, offer)
  }
  private func pair(_ name: String = "work") throws -> Peer {
    let peer = try connect(offers: true)
    XCTAssertEqual(try approve(.pairBrowser(name: name, key: XCTUnwrap(browsers().offer))), .done)
    return peer
  }
  private func addLogin(sites: Bool = true) throws {
    try add("site/password")
    guard sites else { return }
    let sites = try Sites(start: start, signIn: [staff])
    XCTAssertEqual(try approve(.setSites(name: "site/password", sites: sites)), .done)
  }
  /// Sends a message whose answer comes later.
  private func begin(_ message: ClientMessage, from peer: Peer? = nil) throws -> () throws -> ServiceMessage {
    let done = DispatchSemaphore(value: 0)
    final class Box: @unchecked Sendable { var data = Data() }
    let box = Box()
    service.handle(try Wire.encode(message), from: peer ?? alice) {
      box.data = $0
      done.signal()
    }
    return {
      guard done.wait(timeout: .now() + 10) == .success else { throw Failure("No answer") }
      return try Wire.decode(ServiceMessage.self, from: box.data)
    }
  }
  private let open = ClientMessage.request(.openInBrowser(login: "site", browser: "work"))
  /// Opens the page while the browser answers like this.
  private func check(_ report: BrowserReport, _ peer: Peer) throws -> ServiceMessage {
    let answer = try begin(open)
    guard case .browserTask(let task) = try say(.wait, from: peer) else { throw Failure("No task") }
    XCTAssertEqual(task.sites, try Sites(start: start, signIn: [staff]))
    XCTAssertEqual(try say(.report(task.id, report), from: peer), .done)
    return try answer()
  }

  // MARK: Connecting

  func testOnlyAProvedKeyCounts() throws {
    let key = browser.publicKey.x963Representation
    let other = P256.Signing.PrivateKey()
    for wrong in ["another key", "another text", "no signature"] {
      let peer = helper()
      guard case .nonce(let nonce) = try say(.hello(key: key, offers: true), from: peer) else {
        return XCTFail("No nonce")
      }
      XCTAssertNil(try browsers().offer, wrong)
      assertDenied(try say(.wait, from: peer), "proved")
      let signature: Data
      switch wrong {
      case "another key": signature = try other.signature(for: Browser.statement(nonce)).rawRepresentation
      case "another text": signature = try browser.signature(for: nonce).rawRepresentation
      default: signature = Data(count: 64)
      }
      assertDenied(try say(.prove(signature), from: peer), "prove")
      XCTAssertNil(try browsers().offer, wrong)
      assertDenied(try say(.wait, from: peer), "proved")
    }
    assertFailed(try say(.hello(key: Data(count: 65), offers: true), from: helper()), "key")
  }

  func testPairingNeedsAnApprovalAndAClick() throws {
    try connect()
    XCTAssertNil(try browsers().offer)
    let peer = try connect(offers: true)
    let key = try XCTUnwrap(browsers().offer)
    XCTAssertEqual(key, browser.publicKey.x963Representation)
    let request = ServiceRequest.pairBrowser(name: "work", key: key)
    let asked = try challenge(request)
    XCTAssertTrue(asked.text.contains("\"work\""), asked.text)
    XCTAssertEqual(try browsers().all, [])
    XCTAssertEqual(try send(.proof(proof(asked, request))), .done)
    XCTAssertEqual(try browsers().all.map(\.name), ["work"])
    XCTAssertEqual(try browsers().all.map(\.isConnected), [true])
    XCTAssertNil(try browsers().offer)
    service.disconnected(peer)
    XCTAssertEqual(try browsers().all.map(\.isConnected), [false])
    // It is known again after the service has restarted.
    vault = try openVault()
    service = Service(vault: vault, uptime: { self.now }, computer: PretendComputer())
    try connect()
    XCTAssertEqual(try browsers().all.map(\.isConnected), [true])
  }

  func testAnOfferEnds() throws {
    try connect(offers: true)
    now += 119
    XCTAssertNotNil(try browsers().offer)
    now += 2
    XCTAssertNil(try browsers().offer)
  }

  func testTheLastClickCounts() throws {
    let second = P256.Signing.PrivateKey()
    try connect(offers: true)
    now += 1
    try connect(second, offers: true)
    XCTAssertEqual(try browsers().offer, second.publicKey.x963Representation)
  }

  func testPairingChecksNamesAndKeys() throws {
    _ = try pair()
    let second = P256.Signing.PrivateKey()
    let key = second.publicKey.x963Representation
    assertFailed(try send(.request(.pairBrowser(name: "home", key: key))), "disconnected")
    let peer = try connect(second, offers: true)
    assertFailed(try send(.request(.pairBrowser(name: "WORK", key: key))), "already")
    for name in ["", "a b", "a/b", "-a", String(repeating: "a", count: 31), "a\n"] {
      assertFailed(try send(.request(.pairBrowser(name: name, key: key))), "name")
    }
    let own = browser.publicKey.x963Representation
    assertFailed(try send(.request(.pairBrowser(name: "again", key: own))), "connected already")
    // It is gone before the user approves.
    let request = ServiceRequest.pairBrowser(name: "home", key: key)
    let asked = try challenge(request)
    service.disconnected(peer)
    assertFailed(try send(.proof(proof(asked, request))), "disconnected")
    XCTAssertEqual(try browsers().all.map(\.name), ["work"])
  }

  func testUsersDoNotSeeEachOther() throws {
    _ = try pair()
    try connect(P256.Signing.PrivateKey(), offers: true, uid: bob.uid)
    XCTAssertNil(try browsers().offer)
    guard case .browsers(let all, _) = try send(.request(.browsers), from: bob) else {
      return XCTFail("No list")
    }
    XCTAssertEqual(all, [])
  }

  func testRemovingNeedsNoApproval() throws {
    try addLogin()
    let peer = try pair()
    assertFailed(try send(.request(.removeBrowser(name: "home"))), "no browser")
    let answer = try begin(open)
    XCTAssertEqual(try send(.request(.removeBrowser(name: "work")), from: helper()), .done)
    assertDenied(try answer(), "removed")
    XCTAssertEqual(try browsers().all, [])
    assertFailed(try send(open), "no browser")
    // The old click must not offer it again.
    XCTAssertNil(try browsers().offer)
    service.disconnected(peer)
  }

  func testADamagedListIsNotUsed() throws {
    try addLogin()
    _ = try pair()
    let file = try XCTUnwrap(files().first { $0.lastPathComponent == "browsers" })
    var data = try Data(disk: file)
    data[data.count - 1] ^= 1
    try data.save(to: file)
    assertFailed(try send(.request(.browsers)), "remove --all")
    assertFailed(try send(open), "damaged")
    assertFailed(try send(.request(.removeBrowser(name: "work"))), "damaged")
    XCTAssertEqual(try send(.request(.removeBrowser(name: nil))), .done)
    XCTAssertEqual(try browsers().all, [])
  }

  func testTheListIsEncrypted() throws {
    _ = try pair("findme")
    let key = browser.publicKey.x963Representation
    for file in try files() {
      let data = try Data(disk: file)
      for text in [Data("findme".utf8), key, Data(key.base64EncodedString().utf8)] {
        XCTAssertNil(data.range(of: text), file.lastPathComponent)
      }
    }
  }

  func testOnlyOnAMac() throws {
    let computer = PretendComputer()
    computer.usesTouchID = false
    service = Service(vault: vault, uptime: { self.now }, computer: computer)
    assertFailed(
      try say(.hello(key: browser.publicKey.x963Representation, offers: true), from: helper()), "Mac")
  }

  // MARK: Pages

  func testTheServiceComparesTheAddress() throws {
    try addLogin()
    let peer = try pair()
    let sso = "https://sso.example.com"
    for (address, place, host) in [
      (
        staff + "protocol/openid-connect/auth?client_id=a&state=x%2F#f", PageFound.Place.signIn,
        "sso.example.com"
      ),
      (sso + "/realms/staff", .signIn, "sso.example.com"),
      (sso + "/realms/staff-old/login", .elsewhere, "sso.example.com"),
      (sso + "/realms/other/login?next=" + staff, .elsewhere, "sso.example.com"),
      (sso + "/realms/staff/../other/", .elsewhere, "sso.example.com"),
      (sso + "/realms/staff/%2e%2e/other/", .elsewhere, "sso.example.com"),
      (sso + ":8443/realms/staff/", .elsewhere, "sso.example.com"),
      ("http://sso.example.com/realms/staff/", .elsewhere, "sso.example.com"),
      ("https://sso.example.com.evil.example/realms/staff/", .elsewhere, "sso.example.com.evil.example"),
      ("https://sso.example.com@evil.example/realms/staff/", .elsewhere, "evil.example"),
      ("https://app.example.com/home", .start, "app.example.com"),
      ("https://app.example.com.evil.example/", .elsewhere, "app.example.com.evil.example"),
      ("about:blank", .elsewhere, "a page without a usual address"),
    ] {
      let found = PageFound(place: place, host: host, forms: 1, fields: [.username, .password])
      XCTAssertEqual(
        try check(.page(address: address, forms: 1, fields: [.password, .username]), peer), .page(found),
        address)
    }
  }

  func testProblemsOfTheBrowser() throws {
    try addLogin()
    let peer = try pair()
    assertDenied(try check(.problem(.debugger), peer), "Another program")
    assertDenied(try check(.problem(.access), peer), "Click")
    for problem in [BrowserReport.Problem.closed, .slow, .failed] {
      assertFailed(try check(.problem(problem), peer))
    }
  }

  func testWhatIsMissing() throws {
    assertFailed(try send(open))
    try addLogin(sites: false)
    assertFailed(try send(open), "no addresses")
    try Disk.remove(root)
    try setUpWithError()
    try addLogin()
    assertFailed(try send(open), "no browser")
    service.disconnected(try pair())
    assertFailed(try send(open), "not connected")
  }

  func testAWaitingBrowserGetsTheTask() throws {
    try addLogin()
    let peer = try pair()
    let waiting = try begin(.browser(.wait), from: peer)
    let answer = try begin(open)
    guard case .browserTask(let task) = try waiting() else { return XCTFail("No task") }
    assertFailed(try send(open, from: helper()), "busy")
    // Only the browser that got this task can answer it, and only once.
    let report = BrowserReport.page(address: staff, forms: 1, fields: [])
    assertFailed(try say(.report(UUID(), report), from: peer))
    assertFailed(try say(.report(task.id, report), from: try connect(P256.Signing.PrivateKey())))
    XCTAssertEqual(try say(.report(task.id, report), from: peer), .done)
    guard case .page = try answer() else { return XCTFail("No page") }
    assertFailed(try say(.report(task.id, report), from: peer))
  }

  func testDisconnectingEndsBothSides() throws {
    try addLogin()
    let peer = try pair()
    let answer = try begin(open)
    service.disconnected(peer)
    assertFailed(try answer(), "disconnected")
    let again = try connect()
    let waiting = try begin(.browser(.wait), from: again)
    try connect()
    XCTAssertEqual(try waiting(), .notYet)
    assertDenied(try say(.wait, from: again), "proved")
  }

  func testWhoeverAskedIsGone() throws {
    try addLogin()
    let peer = try pair(), asker = helper()
    _ = try begin(open, from: asker)
    guard case .browserTask(let task) = try say(.wait, from: peer) else { return XCTFail("No task") }
    service.disconnected(asker)
    assertFailed(try say(.report(task.id, .problem(.failed)), from: peer), "Nobody")
    guard case .page = try check(.page(address: staff, forms: 1, fields: []), peer) else {
      return XCTFail("It must work again")
    }
  }

  func testHistoryHasNoAddress() throws {
    try addLogin()
    let peer = try pair()
    _ = try check(.page(address: staff + "?code=token", forms: 1, fields: []), peer)
    _ = try check(.problem(.debugger), peer)
    guard case .history(let data, _) = try send(.request(.history(skip: 0))) else {
      return XCTFail("No history")
    }
    let text = String(decoding: data, as: UTF8.self)
    XCTAssertTrue(text.contains("browser-pair/work service success"), text)
    XCTAssertTrue(text.contains("browser-check/work site/password success"), text)
    XCTAssertTrue(text.contains("browser-check/work site/password denied"), text)
    XCTAssertFalse(text.contains("example.com") || text.contains("token"), text)
  }
}
