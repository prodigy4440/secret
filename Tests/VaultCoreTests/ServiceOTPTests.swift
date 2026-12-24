import XCTest

@testable import VaultCore
import VaultTesting
#if canImport(VaultMac)
  @testable import VaultMac
#endif

final class SealedServiceOTPTests: ServiceOTPTests {
  override var sealing: Bool { true }

  func testTheVaultIsEncrypted() { XCTAssertTrue(vault.sealing) }
}

class ServiceOTPTests: ServiceTestCase {
  private let stored =
    "otpauth://totp/secret?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=30"
  private var date = Date(timeIntervalSince1970: 1_111_111_109)

  override func setUpWithError() throws {
    try super.setUpWithError()
    service = Service(vault: vault, uptime: { self.now }, date: { self.date }, computer: PretendComputer())
    try add("site/otp", stored, rule: "otp")
    try add("site/password")
  }
  private func code(_ name: String = "site/otp", _ purpose: ServiceRequest.CodePurpose = .show)
    -> ServiceRequest
  { .code(name: name, purpose: purpose) }
  private func history() throws -> String {
    guard case .history(let data, _) = try send(.request(.history(skip: 0))) else { return "" }
    return String(decoding: data, as: UTF8.self)
  }

  func testOneApprovalGivesOneCodeAndNeverTheKey() throws {
    let challenge = try challenge(code())
    XCTAssertEqual(challenge.text, "show the current code for site/otp in the terminal")
    let proof = try proof(challenge, code())
    XCTAssertEqual(try send(.proof(proof)), .code(digits: "081804", seconds: 1))
    assertDenied(try send(.proof(proof)))
    XCTAssertEqual(
      try self.challenge(code("site/otp", .copy)).text,
      "copy the current code for site/otp to the clipboard")
    _ = try send(.cancel)
    XCTAssertEqual(
      try self.challenge(code("site/otp", .output)).text,
      "give the current code for site/otp to another program or file")
  }

  func testCodeIsMadeAfterTheApproval() throws {
    let challenge = try challenge(code())
    date = Date(timeIntervalSince1970: 1_111_111_111)
    XCTAssertEqual(
      try send(.proof(proof(challenge, code()))), .code(digits: "050471", seconds: 29))
  }

  func testRefusedOrChangedPromptGivesNothing() throws {
    var challenge = try challenge(code())
    XCTAssertEqual(try send(.cancel), .done)
    assertDenied(try send(.proof(proof(challenge, code()))))
    challenge = try self.challenge(code())
    let other = Peer(uid: alice.uid, connection: UUID())
    let rename = ServiceRequest.rename(name: "site/otp", to: "site/new")
    XCTAssertEqual(try send(.proof(proof(self.challenge(rename, from: other), rename)), from: other), .done)
    assertDenied(try send(.proof(proof(challenge, code()))))
  }

  /// Every request about an entry, tried on a code. `checkRules` lists them all, so a new request
  /// does not compile until someone decides about it there. Then it belongs here too.
  func testWhatACodeRefuses() throws {
    let url = "https://api.example.com/me"
    let action = Date(timeIntervalSince1970: date.timeIntervalSince1970.rounded(.down))
    let grant = AccessRule(
      id: UUID(), agent: .claude, workspace: Workspace(path: "/w", device: 1, inode: 1),
      name: "site/otp", url: url, minutes: 0, created: action, expires: action.addingTimeInterval(3600))
    for request: ServiceRequest in [
      read("site/otp"), read("site/password", "site/otp"),
      .read(names: ["site/otp"], purpose: .copy), .read(names: ["site/otp"], purpose: .output),
      .read(names: ["site/otp"], purpose: .move), .read(names: ["site/otp"], purpose: .run(program: "sh")),
      .protect(name: "site/otp", rule: "touch"), .protect(name: "site/otp", rule: url),
      .protect(name: "site/password", rule: "otp"), .broker(name: "site/otp"), .allow(grant),
      .compare(name: "site/otp", value: stored),
      .rotate(name: "site/otp", value: "tok_1"), .rotate(name: "site/otp", value: stored + "&issuer=a"),
      .exportValue(name: "site/otp", key: Data()), .finishMove(name: "site/otp"),
    ] {
      guard case .failed(let message, _) = try send(.request(request)) else {
        return XCTFail("Allowed \(request)")
      }
      XCTAssertFalse(message.contains("GEZDGNBV"), message)
    }
    // A rule that only names it gives no value and no code.
    let named = AccessRule(
      id: UUID(), agent: .claude, workspace: grant.workspace, name: "site/otp", url: nil, minutes: 0,
      created: action, expires: action.addingTimeInterval(3600))
    XCTAssertEqual(try approve(.allow(named)), .done)
    for how in [GrantUse.How.check, .fetch] {
      let use = GrantUse(grant: named.id, agent: .claude, workspace: grant.workspace, how: how)
      assertDenied(try send(.request(.use(use))))
    }
  }

  /// The only way a setup key can leave the service.
  func testApprovedBackupIncludesTheKey() throws {
    let export = ServiceRequest.export(login: 2, production: false, path: fullPath("/b"))
    let asked = try challenge(export)
    XCTAssertEqual(
      asked.text,
      "Export all 4 credentials (2 isolated, including 1 authenticator setup key) to \(fullPath("/b"))")
    let lock = try vault.entry("site/otp", uid: alice.uid).stored.lock
    let key = try Lock.key(keys.unlocking.publicKey, lock: lock) {
      try keys.unlocking.sharedSecretFromKeyAgreement(with: $0)
    }
    let value = ClientMessage.request(.exportValue(name: "site/otp", key: key))
    assertDenied(try send(value))
    XCTAssertEqual(try send(.proof(proof(asked, export))), .done)
    let other = Peer(uid: alice.uid, connection: UUID())
    assertDenied(try send(value, from: other))
    XCTAssertEqual(try send(value), .values([stored]))
    assertDenied(try send(value))
    // It allows nothing else.
    assertDenied(try send(.request(.read(names: ["site/otp"], purpose: .show))))
    try add("more/otp", stored, rule: "otp")
    XCTAssertTrue(try challenge(export).text.contains("including 2 authenticator setup keys)"))
  }

  func testWhatACodeAllows() throws {
    let other = stored.replacingOccurrences(of: "digits=6", with: "digits=8")
    XCTAssertEqual(try approve(.rotate(name: "site/otp", value: other)), .done)
    XCTAssertEqual(try approve(.describe(name: "site/otp", text: "new note")), .done)
    XCTAssertEqual(try approve(.rename(name: "site/otp", to: "other")), .done)
    XCTAssertEqual(try approve(code("other")), .code(digits: "07081804", seconds: 1))
    XCTAssertEqual(try approve(.delete(name: "other")), .done)
    XCTAssertEqual(try names(), ["site/password"])
  }

  func testOnlyCodesGiveCodes() throws {
    try add("site/token", "tok_1", rule: "https://api.example.com/me")
    // A password that looks like a setup key stays a password.
    try add("lookalike", stored)
    for name in ["site/password", "site/token", "lookalike", "missing"] {
      guard case .failed = try send(.request(code(name))) else { return XCTFail(name) }
    }
    for value in ["GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", stored + "\n", "value-one"] {
      assertFailed(
        try send(.request(.add(name: "bad", value: value, description: "", rule: "otp"))))
    }
    for rule in ["OTP", "otp ", "totp"] {
      assertFailed(
        try send(.request(.add(name: "bad", value: stored, description: "", rule: rule))))
    }
  }

  func testHistoryAndFilesHideCodesAndKeys() throws {
    try approve(code())
    try approve(code("site/otp", .copy))
    let text = try history()
    XCTAssertTrue(text.contains(" otp site/otp success"), text)
    XCTAssertTrue(text.contains(" otp-copy site/otp success"), text)
    XCTAssertFalse(text.contains("081804"), text)
    for file in try files() {
      let data = try Data(disk: file)
      XCTAssertNil(data.range(of: Data("GEZDGNBV".utf8)), file.path)
      XCTAssertNil(data.range(of: Data("081804".utf8)), file.path)
    }
  }
}
