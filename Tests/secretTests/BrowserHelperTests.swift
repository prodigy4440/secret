import CryptoKit
import XCTest

@testable import VaultCore
@testable import VaultMac
@testable import secret

final class BrowserHelperTests: XCTestCase {
  private let input = Pipe(), output = Pipe()

  private func frame(_ json: JSON) throws -> Data {
    let body = try JSONSerialization.data(withJSONObject: json)
    return withUnsafeBytes(of: UInt32(body.count)) { Data($0) } + body
  }
  private func say(_ json: JSON) throws { try input.fileHandleForWriting.write(contentsOf: frame(json)) }
  private func hear() throws -> JSON {
    let file = output.fileHandleForReading
    let head = try XCTUnwrap(file.read(upToCount: 4))
    let length = Int(head.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) })
    return try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap(file.read(upToCount: length))) as? JSON)
  }
  private func helper(
    ended: @escaping @Sendable () -> Void = {}, _ send: @escaping (ClientMessage) throws -> ServiceMessage
  ) -> BrowserHelper {
    BrowserHelper(
      input: input.fileHandleForReading, output: output.fileHandleForWriting, ended: ended, send: send)
  }

  func testPassesMessagesOn() throws {
    let sites = try Sites(start: "https://a.example/", signIn: ["https://b.example/x/"])
    let id = UUID()
    let fill = BrowserFill(
      address: "https://b.example/x/", target: "https://b.example/x/go",
      values: [BrowserFill.Value(field: .password, text: "pä\"ss")])
    let steps = [
      BrowserTask(id: id, step: .open(sites, keeps: true)), BrowserTask(id: id, step: .fill(fill)),
      BrowserTask(id: id, step: .close),
    ]
    var heard: [ClientMessage] = []
    try say(["type": "hello", "version": 1, "key": Data([1]).base64EncodedString(), "offers": true])
    try say(["type": "proof", "signature": Data([2]).base64EncodedString()])
    try say([
      "type": "report", "id": id.uuidString, "address": "https://b.example/x/", "forms": 1,
      "fields": ["username", "other"], "target": "https://b.example/x/go",
    ])
    try say(["type": "report", "id": id.uuidString, "problem": "debugger", "submitted": true])
    try say(["type": "report", "id": id.uuidString, "closed": true])
    try input.fileHandleForWriting.close()
    var waits = 0
    try helper {
      heard.append($0)
      switch $0 {
      case .browser(.hello): return .nonce(Data([9]))
      case .browser(.wait):
        waits += 1
        return waits == 1 ? .notYet : .browserTask(steps[min(waits, 4) - 2])
      // Whoever asked has given up.
      case .browser(.report): return .failed("late", denied: false)
      default: return .done
      }
    }.run()
    XCTAssertEqual(
      heard,
      [
        .browser(.hello(key: Data([1]), offers: true)), .browser(.prove(Data([2]))), .browser(.wait),
        .browser(.wait),
        .browser(
          .report(
            id,
            .page(
              address: "https://b.example/x/", forms: 1, fields: [.username], target: "https://b.example/x/go"
            ))),
        .browser(.wait), .browser(.report(id, .problem(.debugger, submitted: true))), .browser(.wait),
        .browser(.report(id, .closed)), .browser(.wait),
      ])
    XCTAssertEqual(try hear() as NSDictionary, ["type": "nonce", "nonce": "CQ=="])
    XCTAssertEqual(try hear() as NSDictionary, ["type": "ready"])
    XCTAssertEqual(
      try hear() as NSDictionary,
      [
        "type": "open", "id": id.uuidString, "start": "https://a.example/",
        "signIn": ["https://b.example/x/"], "keep": true,
      ])
    XCTAssertEqual(
      try hear() as NSDictionary,
      [
        "type": "fill", "id": id.uuidString, "address": "https://b.example/x/",
        "target": "https://b.example/x/go", "values": [["field": "password", "text": "pä\"ss"]],
      ])
    XCTAssertEqual(try hear() as NSDictionary, ["type": "close", "id": id.uuidString])
  }

  func testRefusesWhatItDoesNotKnow() throws {
    for hello: JSON in [
      ["type": "hello", "version": 2, "key": "AQ==", "offers": true],
      ["type": "hello", "version": 1, "key": "AQ=="], ["type": "proof", "signature": "AQ=="],
    ] {
      let pipe = Pipe()
      try pipe.fileHandleForWriting.write(contentsOf: frame(hello))
      var asked = 0
      let other = BrowserHelper(
        input: pipe.fileHandleForReading, output: output.fileHandleForWriting, ended: {}
      ) { _ in
        asked += 1
        return .done
      }
      XCTAssertThrowsError(try other.run(), "\(hello)")
      XCTAssertEqual(asked, 0)
      try pipe.fileHandleForWriting.close()
    }
  }

  func testStopsIfTheServiceRefuses() throws {
    try say(["type": "hello", "version": 1, "key": "AQ==", "offers": false])
    XCTAssertThrowsError(try helper { _ in .failed("no", denied: true) }.run()) {
      XCTAssertTrue($0 is Denied)
    }
  }

  func testNoticesThatTheBrowserIsGoneWhileItWaits() throws {
    let ended = expectation(description: "ended")
    _ = helper(ended: { ended.fulfill() }) { _ in .notYet }
    // Longer than a message may be, which must not be read.
    try input.fileHandleForWriting.write(contentsOf: Data([0xff, 0xff, 0xff, 0x7f]))
    wait(for: [ended], timeout: 5)
  }

  func testOtherExtensionsAndProgramsAreRefused() {
    XCTAssertThrowsError(try BrowserHelper.serve("chrome-extension://\(String(repeating: "a", count: 32))/"))
    // This test was not started by Chrome.
    XCTAssertThrowsError(try BrowserHelper.serve("chrome-extension://\(extensionID)/")) {
      XCTAssertTrue("\($0)".contains("Google Chrome"), "\($0)")
    }
  }

  /// Chrome makes the ID from the key, so both have to be changed together.
  func testTheExtensionHasTheKnownID() throws {
    let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
      .appendingPathComponent("../../extension/manifest.json")
    let manifest = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? JSON)
    let key = try XCTUnwrap(Data(base64Encoded: XCTUnwrap(manifest["key"] as? String)))
    let letters = Array("abcdefghijklmnop")
    let id = SHA256.hash(data: key).prefix(16).flatMap { [letters[Int($0 >> 4)], letters[Int($0 & 15)]] }
    XCTAssertEqual(String(id), extensionID)
  }

  func testInstallWritesWhatChromeReads() throws {
    let home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: home) }
    XCTAssertThrowsError(try BrowserHelper.install(home: home))
    let files = home.appendingPathComponent(".local/share/secret/extension")
    try FileManager.default.createDirectory(at: files, withIntermediateDirectories: true)
    try Data("{}".utf8).write(to: files.appendingPathComponent("manifest.json"))
    try BrowserHelper.install(home: home)
    let file = home.appendingPathComponent(
      "Library/Application Support/Google/Chrome/NativeMessagingHosts/local.secret.browser.json")
    let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? JSON)
    XCTAssertEqual(json["path"] as? String, Installer.program)
    XCTAssertEqual(json["allowed_origins"] as? [String], ["chrome-extension://\(extensionID)/"])

    // A Chrome with its own folder gets the same there, and only if it is such a folder.
    let own = home.appendingPathComponent("my agent")
    try FileManager.default.createDirectory(
      at: own.appendingPathComponent("Default"), withIntermediateDirectories: true)
    XCTAssertThrowsError(try BrowserHelper.install(home: home, userData: own))
    try Data("{}".utf8).write(to: own.appendingPathComponent("Local State"))
    XCTAssertThrowsError(
      try BrowserHelper.install(home: home, userData: own.appendingPathComponent("Default")))
    try FileManager.default.removeItem(at: file)
    try BrowserHelper.install(home: home, userData: own)
    let other = own.appendingPathComponent("NativeMessagingHosts/local.secret.browser.json")
    let same = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: other)) as? NSDictionary)
    XCTAssertEqual(same, json as NSDictionary)
    XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
  }

  func testDescriptions() {
    func text(_ place: PageFound.Place, _ forms: Int) -> String {
      Places.describe(
        PageFound(place: place, host: "a.example", forms: forms, fields: [.username, .password]))
    }
    XCTAssertEqual(text(.signIn, 1), "Ready: a.example asks for username, password")
    for (place, forms) in [(PageFound.Place.signIn, 0), (.signIn, 2), (.start, 1), (.elsewhere, 1)] {
      XCTAssertTrue(text(place, forms).hasPrefix("Not usable"))
    }
    XCTAssertTrue(text(.start, 0).contains("signed in already"))
  }
}
