import Argon2
import Foundation
import XCTest

@testable import VaultCore

final class PassphraseTests: XCTestCase {
  private let text = "a made-up passphrase"
  private let quick = SavedPassphrase.Cost(memory: 65_536, passes: 3)

  /// The example for Argon2id in RFC 9106, section 5.3.
  func testPublishedValue() {
    var password = [UInt8](repeating: 1, count: 32)
    var salt = [UInt8](repeating: 2, count: 16)
    var secret = [UInt8](repeating: 3, count: 8)
    var data = [UInt8](repeating: 4, count: 12)
    var tag = [UInt8](repeating: 0, count: 32)
    let result = password.withUnsafeMutableBufferPointer { password in
      salt.withUnsafeMutableBufferPointer { salt in
        secret.withUnsafeMutableBufferPointer { secret in
          data.withUnsafeMutableBufferPointer { data in
            tag.withUnsafeMutableBufferPointer { tag in
              var context = argon2_context()
              (context.out, context.outlen) = (tag.baseAddress, 32)
              (context.pwd, context.pwdlen) = (password.baseAddress, 32)
              (context.salt, context.saltlen) = (salt.baseAddress, 16)
              (context.secret, context.secretlen) = (secret.baseAddress, 8)
              (context.ad, context.adlen) = (data.baseAddress, 12)
              (context.t_cost, context.m_cost, context.lanes, context.threads) = (3, 32, 4, 1)
              context.version = 0x13
              return argon2id_ctx(&context)
            }
          }
        }
      }
    }
    XCTAssertEqual(result, 0)
    XCTAssertEqual(
      tag.map { String(format: "%02x", $0) }.joined(),
      "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
  }

  func testOnlyTheSamePassphraseIsRight() throws {
    let saved = try SavedPassphrase(Passphrase.bytes(text), cost: quick)
    XCTAssertTrue(try saved.accepts(Passphrase.bytes(text)))
    for other in ["a made-up passphras", "A made-up passphrase", text + " ", text + "\0"] {
      XCTAssertFalse(try saved.accepts(Array(other.utf8)), other)
    }
    let again = try SavedPassphrase(Passphrase.bytes(text), cost: quick)
    XCTAssertNotEqual(again.salt, saved.salt)
    XCTAssertNotEqual(again.check, saved.check)
  }

  /// Keyboards can make the same letter in two ways.
  func testTheSameLettersAreTheSame() throws {
    XCTAssertEqual(
      try Passphrase.bytes("cafe\u{301} cafe\u{301} cafe"), try Passphrase.bytes("caf\u{e9} caf\u{e9} cafe"))
  }

  func testLength() throws {
    XCTAssertThrowsError(try Passphrase.bytes("eleven char"))
    XCTAssertNoThrow(try Passphrase.bytes("twelve chars"))
    // Characters count, not bytes.
    XCTAssertThrowsError(try Passphrase.bytes(String(repeating: "\u{1F511}", count: 11)))
    XCTAssertNoThrow(try Passphrase.bytes(String(repeating: "x", count: 1024)))
    XCTAssertThrowsError(try Passphrase.bytes(String(repeating: "x", count: 1025)))
  }

  func testCostsOutsideTheLimitsAreRefused() throws {
    for cost in [
      SavedPassphrase.Cost(memory: 65_535, passes: 3), .init(memory: 65_536, passes: 2),
      .init(memory: 524_289, passes: 3), .init(memory: 65_536, passes: 17), .init(memory: -1, passes: -1),
    ] {
      XCTAssertThrowsError(try cost.check())
      XCTAssertThrowsError(try SavedPassphrase(Passphrase.bytes(text), cost: cost))
    }
    // Also when they come from a file.
    var settings = Settings(signing: Data([1]), signingHandle: Data([1]))
    settings.passphrase = try SavedPassphrase(Passphrase.bytes(text), cost: quick)
    XCTAssertEqual(try Settings.decode(Record.encode(settings)), settings)
    settings.passphrase!.cost.passes = 1
    XCTAssertThrowsError(try Settings.decode(Record.encode(settings)))
  }

  func testTheCostGrowsUntilItIsSlowEnough() {
    func chosen(_ speed: Double) -> SavedPassphrase.Cost {
      SavedPassphrase.Cost.chosen { Double($0.memory * $0.passes) / speed }
    }
    XCTAssertEqual(chosen(1000), .init(memory: 65_536, passes: 3), "never below the minimum")
    let usual = chosen(1_500_000)
    XCTAssertGreaterThanOrEqual(Double(usual.memory * usual.passes) / 1_500_000, 0.5)
    XCTAssertLessThan(Double(usual.memory * usual.passes) / 1_500_000, 1.1)
    XCTAssertNoThrow(try chosen(1e12).check(), "never above the maximum")
    // Another computer must be able to use what this one chooses.
    for speed in [1e3, 1e6, 1e7, 1e12] {
      XCTAssertLessThanOrEqual(chosen(speed).memory * 2, SavedPassphrase.Cost.maximum.memory)
    }
  }

  func testWaits() {
    XCTAssertEqual((0...9).map(Passphrase.wait), [0, 0, 0, 60, 120, 240, 480, 900, 900, 900])
  }

  func testSuggestions() throws {
    let all = Set((0..<50).map { _ in Passphrase.suggestion() })
    XCTAssertEqual(all.count, 50)
    for one in all {
      XCTAssertNotNil(one.wholeMatch(of: #/([a-km-np-z2-9]{5}-){4}[a-km-np-z2-9]{5}/#), one)
      XCTAssertNoThrow(try Passphrase.bytes(one))
    }
  }
}
