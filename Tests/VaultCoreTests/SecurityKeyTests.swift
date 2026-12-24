#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
import Foundation
import XCTest

@testable import VaultCore
import VaultTesting

/// Signatures of security keys and Windows Hello, without a service.
final class SecurityKeyTests: XCTestCase {
  private let key = SoftwareAuthenticator()
  private let hello = SoftwareAuthenticator(.windowsHello)
  private let statement = Data("a made-up statement".utf8)

  private func record(_ key: SoftwareAuthenticator, kind: SecurityKey.Kind?) -> UserKeys {
    UserKeys(
      signing: key.publicKey, signingHandle: key.credential, signingKind: kind, unlocking: Data(),
      unlockingHandle: Data())
  }
  /// A correct answer. `change` alters what the device signs, and `after` what arrives.
  private func accepts(
    _ key: SoftwareAuthenticator, as kind: SecurityKey.Kind? = nil, statement: Data? = nil,
    change: (inout Data) -> Void = { _ in }, after: (inout Data, inout Data) -> Void = { _, _ in }
  ) throws -> Bool {
    let hash = Data(SHA256.hash(data: SecurityKey.clientData(for: self.statement)))
    var data = try key.sign(clientDataHash: hash).authenticatorData
    change(&data)
    var signature = try key.signing.signature(for: data + hash).derRepresentation
    after(&data, &signature)
    return Approval.isSigned(
      Proof(id: UUID(), signature: signature, authenticatorData: data, keys: []),
      statement: statement ?? self.statement, by: record(key, kind: kind ?? key.kind))
  }

  func testTheKeyOfANewCredential() throws {
    let good = key.create()
    let found = try XCTUnwrap(SecurityKey.created(good))
    XCTAssertEqual(found.key, key.publicKey)
    XCTAssertEqual(found.credential, key.credential)
    XCTAssertNil(SecurityKey.created(Data()))
    XCTAssertNil(SecurityKey.created(good.dropLast()))
    // Bytes after the end are refused, so nothing can be hidden behind a credential.
    XCTAssertNil(SecurityKey.created(good + [0]))
    // Without the user-presence (touched) bit, no credential is made, even if all else fits.
    var notTouched = good
    notTouched[32] &= ~0x01
    XCTAssertNil(SecurityKey.created(notTouched))
    let model = 37..<53, point = (good.count - 67)..<(good.count - 35), end = (good.count - 32)..<good.count
    for index in good.indices where !model.contains(index) && !(33..<37).contains(index) {
      var bad = good
      // Not the flag for a verified user, which may be there.
      bad[index] ^= index == 32 ? 0x81 : 1
      let changed = SecurityKey.created(bad)
      if (55..<55 + key.credential.count).contains(index) {
        XCTAssertNotEqual(changed?.credential, key.credential)
      } else {
        // Almost no changed point is on the curve.
        XCTAssertNil(changed, "\(index) \(point.contains(index) || end.contains(index))")
      }
    }
    key.relyingParty = "example.com"
    XCTAssertNil(SecurityKey.created(key.create()))
  }

  func testTheHashForTheTools() {
    XCTAssertEqual(
      SecurityKey.hash(of: statement), Data(SHA256.hash(data: SecurityKey.clientData(for: statement))))
  }

  func testARightAnswerIsAccepted() throws {
    for _ in 0..<50 {
      XCTAssertTrue(try accepts(key))
      XCTAssertTrue(try accepts(hello))
    }
  }

  /// Both systems hash exactly these bytes, as WebAuthn writes them.
  func testTheClientDataHasOneSpelling() {
    XCTAssertEqual(
      String(decoding: SecurityKey.clientData(for: Data("abc".utf8)), as: UTF8.self),
      #"{"type":"webauthn.get","challenge":"ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0","#
        + #""origin":"https://local.secret","crossOrigin":false}"#)
  }

  func testOnlyTheSameStatementIsAccepted() throws {
    XCTAssertFalse(try accepts(key, statement: Data("a made-up statemens".utf8)))
    XCTAssertFalse(try accepts(key, statement: Data()))
  }

  func testAnotherRelyingPartyIsRefused() throws {
    for name in ["", "local.secret.example", "Local.secret", "example.com"] {
      key.relyingParty = name
      XCTAssertFalse(try accepts(key), name)
    }
  }

  /// Every combination of flags, all of them really signed.
  func testFlags() throws {
    for flags in UInt8.min...UInt8.max {
      XCTAssertEqual(try accepts(key) { $0[32] = flags }, [0x01, 0x05].contains(flags), "\(flags)")
      XCTAssertEqual(try accepts(hello) { $0[32] = flags }, flags == 0x05, "\(flags)")
    }
  }

  func testAnyCountIsAccepted() throws {
    for count: UInt32 in [0, 0, 7, 3, .max - 1] {
      key.count = count
      XCTAssertTrue(try accepts(key))
    }
  }

  /// Really signed, but with another length than data without extensions has.
  func testOtherLengthsAreRefused() throws {
    for length in 0..<37 { XCTAssertFalse(try accepts(key) { $0 = Data($0.prefix(length)) }) }
    for more in [Data([0]), Data([0xa0]), Data(count: 37), Data(count: 5000)] {
      XCTAssertFalse(try accepts(key) { $0 += more })
      // With the flags that announce more.
      for flag: UInt8 in [0x40, 0x80, 0xc0] {
        XCTAssertFalse(
          try accepts(key) {
            $0[32] |= flag
            $0 += more
          })
      }
    }
    // As fido2-assert prints it. The client has to unwrap it.
    XCTAssertFalse(try accepts(key, after: { data, _ in data = Data([0x58, 0x25]) + data }))
  }

  func testAPieceOfALargerBufferWorks() throws {
    XCTAssertTrue(
      try accepts(
        key,
        after: { data, signature in
          data = (Data([1, 2, 3]) + data).dropFirst(3)
          signature = (Data([1, 2, 3]) + signature).dropFirst(3)
        }))
  }

  func testOnlyOneSpellingOfASignatureIsAccepted() throws {
    func number(_ bytes: Data) -> Data {
      let short = Data(bytes.drop { $0 == 0 })
      let content = short[0] > 0x7f ? [0] + short : short
      return Data([2, UInt8(content.count)]) + content
    }
    /// The same r and s, written by hand.
    func changed(_ write: @escaping (_ r: Data, _ s: Data) -> Data) throws -> Bool {
      try accepts(
        key,
        after: { _, signature in
          let raw = try! P256.Signing.ECDSASignature(derRepresentation: signature).rawRepresentation
          signature = write(Data(raw.prefix(32)), Data(raw.suffix(32)))
        })
    }
    func sequence(_ content: Data) -> Data { Data([0x30, UInt8(content.count)]) + content }
    for _ in 0..<20 {
      XCTAssertTrue(try changed { sequence(number($0) + number($1)) })
      XCTAssertFalse(try changed { sequence(number($0) + number($1)) + [0] }, "more after it")
      XCTAssertFalse(try changed { sequence(number($0) + number($1) + [5, 0]) }, "more in it")
      XCTAssertFalse(try changed { sequence(number($0)) + number($1) }, "one number outside")
      XCTAssertFalse(try changed { r, _ in sequence(number(r)) }, "one number")
      XCTAssertFalse(
        try changed {
          let content = number($0) + number($1)
          return Data([0x30, 0x81, UInt8(content.count)]) + content
        }, "a long length")
      XCTAssertFalse(
        try changed {
          var r = number($0)
          r = Data([2, r[1] + 1, 0]) + r.dropFirst(2)
          return sequence(r + number($1))
        }, "a zero in front")
      XCTAssertFalse(try changed { $0 + $1 }, "as Touch ID sends it")
      XCTAssertFalse(try changed { _, _ in Data() })
    }
    XCTAssertFalse(try accepts(key, after: { _, signature in signature.removeLast() }))
  }

  /// Without a leading zero, a large number would be negative.
  func testANegativeNumberIsRefused() throws {
    var isChecked = false
    while !isChecked {
      let isAccepted = try accepts(
        key,
        after: { _, signature in
          guard signature[3] == 33 else { return }
          isChecked = true
          signature.remove(at: 4)
          signature[3] = 32
          signature[1] -= 1
        })
      XCTAssertEqual(isAccepted, !isChecked)
    }
  }

  /// WebAuthn does not ask for the smaller of the two possible values, and devices send either.
  func testBothValuesOfSAreAccepted() throws {
    XCTAssertTrue(
      try accepts(
        key, after: { _, signature in signature = SoftwareAuthenticator.otherForm(of: signature) }))
  }

  func testAnotherKeyIsRefused() throws {
    let other = SoftwareAuthenticator()
    let clientData = SecurityKey.clientData(for: statement)
    let answer = try key.sign(clientDataHash: Data(SHA256.hash(data: clientData)))
    let proof = Proof(
      id: UUID(), signature: answer.signature, authenticatorData: answer.authenticatorData, keys: [])
    XCTAssertTrue(Approval.isSigned(proof, statement: statement, by: record(key, kind: .securityKey)))
    XCTAssertFalse(Approval.isSigned(proof, statement: statement, by: record(other, kind: .securityKey)))
  }

  /// Even for the same key, one kind of signature never counts as another.
  func testKindsCannotBeMixed() throws {
    func isSigned(_ signature: Data, _ data: Data?, as kind: SecurityKey.Kind?) -> Bool {
      Approval.isSigned(
        Proof(id: UUID(), signature: signature, authenticatorData: data, keys: []), statement: statement,
        by: record(key, kind: kind))
    }
    let touchID = try key.signing.signature(for: statement)
    XCTAssertTrue(isSigned(touchID.rawRepresentation, nil, as: nil))
    let clientData = SecurityKey.clientData(for: statement)
    let answer = try key.sign(clientDataHash: Data(SHA256.hash(data: clientData)))
    let raw = try P256.Signing.ECDSASignature(derRepresentation: answer.signature).rawRepresentation
    XCTAssertTrue(isSigned(answer.signature, answer.authenticatorData, as: .securityKey))
    for kind: SecurityKey.Kind in [.securityKey, .windowsHello] {
      for signature in [touchID.rawRepresentation, touchID.derRepresentation] {
        XCTAssertFalse(isSigned(signature, nil, as: kind))
        XCTAssertFalse(isSigned(signature, answer.authenticatorData, as: kind))
      }
      XCTAssertFalse(isSigned(answer.signature, nil, as: kind))
    }
    for signature in [answer.signature, raw, touchID.rawRepresentation] {
      XCTAssertFalse(isSigned(signature, answer.authenticatorData, as: nil))
    }
    XCTAssertFalse(isSigned(raw, nil, as: nil))
    XCTAssertFalse(
      isSigned(answer.signature, answer.authenticatorData, as: .windowsHello), "no PIN or finger")
  }

  func testNoChangedByteIsAccepted() throws {
    for key in [key, hello] {
      let clientData = SecurityKey.clientData(for: statement)
      let answer = try key.sign(clientDataHash: Data(SHA256.hash(data: clientData)))
      let good = [answer.authenticatorData, answer.signature, statement, key.publicKey]
      func isAccepted(_ parts: [Data]) -> Bool {
        Approval.isSigned(
          Proof(id: UUID(), signature: parts[1], authenticatorData: parts[0], keys: []),
          statement: parts[2],
          by: UserKeys(
            signing: parts[3], signingHandle: Data(), signingKind: key.kind, unlocking: Data(),
            unlockingHandle: Data()))
      }
      XCTAssertTrue(isAccepted(good))
      for part in good.indices {
        for index in good[part].indices {
          for change: UInt8 in [0x01, 0x80, 0xff] {
            var parts = good
            parts[part][index] ^= change
            XCTAssertFalse(isAccepted(parts), "part \(part), byte \(index)")
          }
          var shorter = good, longer = good
          shorter[part].remove(at: index)
          longer[part].insert(good[part][index] ^ 1, at: index)
          XCTAssertFalse(isAccepted(shorter), "part \(part), without byte \(index)")
          XCTAssertFalse(isAccepted(longer), "part \(part), one more at \(index)")
        }
      }
    }
  }

  func testOnlyAPointOnTheCurveIsAKey() {
    XCTAssertTrue(SecurityKey.isKey(key.publicKey))
    XCTAssertFalse(SecurityKey.isKey(key.signing.publicKey.compressedRepresentation))
    XCTAssertFalse(SecurityKey.isKey(key.signing.publicKey.rawRepresentation))
    XCTAssertFalse(SecurityKey.isKey(Data([4]) + Data(count: 64)))
    XCTAssertFalse(SecurityKey.isKey(Data(count: 65)))
    XCTAssertFalse(SecurityKey.isKey(Data([0])))
    XCTAssertFalse(SecurityKey.isKey(Data()))
    XCTAssertFalse(SecurityKey.isKey(P384.Signing.PrivateKey().publicKey.x963Representation))
    var off = key.publicKey
    off[64] ^= 1
    XCTAssertFalse(SecurityKey.isKey(off))
    // The same point with another first byte, which some libraries accept.
    var hybrid = key.publicKey
    hybrid[0] = 6 + (hybrid[64] & 1)
    XCTAssertFalse(SecurityKey.isKey(hybrid))
  }

  /// A Mac's messages stay the same to the byte, and an older version refuses the new ones.
  func testMessagesOfAMacDoNotChange() throws {
    let id = UUID(uuidString: "00000000-0000-0000-0000-000000000001")!
    func text(_ message: ClientMessage) throws -> String {
      String(decoding: try Wire.encode(message), as: UTF8.self)
    }
    XCTAssertEqual(
      try text(.proof(Proof(id: id, signature: Data([1]), keys: []))),
      #"{"body":{"proof":{"_0":{"id":"00000000-0000-0000-0000-000000000001","keys":[],"signature":"AQ=="}}},"version":1}"#
    )
    XCTAssertEqual(
      try text(.request(.propose(.signing(key: Data([1]), handle: Data([2]))))),
      #"{"body":{"request":{"_0":{"propose":{"_0":{"signing":{"handle":"Ag==","key":"AQ=="}}}}}},"version":1}"#
    )
    let old = Challenge(
      id: id, text: "t", nonce: Data([1]), expires: 1, signingHandle: Data([2]), unlockingHandle: Data([3]),
      locks: [])
    XCTAssertEqual(
      String(decoding: try Wire.encode(old), as: UTF8.self),
      #"{"body":{"expires":1,"id":"00000000-0000-0000-0000-000000000001","locks":[],"nonce":"AQ==","#
        + #""signingHandle":"Ag==","takesPassphrase":false,"text":"t","unlockingHandle":"Aw=="},"version":1}"#
    )
    XCTAssertEqual(
      String(
        decoding: try Record.encode(Settings(signing: Data([1]), signingHandle: Data([2]))), as: UTF8.self),
      #"{"mode":"ask","signing":"AQ==","signingHandle":"Ag=="}"#)
    let user = UserKeys(
      signing: Data([1]), signingHandle: Data([2]), unlocking: Data([3]), unlockingHandle: Data([4]))
    XCTAssertEqual(
      String(decoding: try Record.encode(user), as: UTF8.self),
      #"{"signing":"AQ==","signingHandle":"Ag==","unlocking":"Aw==","unlockingHandle":"BA=="}"#)
  }
}
