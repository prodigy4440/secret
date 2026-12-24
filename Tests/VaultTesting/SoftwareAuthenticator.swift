#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
import Foundation
import VaultCore

/// Stands in for a security key or Windows Hello. Exists only in tests, which can also make it answer
/// wrongly.
package final class SoftwareAuthenticator {
  package static let touched: UInt8 = 0x01, verified: UInt8 = 0x04

  package let signing = P256.Signing.PrivateKey()
  package let credential = Data(UUID().uuidString.utf8)
  package let kind: SecurityKey.Kind
  package var relyingParty = SecurityKey.relyingParty
  package var flags: UInt8
  /// Counts signatures, as most security keys do.
  package var count: UInt32 = 0

  package init(_ kind: SecurityKey.Kind = .securityKey) {
    self.kind = kind
    flags = kind == .windowsHello ? Self.touched | Self.verified : Self.touched
  }

  package var publicKey: Data { signing.publicKey.x963Representation }
  /// What the user proposes to set it up.
  package var proposal: Proposal { .signing(key: publicKey, handle: credential, kind: kind) }

  /// The answer of the device, which sees only the hash. `fido2-assert` prints the first part as a CBOR
  /// byte string, so with `58 25` in front. `WebAuthNAuthenticatorGetAssertion` returns it like this.
  package func sign(clientDataHash: Data) throws -> (authenticatorData: Data, signature: Data) {
    count += 1
    var data = Data(SHA256.hash(data: Data(relyingParty.utf8)))
    data.append(flags)
    withUnsafeBytes(of: count.bigEndian) { data.append(contentsOf: $0) }
    return (data, try signing.signature(for: data + clientDataHash).derRepresentation)
  }

  /// The answer to a request for a new credential.
  package func create() -> Data {
    var data = Data(SHA256.hash(data: Data(relyingParty.utf8)))
    // A credential follows, after the counter and the model.
    data += [flags | 0x40] + Data(count: 4 + 16)
    data += [UInt8(credential.count >> 8), UInt8(credential.count & 0xff)] + credential
    data += [0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20] + publicKey[1..<33]
    return data + [0x22, 0x58, 0x20] + publicKey[33...]
  }

  /// What a client does with a challenge. `open` makes the key for each lock.
  package func proof(
    _ challenge: Challenge, request: Data, uid: UserID, open: (Data) throws -> Data = { _ in Data() }
  ) throws -> Proof {
    let clientData = SecurityKey.clientData(
      for: try Approval.statement(challenge, request: request, uid: uid))
    let answer = try sign(clientDataHash: Data(SHA256.hash(data: clientData)))
    return Proof(
      id: challenge.id, signature: answer.signature, authenticatorData: answer.authenticatorData,
      keys: try challenge.locks.map(open))
  }

  /// The other signature that is right for the same key and data: s becomes the order of the curve
  /// minus s.
  package static func otherForm(of signature: Data) -> Data {
    let raw = [UInt8](try! P256.Signing.ECDSASignature(derRepresentation: signature).rawRepresentation)
    let order: [UInt8] = [
      0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
    ]
    var other = raw
    var borrow = 0
    for index in (0..<32).reversed() {
      let digit = Int(order[index]) - Int(raw[32 + index]) - borrow
      borrow = digit < 0 ? 1 : 0
      other[32 + index] = UInt8(digit + borrow * 256)
    }
    return try! P256.Signing.ECDSASignature(rawRepresentation: other).derRepresentation
  }
}
