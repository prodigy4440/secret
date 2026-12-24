#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
import Foundation

/// Approvals signed by a FIDO2 security key, or by Windows Hello through WebAuthn. Only ES256, which is
/// ECDSA with P-256 and SHA-256. See docs/vault-format.md.
package enum SecurityKey {
  /// Saved with the key, because it decides what a signature must prove.
  package enum Kind: String, Codable, CaseIterable {
    /// A touch is enough.
    case securityKey = "security-key"
    /// Also needs a face, a finger or the PIN.
    case windowsHello = "windows-hello"

    package var name: String {
      switch self {
      case .securityKey: return "this security key"
      case .windowsHello: return "Windows Hello"
      }
    }
    /// At the start of a sentence, for one that was set up before.
    var earlier: String {
      switch self {
      case .securityKey: return "The security key"
      case .windowsHello: return "The key of Windows Hello"
      }
    }
  }

  /// The name that a credential belongs to. No website can have it, so no browser ever signs for it.
  package static let relyingParty = "local.secret"
  /// A credential's ID is at most this long.
  static let maximumID = 1023

  /// The only client data that is accepted, spelled as WebAuthn spells it. Windows gets these bytes, and
  /// `fido2-assert` their SHA-256. The service makes them again itself, so nobody sends or reads any.
  package static func clientData(for statement: Data) -> Data {
    let challenge = Data(SHA256.hash(data: statement)).base64EncodedString()
      .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
    return Data(
      (#"{"type":"webauthn.get","challenge":"\#(challenge)","origin":"https://\#(relyingParty)","#
        + #""crossOrigin":false}"#).utf8)
  }

  /// Only the long form, so that a key has one spelling. Fails for a point that is not on the curve.
  /// What the key signs of the statement. The tools of a system want only this hash.
  package static func hash(of statement: Data) -> Data {
    Data(SHA256.hash(data: clientData(for: statement)))
  }

  /// The public key and the credential's ID from the `authenticatorData` of a new credential. The encoding of
  /// a key is fixed for authenticators, so anything else is refused. Whether it works shows its first
  /// signature, which the service checks.
  package static func created(_ authenticatorData: Data) -> (key: Data, credential: Data)? {
    let data = [UInt8](authenticatorData)
    // The relying party, the flags and the counter as always, then the model and the length of the ID.
    guard data.count > 55, data[..<32].elementsEqual(SHA256.hash(data: Data(relyingParty.utf8))),
      // Touched, with a credential, and without anything after it.
      data[32] & 0xc1 == 0x41
    else { return nil }
    let end = 55 + Int(data[53]) << 8 + Int(data[54])
    // A map of five: elliptic curve, ES256, P-256, then the two halves of the point.
    let start: [UInt8] = [0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]
    let middle: [UInt8] = [0x22, 0x58, 0x20]
    guard (1...maximumID).contains(end - 55), data.count == end + 77,
      data[end..<end + 10].elementsEqual(start), data[(end + 42)..<(end + 45)].elementsEqual(middle)
    else { return nil }
    let key = Data([4]) + data[(end + 10)..<(end + 42)] + data[(end + 45)...]
    return isKey(key) ? (key, Data(data[55..<end])) : nil
  }

  static func isKey(_ key: Data) -> Bool {
    key.count == 65 && key.first == 4 && (try? P256.Signing.PublicKey(x963Representation: key)) != nil
  }

  static func isSigned(
    _ signature: Data, _ authenticatorData: Data, statement: Data, by key: Data, kind: Kind
  ) -> Bool {
    guard isAccepted([UInt8](authenticatorData), kind: kind), isKey(key),
      let key = try? P256.Signing.PublicKey(x963Representation: key),
      let parsed = try? P256.Signing.ECDSASignature(derRepresentation: signature),
      // DER has one spelling for each pair of numbers. The other possible value of s is accepted, because
      // devices send either, and an approval works only once anyway.
      parsed.derRepresentation == signature
    else { return false }
    let hash = SHA256.hash(data: clientData(for: statement))
    return key.isValidSignature(parsed, for: authenticatorData + hash)
  }

  /// The hash of the relying party, one byte of flags and a counter of 4 bytes. More follows only for a
  /// new credential or with extensions, and nobody asked for those.
  private static func isAccepted(_ data: [UInt8], kind: Kind) -> Bool {
    let touched: UInt8 = 0x01, verified: UInt8 = 0x04
    guard data.count == 37, data[..<32].elementsEqual(SHA256.hash(data: Data(relyingParty.utf8))) else {
      return false
    }
    // Every other flag is refused. One of them says that the key can be copied to other devices, so that
    // a signature would not prove that this device was touched.
    // The counter is ignored. It could only hint at a copied key, and many devices always send zero.
    switch kind {
    case .securityKey: return data[32] | verified == touched | verified
    case .windowsHello: return data[32] == touched | verified
    }
  }
}
