#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
import Argon2
import Foundation

package enum Passphrase {
  package static let minimum = 12

  /// Keyboards can make the same letter in different ways, so all of them become one.
  package static func bytes(_ text: String) throws -> [UInt8] {
    let bytes = Array(text.precomposedStringWithCanonicalMapping.utf8)
    guard text.count >= minimum, bytes.count <= 1024 else {
      throw Failure("Use a passphrase of \(minimum) characters or more, up to 1,024 bytes")
    }
    return bytes
  }

  /// Seconds to wait after this many wrong tries in a row.
  package static func wait(after wrong: Int) -> TimeInterval {
    let waits: [TimeInterval] = [60, 120, 240, 480, 900]
    return wrong < 3 ? 0 : waits[min(wrong - 3, waits.count - 1)]
  }

  /// 125 random bits, without letters and digits that look alike.
  package static func suggestion() -> String {
    let letters = Array("abcdefghijkmnpqrstuvwxyz23456789")
    var generator = SystemRandomNumberGenerator()
    return (0..<5).map { _ in
      String((0..<5).map { _ in letters.randomElement(using: &generator)! })
    }.joined(separator: "-")
  }
}

/// What the vault keeps to check a passphrase. The passphrase itself is never saved.
package struct SavedPassphrase: Codable, Equatable {
  package struct Cost: Codable, Equatable {
    /// In KiB.
    var memory: Int
    var passes: Int

    /// Chosen on this computer.
    package static func measured() -> Cost { chosen(seconds) }

    static func seconds(_ cost: Cost) -> TimeInterval {
      let start = Date()
      _ = try? cost.key([0], salt: Data(count: 16), label: "")
      return Date().timeIntervalSince(start)
    }

    static let minimum = Cost(memory: 65_536, passes: 3)
    /// Settings from elsewhere must not use up the memory or take minutes.
    static let maximum = Cost(memory: 524_288, passes: 16)

    func check() throws {
      guard (Self.minimum.memory...Self.maximum.memory).contains(memory),
        (Self.minimum.passes...Self.maximum.passes).contains(passes)
      else { throw Failure("The settings of the passphrase are not allowed") }
    }

    /// Slow enough that one try takes about half a second here. Memory first, because that also slows
    /// down special hardware. At most half the memory that is accepted.
    static func chosen(_ seconds: (Cost) -> TimeInterval) -> Cost {
      var cost = minimum
      var taken = seconds(cost)
      while taken < 0.5, cost.memory < 262_144 {
        cost.memory *= 2
        taken = seconds(cost)
      }
      guard taken < 0.5 else { return cost }
      let passes = Double(cost.passes) * 0.5 / max(taken, 0.001)
      cost.passes = min(maximum.passes, Int(passes.rounded(.up)))
      return cost
    }

    /// Argon2id, then a label, so that no two uses of a passphrase get the same key.
    func key(_ passphrase: [UInt8], salt: Data, label: String) throws -> Data {
      try check()
      var result = [UInt8](repeating: 0, count: 32)
      defer { Derivation.clear(&result) }
      let status = passphrase.withUnsafeBytes { passphrase in
        salt.withUnsafeBytes { salt in
          argon2id_hash_raw(
            UInt32(passes), UInt32(memory), 1, passphrase.baseAddress, passphrase.count,
            salt.baseAddress, salt.count, &result, result.count)
        }
      }
      guard status == ARGON2_OK.rawValue else { throw Failure("The passphrase could not be checked") }
      let key = HKDF<SHA256>.deriveKey(
        inputKeyMaterial: SymmetricKey(data: result), info: Data(label.utf8), outputByteCount: 32)
      return key.withUnsafeBytes { Data($0) }
    }
  }

  var cost: Cost
  let salt: Data
  /// Made from the result of Argon2id, so that the result itself can later protect a key.
  let check: Data

  init(_ passphrase: [UInt8], cost: Cost) throws {
    self.cost = cost
    salt = SymmetricKey(size: .bits128).withUnsafeBytes { Data($0) }
    check = try Self.derive(passphrase, salt: salt, cost: cost, for: Self.purpose)
  }

  func accepts(_ passphrase: [UInt8]) throws -> Bool {
    let found = try Self.derive(passphrase, salt: salt, cost: cost, for: Self.purpose)
    // Always takes the same time.
    return found.count == check.count && zip(found, check).reduce(0) { $0 | ($1.0 ^ $1.1) } == 0
  }

  private static let purpose = "local.secret.passphrase.check.v1"

  /// `purpose` gives each use a different key.
  static func derive(_ passphrase: [UInt8], salt: Data, cost: Cost, for purpose: String) throws -> Data {
    try cost.key(passphrase, salt: salt, label: purpose)
  }
}
