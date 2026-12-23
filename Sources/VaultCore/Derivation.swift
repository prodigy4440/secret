#if canImport(CommonCrypto)
  import CommonCrypto
#endif
#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
import Foundation

/// PBKDF2 with HMAC-SHA256, which protects backups. The result is always 32 bytes.
enum Derivation {
  static func key(_ password: [UInt8], salt: Data, rounds: Int) throws -> Data {
    #if canImport(CommonCrypto)
      var key = Data(count: 32)
      let status = key.withUnsafeMutableBytes { key in
        salt.withUnsafeBytes { salt in
          // Used in place, so that no second copy of the password is left behind.
          password.withUnsafeBytes { password in
            CCKeyDerivationPBKDF(
              CCPBKDFAlgorithm(kCCPBKDF2), password.bindMemory(to: CChar.self).baseAddress,
              password.count, salt.bindMemory(to: UInt8.self).baseAddress, salt.count,
              CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), UInt32(rounds),
              key.bindMemory(to: UInt8.self).baseAddress, key.count)
          }
        }
      }
      guard status == kCCSuccess else { throw Failure("Cannot derive the backup key") }
      return key
    #else
      return portable(password, salt: salt, rounds: rounds)
    #endif
  }

  /// Overwrites a password that is no longer needed.
  static func clear(_ password: inout [UInt8]) {
    #if canImport(CommonCrypto)
      password.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) }
    #else
      // The compiler may leave this out. Linux and Windows need a system call here before they
      // open real backups.
      for index in password.indices { password[index] = 0 }
    #endif
  }

  /// For systems without CommonCrypto. One block of output is all that a backup needs.
  static func portable(_ password: [UInt8], salt: Data, rounds: Int) -> Data {
    let start = HMAC<SHA256>(key: SymmetricKey(data: password))
    func next<Input: DataProtocol>(_ input: Input) -> [UInt8] {
      var code = start
      code.update(data: input)
      return Array(code.finalize())
    }
    var block = next(salt + Data([0, 0, 0, 1]))
    var key = block
    for _ in 1..<rounds {
      block = next(block)
      for index in key.indices { key[index] ^= block[index] }
    }
    return Data(key)
  }
}
