#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
import Foundation

/// The setup key behind an authenticator code, with the settings that come with it (RFC 6238).
/// Errors never repeat what was typed.
package struct OTP {
  private enum Algorithm: String { case sha1 = "SHA1", sha256 = "SHA256", sha512 = "SHA512" }

  private let key: Data
  private let algorithm: Algorithm
  private let digits: Int
  private let period: Int

  /// Accepts a setup key, or an `otpauth://` address from a QR code.
  package init(input: String) throws {
    let input = input.trimmingCharacters(in: CharacterSet(charactersIn: " \t"))
    let scheme = "otpauth://"
    var settings: [String: String] = [:]
    if input.lowercased().hasPrefix(scheme) {
      settings = try Self.settings(String(input.dropFirst(scheme.count)))
    } else {
      settings["secret"] = input
    }
    key = try Self.key(settings["secret"] ?? "")
    guard let algorithm = Algorithm(rawValue: (settings["algorithm"] ?? "SHA1").uppercased()) else {
      throw Failure("Unsupported algorithm in the address. Use SHA1, SHA256 or SHA512")
    }
    self.algorithm = algorithm
    digits = try Self.number(settings["digits"] ?? "6", in: 6...8, "number of digits")
    period = try Self.number(settings["period"] ?? "30", in: 15...120, "period")
  }

  /// Reads only what `stored` writes.
  package init(stored: String) throws {
    try self.init(input: stored)
    guard self.stored.hasSameBytes(as: stored) else { throw Failure("Invalid authenticator setup key") }
  }

  /// The one form that is saved. The names of the site and account are left out.
  package var stored: String {
    "otpauth://totp/secret?secret=\(Self.base32(key))&algorithm=\(algorithm.rawValue)"
      + "&digits=\(digits)&period=\(period)"
  }

  /// The code at this moment, and for how many more seconds it is current.
  package func code(at date: Date) -> (digits: String, seconds: Int) {
    let now = UInt64(max(0, date.timeIntervalSince1970))
    let step = UInt64(period)
    let counter = withUnsafeBytes(of: (now / step).bigEndian) { Data($0) }
    let key = SymmetricKey(data: self.key)
    let hash: [UInt8]
    switch algorithm {
    case .sha1: hash = Array(HMAC<Insecure.SHA1>.authenticationCode(for: counter, using: key))
    case .sha256: hash = Array(HMAC<SHA256>.authenticationCode(for: counter, using: key))
    case .sha512: hash = Array(HMAC<SHA512>.authenticationCode(for: counter, using: key))
    }
    let start = Int(hash[hash.count - 1] & 15)
    var number = hash[start..<start + 4].reduce(UInt32(0)) { $0 << 8 | UInt32($1) } & 0x7fff_ffff
    var text = ""
    for _ in 0..<digits {
      text = String(number % 10) + text
      number /= 10
    }
    return (text, Int(step - now % step))
  }

  private static func settings(_ address: String) throws -> [String: String] {
    let parts = address.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
    let type = parts[0].prefix { $0 != "/" }.lowercased()
    guard type != "hotp" else { throw Failure("Counter-based codes (HOTP) are not supported") }
    guard type == "totp", parts.count == 2, !address.contains("#") else {
      throw Failure("Expected an address that starts with otpauth://totp/")
    }
    var found: [String: String] = [:]
    for setting in parts[1].split(separator: "&") {
      let pair = setting.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
      let name = pair[0].lowercased()
      let ignored = ["issuer", "image"].contains(name)
      guard pair.count == 2, ignored || ["secret", "algorithm", "digits", "period"].contains(name) else {
        throw Failure("Unknown setting in the address")
      }
      guard let value = ignored ? "" : pair[1].removingPercentEncoding else {
        throw Failure("Invalid % sign in the address")
      }
      guard found.updateValue(value, forKey: name) == nil else {
        throw Failure("Repeated setting in the address")
      }
    }
    return found
  }

  private static func number(_ text: String, in range: ClosedRange<Int>, _ name: String) throws -> Int {
    guard text.wholeMatch(of: #/[1-9][0-9]{0,2}/#) != nil, let number = Int(text), range.contains(number)
    else {
      throw Failure("Unsupported \(name) in the address. Use \(range.lowerBound) to \(range.upperBound)")
    }
    return number
  }

  private static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)

  private static func key(_ text: String) throws -> Data {
    let invalid = Failure("That is not a setup key. Expected letters A–Z and digits 2–7")
    var letters = Array(text.utf8).filter { $0 != UInt8(ascii: " ") && $0 != UInt8(ascii: "-") }
    while letters.last == UInt8(ascii: "=") { letters.removeLast() }
    // A whole number of bytes never leaves 1, 3 or 6 letters over.
    guard ![1, 3, 6].contains(letters.count % 8) else { throw invalid }
    var data = Data()
    var bits: UInt32 = 0
    var count = 0
    for letter in letters {
      let large = (97...122).contains(letter) ? letter - 32 : letter
      guard let value = alphabet.firstIndex(of: large) else { throw invalid }
      bits = bits << 5 | UInt32(value)
      count += 5
      if count >= 8 {
        count -= 8
        data.append(UInt8(truncatingIfNeeded: bits >> count))
        bits &= (1 << count) - 1
      }
    }
    guard (10...128).contains(data.count) else {
      throw Failure("Expected a setup key of 16 to 205 letters and digits")
    }
    return data
  }

  static func base32(_ data: Data) -> String {
    var text: [UInt8] = []
    var bits: UInt32 = 0
    var count = 0
    for byte in data {
      bits = bits << 8 | UInt32(byte)
      count += 8
      while count >= 5 {
        count -= 5
        text.append(alphabet[Int(bits >> count & 31)])
      }
      bits &= (1 << count) - 1
    }
    if count > 0 { text.append(alphabet[Int(bits << (5 - count) & 31)]) }
    return String(decoding: text, as: UTF8.self)
  }
}
