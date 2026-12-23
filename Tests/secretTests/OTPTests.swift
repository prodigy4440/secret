import XCTest

@testable import VaultCore
@testable import VaultMac
@testable import secret

final class OTPTests: XCTestCase {
  /// The keys from the sample code in RFC 6238, in base32.
  private let short = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
  private func key(_ bytes: Int) -> String {
    let digits = Array("1234567890".utf8)
    return OTP.base32(Data((0..<bytes).map { digits[$0 % 10] }))
  }
  private func address(_ settings: String) -> String { "otpauth://totp/Site:me@example.com?" + settings }
  private func digits(_ input: String, at seconds: TimeInterval) throws -> String {
    try OTP(input: input).code(at: Date(timeIntervalSince1970: seconds)).digits
  }

  func testPublishedValues() throws {
    XCTAssertEqual(key(20), short)
    let expected: [(TimeInterval, String, String, String)] = [
      (59, "94287082", "46119246", "90693936"),
      (1_111_111_109, "07081804", "68084774", "25091201"),
      (1_111_111_111, "14050471", "67062674", "99943326"),
      (1_234_567_890, "89005924", "91819424", "93441116"),
      (2_000_000_000, "69279037", "90698825", "38618901"),
      (20_000_000_000, "65353130", "77737706", "47863826"),
    ]
    for (time, sha1, sha256, sha512) in expected {
      for (name, size, value) in [("SHA1", 20, sha1), ("SHA256", 32, sha256), ("SHA512", 64, sha512)] {
        let settings = "secret=\(key(size))&algorithm=\(name)"
        XCTAssertEqual(try digits(address(settings + "&digits=8"), at: time), value)
        // Shorter codes are the end of the same number, with their leading zeros.
        XCTAssertEqual(try digits(address(settings + "&digits=7"), at: time), String(value.suffix(7)))
        XCTAssertEqual(try digits(address(settings), at: time), String(value.suffix(6)))
      }
    }
  }

  /// The published values never need this: their numbers are longer than the code.
  func testShortNumbersArePadded() throws {
    XCTAssertEqual(try digits(short, at: 308_430), "092555")
    XCTAssertEqual(try digits(address("secret=\(short)&digits=8"), at: 308_430), "00092555")
  }

  func testPeriodEdges() throws {
    let otp = try OTP(input: short)
    func code(_ time: TimeInterval) -> (digits: String, seconds: Int) {
      otp.code(at: Date(timeIntervalSince1970: time))
    }
    XCTAssertEqual(code(30).seconds, 30)
    XCTAssertEqual(code(59.9).seconds, 1)
    XCTAssertEqual(code(60).seconds, 30)
    XCTAssertEqual(code(30).digits, code(59.9).digits)
    XCTAssertNotEqual(code(59.9).digits, code(60).digits)
    let long = try OTP(input: address("secret=\(short)&period=60"))
    XCTAssertEqual(long.code(at: Date(timeIntervalSince1970: 61)).seconds, 59)
  }

  func testAcceptedInput() throws {
    let plain = "otpauth://totp/secret?secret=\(short)&algorithm=SHA1&digits=6&period=30"
    for input in [
      short, short.lowercased(), " gezd gnbv-gy3t qojq gezd gnbv gy3t qojq ", short + "====",
      address("secret=\(short)"), address("secret=\(short.lowercased())&issuer=Site&image=x"),
      address("secret=\(short)&"), address("secret=\(short)&issuer=100%&image=%zz"),
      address("period=30&digits=6&algorithm=sha1&secret=\(short)%3D%3D"),
      "OTPAUTH://TOTP/a%20b?secret=\(short)", "otpauth://totp?secret=\(short)", plain,
    ] {
      XCTAssertEqual(try OTP(input: input).stored, plain, input)
    }
    // Sixteen letters are 10 bytes, which many sites still use.
    XCTAssertNoThrow(try OTP(input: "JBSWY3DPEHPK3PXP"))
    XCTAssertNoThrow(try OTP(input: key(128)))
    let other = address("secret=\(short)&algorithm=SHA512&digits=8&period=60")
    XCTAssertEqual(
      try OTP(input: other).stored,
      "otpauth://totp/secret?secret=\(short)&algorithm=SHA512&digits=8&period=60")
  }

  func testRefusedInputIsNeverRepeated() {
    let marker = "KRUGKZLBONSWG4TF"
    for input in [
      "", "   ", "my password 189", "hunter2!", key(9), key(129), marker + "1", marker + "=A",
      marker + "\n" + marker, marker + "\u{200B}", "\u{FEFF}" + marker, marker + "A",
      "otpauth://hotp/a?secret=\(marker)&counter=1", "https://totp/a?secret=\(marker)",
      "otpauth://user@totp/a?secret=\(marker)", "otpauth://totp:80/a?secret=\(marker)",
      "otpauth://totp/a", "otpauth://totp/a?secret=", "otpauth://totp/a?secret",
      address("secret=\(marker)#x"), address("secret=\(marker)&secret=\(marker)"),
      address("secret=\(marker)&SECRET=\(marker)"), address("secret=\(marker)&counter=1"),
      address("secret=\(marker)&algorithm=MD5"), address("secret=\(marker)&digits=5"),
      address("secret=\(marker)&digits=9"), address("secret=\(marker)&digits=06"),
      address("secret=\(marker)&digits=+6"), address("secret=\(marker)&digits=٦"),
      address("secret=\(marker)&period=14"), address("secret=\(marker)&period=121"),
      address("secret=\(marker)&period=0"), address("secret=\(marker)&period=-30"),
      address("secret=\(marker)&issuer=a&issuer=b"), address("secret=\(marker)&digits"),
      address("secret=\(marker)%"), address("secret=\(marker)&digits=%6"),
    ] {
      XCTAssertThrowsError(try OTP(input: input), input) { error in
        let text = "\(error)".lowercased()
        for part in [marker, "hunter2", "189", "password 1"] {
          XCTAssertFalse(text.contains(part.lowercased()), text)
        }
      }
    }
  }

  func testOnlyTheExactSavedFormIsRead() throws {
    let otp = try OTP(input: short)
    XCTAssertEqual(try OTP(stored: otp.stored).stored, otp.stored)
    for text in [
      short, otp.stored.lowercased(), otp.stored + "&issuer=a", otp.stored + "\n",
      otp.stored.replacingOccurrences(of: "&digits=6", with: ""),
      otp.stored.replacingOccurrences(of: "totp/secret", with: "totp/other"),
      otp.stored.replacingOccurrences(of: "&algorithm", with: "%3D&algorithm"),
    ] {
      XCTAssertThrowsError(try OTP(stored: text), text)
    }
  }
}
