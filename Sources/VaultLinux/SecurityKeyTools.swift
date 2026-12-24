import Foundation
import VaultCore

/// A FIDO2 security key, reached through the tools of libfido2, which each distribution has. They need no
/// trust for an approval, because the service checks the signature, the touch and the request itself. Their
/// input and output is described in fido2-assert(1), fido2-cred(1) and fido2-token(1).
struct SecurityKeyTools: Sendable {
  enum Problem: Error, Equatable {
    case needsPIN, otherKey, notTouched
    /// Its connection ended in the middle.
    case removed
  }

  static let missing = "Install the package fido2-tools to use a security key"

  let list: SystemTool
  let sign: SystemTool
  let create: SystemTool
  /// A false key can write a line that looks like another device. Tests give their own check.
  var exists: @Sendable (String) -> Bool = Self.isCharacterDevice
  /// How long a tool may take that waits for nobody. Tests give a busy computer more.
  var patience: TimeInterval = 10
  var isSomethingElse: @Sendable (String) -> Bool = { path in
    isSomethingElse(at: "/sys/class/hidraw/\(path.dropFirst("/dev/".count))/device/report_descriptor")
  }

  static func installed() throws -> SecurityKeyTools {
    guard let list = try SystemTool("/usr/bin/fido2-token"),
      let sign = try SystemTool("/usr/bin/fido2-assert"),
      let create = try SystemTool("/usr/bin/fido2-cred")
    else { throw Failure(missing) }
    return SecurityKeyTools(list: list, sign: sign, create: create)
  }

  static let isCharacterDevice: @Sendable (String) -> Bool = { path in
    var info = stat()
    return stat(path, &info) == 0 && info.st_mode & S_IFMT == S_IFCHR
  }

  /// Whether the kernel knows for certain that this is no security key, such as a mouse. Each key names the
  /// usage page 0xf1d0 there. A key that is busy or does not answer still counts, because otherwise a
  /// program could hide it behind a second one.
  static func isSomethingElse(at description: String) -> Bool {
    guard let bytes = FileManager.default.contents(atPath: description), !bytes.isEmpty else { return false }
    return bytes.range(of: Data([0xd0, 0xf1])) == nil
  }

  /// The keys that are plugged in, such as /dev/hidraw3. What else the tool prints comes from the key and can
  /// contain anything, so it is not shown.
  func devices(meanwhile: () throws -> Void = {}) throws -> [String] {
    let result = try list.run(["-L"], seconds: patience, meanwhile: meanwhile)
    guard result.status == 0 else { throw Self.problem(result.errors) }
    var devices: [String] = []
    for line in String(decoding: result.output, as: UTF8.self).split(separator: "\n") {
      let path = String(line.prefix { $0 != ":" })
      let number = path.dropFirst("/dev/hidraw".count)
      guard path.hasPrefix("/dev/hidraw"), (1...5).contains(number.utf8.count),
        number.utf8.allSatisfy({ (48...57).contains($0) }), line.dropFirst(path.count).hasPrefix(": vendor="),
        !devices.contains(path), exists(path), !isSomethingElse(path)
      else { continue }
      devices.append(path)
    }
    return devices
  }

  /// Whether this key has the credential, without a touch. Nil if it does not say that before a PIN or a touch.
  func has(_ credential: Data, on device: String, meanwhile: () throws -> Void = {}) throws -> Bool? {
    do {
      _ = try answer(
        Data(count: 32), credential, ["-t", "up=false"], device, seconds: patience, meanwhile: meanwhile)
      return true
    } catch let problem as Problem {
      return problem == .otherKey ? false : nil
    } catch is Failure {
      // A broken one does not keep the user from another.
      return nil
    }
  }

  /// Waits for the touch. With `withPIN`, the tool itself asks for the PIN in the terminal.
  func signature(
    of hash: Data, with credential: Data, on device: String, withPIN: Bool = false, seconds: TimeInterval,
    meanwhile: () throws -> Void = {}
  ) throws -> (authenticatorData: Data, signature: Data) {
    try answer(
      hash, credential, withPIN ? ["-t", "pin=true"] : [], device, seconds: seconds, meanwhile: meanwhile)
  }

  private func answer(
    _ hash: Data, _ credential: Data, _ options: [String], _ device: String, seconds: TimeInterval,
    meanwhile: () throws -> Void
  ) throws -> (authenticatorData: Data, signature: Data) {
    let input = [hash.base64EncodedString(), SecurityKey.relyingParty, credential.base64EncodedString()]
    let lines = try run(sign, ["-G"] + options + [device], input, seconds: seconds, meanwhile: meanwhile)
    guard lines.count >= 4, lines[0] == input[0], lines[1] == input[1], let data = Self.bytes(lines[2]),
      let signature = Data(base64Encoded: lines[3])
    else { throw Self.unexpected }
    return (data, signature)
  }

  /// A new credential, after a touch. The tool asks for the PIN itself if the key wants one.
  func newCredential(on device: String, seconds: TimeInterval, meanwhile: () throws -> Void = {}) throws -> (
    key: Data, credential: Data
  ) {
    // Nobody checks what the key says about its maker, so these need not be kept. The key shows the name.
    let input = [
      Self.random(32).base64EncodedString(), SecurityKey.relyingParty, "secret",
      Self.random(16).base64EncodedString(),
    ]
    let lines = try run(create, ["-M", device], input, seconds: seconds, meanwhile: meanwhile)
    guard lines.count >= 6, lines[0] == input[0], lines[1] == input[1], let data = Self.bytes(lines[3]),
      let found = SecurityKey.created(data), found.credential == Data(base64Encoded: lines[4])
    else { throw Self.unexpected }
    return found
  }

  private static let unexpected = Failure("The security key gave an unexpected answer")

  private func run(
    _ tool: SystemTool, _ arguments: [String], _ input: [String], seconds: TimeInterval,
    meanwhile: () throws -> Void
  ) throws -> [String] {
    let result: SystemTool.Result
    do {
      result = try tool.run(
        arguments, input: Data(input.map { $0 + "\n" }.joined().utf8), seconds: seconds, meanwhile: meanwhile)
    } catch is SystemTool.TimedOut { throw Problem.notTouched }
    guard result.status == 0 else { throw Self.problem(result.errors) }
    return String(decoding: result.output, as: UTF8.self).split(
      separator: "\n", omittingEmptySubsequences: false
    )
    .map(String.init)
  }

  /// The tools print the data as a byte string in CBOR, so its length comes first.
  private static func bytes(_ text: String) -> Data? {
    guard let data = Data(base64Encoded: text), data.count > 3 else { return nil }
    let bytes = [UInt8](data.prefix(3))
    switch bytes[0] {
    case 0x58 where Int(bytes[1]) == data.count - 2: return data.dropFirst(2)
    case 0x59 where Int(bytes[1]) << 8 + Int(bytes[2]) == data.count - 3: return data.dropFirst(3)
    default: return nil
    }
  }

  private static func random(_ count: Int) -> Data {
    var generator = SystemRandomNumberGenerator()
    return Data((0..<count).map { _ in UInt8.random(in: 0...255, using: &generator) })
  }

  /// From what the tools write about an error, such as `fido2-assert: fido_dev_get_assert: FIDO_ERR_RX`.
  static func problem(_ errors: String) -> any Error {
    if errors.contains("fido_dev_open") { return Problem.removed }
    let words = errors.split { !($0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_")) }
    let code = words.last { $0.hasPrefix("FIDO_ERR_") }.map { $0.dropFirst(9) } ?? ""
    switch code {
    // Also for one with its own fingerprint reader, which wants the PIN after too many wrong fingers.
    case "PIN_REQUIRED", "UNAUTHORIZED_PERM", "UV_BLOCKED", "UV_INVALID": return Problem.needsPIN
    case "NO_CREDENTIALS", "INVALID_CREDENTIAL": return Problem.otherKey
    case "ACTION_TIMEOUT", "USER_ACTION_TIMEOUT", "TIMEOUT", "OPERATION_DENIED": return Problem.notTouched
    case "RX", "TX": return Problem.removed
    case "PIN_INVALID", "PIN_AUTH_INVALID": return Denied("That was not the right PIN")
    case "PIN_AUTH_BLOCKED":
      return Denied("The security key accepts no PIN for now. Unplug it, plug it in again and try once more")
    case "PIN_BLOCKED": return Denied("The PIN of the security key is blocked after too many wrong ones")
    case "PIN_NOT_SET": return Failure("The security key needs a PIN first. Set one with fido2-token -S")
    default:
      return Failure("The security key could not be used" + (code.isEmpty ? "" : " (\(code.prefix(40)))"))
    }
  }
}
