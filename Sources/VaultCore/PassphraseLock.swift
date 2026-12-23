#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
import Foundation

/// Only on a computer without a security chip: the private key that opens the vault, encrypted with the
/// passphrase. Whoever copies the vault can try to guess the passphrase.
struct PassphraseLock: Equatable {
  static let fields: Set = ["memory", "number", "passes", "public", "salt"]

  /// Higher after each change, so that an interrupted one can be finished.
  let number: Int
  /// The public half of the key inside.
  let unlocking: Data
  /// The exact bytes of the file.
  let file: Data
  private let salt: Data
  private let cost: SavedPassphrase.Cost
  private let line: Data
  private let box: Data

  init(
    _ key: P256.KeyAgreement.PrivateKey, passphrase: [UInt8], cost: SavedPassphrase.Cost, number: Int
  ) throws {
    let salt = SymmetricKey(size: .bits128).withUnsafeBytes { Data($0) }
    let line = Record.line(
      Record.Line(
        kind: .lock, id: Record.newID(),
        values: [
          "memory": String(cost.memory), "number": String(number), "passes": String(cost.passes),
          "public": key.publicKey.x963Representation.base64EncodedString(),
          "salt": salt.base64EncodedString(),
        ]))
    let derived = try Self.derive(passphrase, salt: salt, cost: cost)
    let content = try line + Record.seal(key.rawRepresentation, line: line, key: derived)
    try self.init(file: content + Self.sum(content))
  }

  /// Tells damage from a wrong passphrase, so that the other copy can be used. Protects nothing.
  private static func sum(_ content: Data) -> Data { Data(SHA256.hash(data: content)) }

  init(file: Data) throws {
    let content = Data(file.dropLast(32))
    guard file.count > 32, Self.sum(content) == Data(file.suffix(32)) else { throw Damaged() }
    let (line, bytes, rest) = try Record.split(content)
    guard line.kind == .lock, let number = line.values["number"].flatMap(Int.init), number > 0,
      let memory = line.values["memory"].flatMap(Int.init),
      let passes = line.values["passes"].flatMap(Int.init),
      let unlocking = line.values["public"].flatMap({ Data(base64Encoded: $0) }),
      let salt = line.values["salt"].flatMap({ Data(base64Encoded: $0) }), salt.count == 16
    else { throw Damaged() }
    cost = SavedPassphrase.Cost(memory: memory, passes: passes)
    guard (try? cost.check()) != nil else { throw Damaged() }
    self.number = number
    self.unlocking = unlocking
    self.salt = salt
    self.file = Data(file)
    self.line = bytes
    box = rest
  }

  /// Nil if the passphrase is wrong.
  func open(_ passphrase: [UInt8]) throws -> P256.KeyAgreement.PrivateKey? {
    let derived = try Self.derive(passphrase, salt: salt, cost: cost)
    guard let content = try? Record.open(box, line: line, key: derived),
      let key = try? P256.KeyAgreement.PrivateKey(rawRepresentation: content),
      key.publicKey.x963Representation == unlocking
    else { return nil }
    return key
  }

  private static func derive(_ passphrase: [UInt8], salt: Data, cost: SavedPassphrase.Cost) throws
    -> SymmetricKey
  {
    SymmetricKey(
      data: try SavedPassphrase.derive(
        passphrase, salt: salt, cost: cost, for: "local.secret.passphrase.lock.v1"))
  }
}
