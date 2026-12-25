#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
import Foundation

/// The file was written by a later version. It is never used, changed or exported, because that
/// could lose what this version does not know.
package struct NeedsNewerVersion: Error { package init() {} }

/// One file of the vault: a readable first line, then AES-256-GCM data that also covers this line.
/// See docs/vault-format.md.
package enum Record {
  package enum Kind: String, CaseIterable {
    case key, lock, settings, tries, alerts, browsers, credential, grant, unresolved, note, history
    /// The end of the history.
    case last
  }
  /// What the first line says. Anyone with the file can read and change it, so only `open` proves it.
  struct Line: Equatable {
    let kind: Kind
    let id: String
    var values: [String: String] = [:]
  }

  static let version = 1
  private static let format = "secret-vault"
  private static let maximumLine = 4096

  package static func newID() -> String {
    SymmetricKey(size: .bits128).withUnsafeBytes { $0.map { String(format: "%02x", $0) }.joined() }
  }

  static func isID(_ text: String) -> Bool { text.wholeMatch(of: #/[0-9a-f]{32}/#) != nil }

  /// Written by hand, so that every system writes the same bytes. No value needs escaping.
  static func line(_ line: Line) -> Data {
    var values = line.values.mapValues { "\"\($0)\"" }
    values["format"] = "\"\(format)\""
    values["id"] = "\"\(line.id)\""
    values["type"] = "\"\(line.kind.rawValue)\""
    values["minimum"] = "\(version)"
    values["version"] = "\(version)"
    let fields = values.sorted { $0.key < $1.key }.map { "\"\($0.key)\":\($0.value)" }
    return Data("{\(fields.joined(separator: ","))}\n".utf8)
  }

  private static func fields(_ kind: Kind) -> Set<String> {
    switch kind {
    case .key: return IndexKey.fields
    case .lock: return PassphraseLock.fields
    case .tries: return ["wrong"]
    default: return []
    }
  }

  /// The first line, its exact bytes and the rest.
  static func split(_ file: Data) throws -> (line: Line, bytes: Data, rest: Data) {
    let file = Data(file)
    guard let end = file.prefix(maximumLine).firstIndex(of: 10),
      let json = try? JSONSerialization.jsonObject(with: file[..<end]) as? [String: Any],
      json["format"] as? String == format,
      let minimum = json["minimum"] as? NSNumber, !isBoolean(minimum),
      let lowest = Int(exactly: minimum), lowest >= 1
    else { throw Damaged() }
    guard lowest <= version else { throw NeedsNewerVersion() }
    guard let name = json["type"] as? String, let id = json["id"] as? String else { throw Damaged() }
    guard let kind = Kind(rawValue: name) else { throw NeedsNewerVersion() }
    var values: [String: String] = [:]
    for (key, value) in json where !["format", "id", "minimum", "type", "version"].contains(key) {
      guard fields(kind).contains(key) else { throw NeedsNewerVersion() }
      guard let text = value as? String else { throw Damaged() }
      values[key] = text
    }
    return (
      Line(kind: kind, id: id, values: values), Data(file[...end]), Data(file[(end + 1)...])
    )
  }

  static func seal(_ content: Data, line: Data, key: SymmetricKey) throws -> Data {
    guard let box = try AES.GCM.seal(content, using: key, authenticating: line).combined else {
      throw Failure("Cannot encrypt a vault file")
    }
    return box
  }

  static func open(_ box: Data, line: Data, key: SymmetricKey) throws -> Data {
    guard let box = try? AES.GCM.SealedBox(combined: box),
      let content = try? AES.GCM.open(box, using: key, authenticating: line)
    else { throw Damaged() }
    return content
  }

  package static func seal(_ content: Data, _ kind: Kind, id: String, key: SymmetricKey) throws -> Data {
    let line = line(Line(kind: kind, id: id))
    return try line + seal(content, line: line, key: key)
  }

  /// Fails unless the file is exactly the one that was saved for this ID and purpose.
  package static func open(_ file: Data, _ kind: Kind, id: String, key: SymmetricKey) throws -> Data {
    let (line, bytes, rest) = try split(file)
    guard line.kind == kind, line.id == id else { throw Damaged() }
    return try open(rest, line: bytes, key: key)
  }

  /// Decodes content, but only if every field is known.
  static func decode<Content: Decodable>(
    _ type: Content.Type, from content: Data, fields: Set<String>
  ) throws -> Content {
    guard let json = try? JSONSerialization.jsonObject(with: content) as? [String: Any] else {
      throw Damaged()
    }
    guard Set(json.keys).isSubset(of: fields) else { throw NeedsNewerVersion() }
    guard let value = try? JSONDecoder().decode(type, from: content) else { throw Damaged() }
    return value
  }

  static func encode<Content: Encodable>(_ content: Content) throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    return try encoder.encode(content)
  }
}

/// The file that holds the index key, which opens everything except values. Only the user's chip can
/// open it. It is never rewritten when settings change, because losing it would lose the vault.
package struct IndexKey: Equatable {
  static let fields: Set = ["handle", "lock", "public"]

  /// Names the vault itself.
  package let id: String
  /// The user's public key, and what the chip needs to use the private one.
  package let unlocking: Data
  package let handle: Data
  package let lock: Data
  private let line: Data
  private let box: Data

  package static func create(unlocking: Data, handle: Data) throws -> (file: Data, key: SymmetricKey) {
    let index = SymmetricKey(size: .bits256)
    return (try create(index, id: Record.newID(), unlocking: unlocking, handle: handle), index)
  }

  static func create(_ index: SymmetricKey, id: String, unlocking: Data, handle: Data) throws -> Data {
    let recipient = try P256.KeyAgreement.PublicKey(x963Representation: unlocking)
    let once = P256.KeyAgreement.PrivateKey()
    let lock = once.publicKey.x963Representation
    let key = try Lock.key(recipient, lock: lock, for: .index) { _ in
      try once.sharedSecretFromKeyAgreement(with: recipient)
    }
    let line = Record.line(
      Record.Line(
        kind: .key, id: id,
        values: [
          "public": unlocking.base64EncodedString(), "handle": handle.base64EncodedString(),
          "lock": lock.base64EncodedString(),
        ]))
    return try line
      + Record.seal(
        index.withUnsafeBytes { Data($0) }, line: line, key: SymmetricKey(data: key))
  }

  package init(file: Data) throws {
    let (line, bytes, rest) = try Record.split(file)
    func value(_ name: String) throws -> Data {
      guard let data = line.values[name].flatMap({ Data(base64Encoded: $0) }) else { throw Damaged() }
      return data
    }
    guard line.kind == .key, Record.isID(line.id) else { throw Damaged() }
    id = line.id
    unlocking = try value("public")
    handle = try value("handle")
    lock = try value("lock")
    self.line = bytes
    box = rest
  }

  /// `key` comes from the user's chip, which derives it from `lock`.
  package func open(with key: Data) throws -> SymmetricKey {
    let content = try Record.open(box, line: line, key: SymmetricKey(data: key))
    guard content.count == 32 else { throw Damaged() }
    return SymmetricKey(data: content)
  }
}
