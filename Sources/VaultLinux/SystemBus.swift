import Foundation
import VaultCore

/// The few parts of D-Bus that are needed to read properties from a service of the system. The library of
/// systemd cannot be part of a single static file, and starting its tools for every request takes too long.
/// See https://dbus.freedesktop.org/doc/dbus-specification.html.
///
/// Every user of the computer can send signals of any size and content to this connection. They are never
/// parsed or kept, and do not extend the time.
struct SystemBus {
  static let path = "/run/dbus/system_bus_socket"

  struct Unexpected: Error {}

  enum Value: Equatable {
    case text(String), bool(Bool), number(UInt32)
    case list([[Value]])

    var text: String? { if case .text(let text) = self { text } else { nil } }
    var bool: Bool? { if case .bool(let bool) = self { bool } else { nil } }
    var number: UInt32? { if case .number(let number) = self { number } else { nil } }
  }

  /// The bus itself. It writes the sender into every message, so nobody can use this name or another one.
  private static let itself = "org.freedesktop.DBus"

  private let connection: Connection
  private let end: TimeInterval
  private var serial: UInt32 = 0

  /// Everything together has to happen within `seconds`.
  init(_ path: String = path, listener: UserID = 0, seconds: TimeInterval) throws {
    end = Service.clock() + seconds
    connection = try Connection.open(path, account: listener, seconds: seconds)
    let user = "\(getuid())".utf8.map { String($0, radix: 16) }.joined()
    try connection.write(Data("\0AUTH EXTERNAL \(user)\r\n".utf8), until: end)
    var line = Data()
    while line.last != 10 {
      guard line.count < 200 else { throw Unexpected() }
      line += try connection.read(1, until: end)
    }
    guard line.starts(with: Data("OK ".utf8)) else { throw Unexpected() }
    try connection.write(Data("BEGIN\r\n".utf8), until: end)
    _ = try callBus("Hello", [], "s")
  }

  private mutating func callBus(_ member: String, _ arguments: [String], _ signature: String) throws -> Value
  {
    try call(Self.itself, "/org/freedesktop/DBus", Self.itself, member, arguments, signature)
  }

  /// The connection that has this name. Answers carry it as their sender, and never the name. The bus gives
  /// it to no other connection later.
  mutating func owner(of name: String) throws -> String {
    guard let owner = try callBus("GetNameOwner", [name], "s").text else { throw Unexpected() }
    return owner
  }

  mutating func property(_ name: String, of object: String, _ interface: String, at destination: String)
    throws -> Value
  {
    try call(destination, object, "org.freedesktop.DBus.Properties", "Get", [interface, name], "v")
  }

  /// `destination` comes from `owner`. Every argument is a text. `signature` is that of the answer.
  mutating func call(
    _ destination: String, _ object: String, _ interface: String, _ member: String, _ arguments: [String],
    _ signature: String
  ) throws -> Value {
    serial += 1
    var body = Writer()
    arguments.forEach { body.text($0) }
    var message = Writer()
    // A call in little-endian, for version 1.
    message.data = Data([UInt8(ascii: "l"), 1, 0, 1])
    message.number(UInt32(body.data.count))
    message.number(serial)
    var fields = Writer()
    for (code, type, value) in [
      (1, "o", object), (2, "s", interface), (3, "s", member), (6, "s", destination),
    ] {
      fields.align(8)
      fields.data += [UInt8(code)]
      fields.signature(type)
      fields.text(value)
    }
    if !arguments.isEmpty {
      fields.align(8)
      fields.data += [8]
      fields.signature("g")
      fields.signature(String(repeating: "s", count: arguments.count))
    }
    message.number(UInt32(fields.data.count))
    message.data += fields.data
    message.align(8)
    try connection.write(message.data + body.data, until: end)
    return try answer(signature, from: destination)
  }

  /// Leaves out everything that is not the answer to the last call.
  private func answer(_ signature: String, from sender: String) throws -> Value {
    while true {
      var start = Reader(try connection.read(16, until: end))
      let (order, type) = (try start.byte(), try start.byte())
      _ = (try start.byte(), try start.byte())
      // Each sender chooses the order of the bytes. An answer to this program has its own.
      let isOwnOrder = order == UInt8(ascii: "l")
      guard isOwnOrder || order == UInt8(ascii: "B") else { throw Unexpected() }
      func size(_ number: UInt32) -> Int { Int(isOwnOrder ? number : number.byteSwapped) }
      let (bodySize, _, fieldSize) = (size(try start.number()), try start.number(), size(try start.number()))
      let paddedSize = (fieldSize + 7) / 8 * 8
      // 2 is an answer, 3 an error.
      guard isOwnOrder, type == 2 || type == 3, bodySize <= 1 << 20, fieldSize <= 1 << 16 else {
        try connection.skip(paddedSize + bodySize, until: end)
        continue
      }
      let fields = try connection.read(paddedSize, until: end).prefix(fieldSize)
      let body = try connection.read(bodySize, until: end)
      // The bus itself says if it cannot deliver a call.
      guard let header = try? Header(fields), header.serial == serial,
        header.sender == sender || (type == 3 && header.sender == Self.itself)
      else { continue }
      guard type == 2, header.signature == signature else { throw Unexpected() }
      var reader = Reader(body)
      return try reader.value(of: signature)
    }
  }

  /// What an answer says about itself.
  private struct Header {
    var serial: UInt32?, sender: String?, signature = ""

    init(_ fields: Data) throws {
      var reader = Reader(fields)
      while reader.at < fields.count {
        try reader.align(8)
        let code = try reader.byte(), type = try reader.signature()
        guard ["s", "o", "g", "u"].contains(type) else { throw Unexpected() }
        let value = try reader.value(of: type)
        switch code {
        case 5: serial = value.number
        case 7: sender = value.text
        case 8: signature = value.text ?? ""
        default: break
        }
      }
    }
  }

  struct Writer {
    var data = Data()
    mutating func align(_ size: Int) { while data.count % size != 0 { data += [0] } }
    mutating func number(_ number: UInt32) {
      align(4)
      withUnsafeBytes(of: number.littleEndian) { data += $0 }
    }
    mutating func text(_ text: String) {
      number(UInt32(text.utf8.count))
      data += Data(text.utf8) + [0]
    }
    mutating func signature(_ text: String) { data += [UInt8(text.utf8.count)] + Data(text.utf8) + [0] }
  }

  struct Reader {
    private let data: [UInt8]
    private(set) var at = 0
    init(_ data: Data) { self.data = Array(data) }

    mutating func align(_ size: Int) throws {
      at = (at + size - 1) / size * size
      guard at <= data.count else { throw Unexpected() }
    }
    mutating func bytes(_ count: Int) throws -> ArraySlice<UInt8> {
      guard count <= data.count - at else { throw Unexpected() }
      defer { at += count }
      return data[at..<at + count]
    }
    mutating func byte() throws -> UInt8 { try bytes(1).first! }
    mutating func number() throws -> UInt32 {
      try align(4)
      return try bytes(4).reversed().reduce(0) { $0 << 8 | UInt32($1) }
    }
    mutating func signature() throws -> String {
      let text = String(decoding: try bytes(Int(byte())), as: UTF8.self)
      _ = try byte()
      return text
    }
    mutating func value(of signature: String) throws -> Value {
      switch signature {
      case "s", "o":
        let text = String(decoding: try bytes(Int(number())), as: UTF8.self)
        _ = try byte()
        return .text(text)
      case "g": return .text(try self.signature())
      case "u", "h": return .number(try number())
      case "b": return .bool(try number() != 0)
      case "v": return try value(of: self.signature())
      // The only list that is needed: sessions, each with its parts.
      case "a(susso)":
        let size = Int(try number())
        try align(8)
        let end = at + size
        var items: [[Value]] = []
        while at < end {
          try align(8)
          items.append(try ["s", "u", "s", "s", "o"].map { try value(of: $0) })
        }
        return .list(items)
      default: throw Unexpected()
      }
    }
  }
}
