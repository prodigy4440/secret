import Foundation
import VaultCore

/// Shows questions where the user's programs can neither read nor answer them.
package protocol Screen: Sendable {
  /// Fails if this user does not sit at the computer now.
  func open(for sid: String) throws -> any OpenScreen
}

/// One question after another. It disappears with the last reference to it.
package protocol OpenScreen: AnyObject, Sendable {
  func ask(_ question: Question) throws -> UserAnswer
  /// Right after the user chose a key. Nothing that is signed leaves the service before that.
  func sign(_ clientData: Data, with credential: Data) throws -> (authenticatorData: Data, signature: Data)
  /// The same for a new key, during setup. `name` is the account's. The answer holds the key and its ID.
  func make(_ name: String) throws -> Data
  /// Ends every wait, from any thread.
  func cancel()
}

package struct Question: Equatable, Sendable {
  package struct Ways: OptionSet, Sendable {
    package let rawValue: UInt8
    package init(rawValue: UInt8) { self.rawValue = rawValue }
    package static let key = Ways(rawValue: 1), hello = Ways(rawValue: 2), passphrase = Ways(rawValue: 4)
    package static let newPassphrase = Ways(rawValue: 8), confirm = Ways(rawValue: 16)
  }
  package let text: String
  /// What went wrong before.
  package var note: String?
  package let ways: Ways
  package let seconds: TimeInterval
}

package enum UserAnswer: Equatable, Sendable {
  case key, hello, confirmed
  case typed(Data)
}

/// The small service that starts the screen, and then the screen itself, over one connection. Its other end is
/// Sources/SecretScreen.
package struct InstalledScreen: Screen {
  static let pipeName = "\\\\.\\pipe\\SecretScreen"
  /// The system's own account.
  static let owner = "S-1-5-18"

  package init() {}

  package func open(for sid: String) throws -> any OpenScreen {
    let user = Data(sid.utf8)
    do {
      let pipe = try Pipe.connect(Self.pipeName, owner: Self.owner, seconds: 5)
      try pipe.write(Data([UInt8(user.count)]) + user, seconds: 5)
      return Connection(pipe)
    } catch { throw Failure("Windows cannot show the question. Install secret again") }
  }

  /// Whether this user sits at the computer now and it is not locked. Nil if the small service does not say.
  package func isPresent(_ sid: String) -> Bool? {
    let user = Data(sid.utf8)
    guard let pipe = try? Pipe.connect(Self.pipeName, owner: Self.owner, seconds: 1),
      (try? pipe.write(Data([Kind.isHere.rawValue, UInt8(user.count)]) + user, seconds: 1)) != nil,
      let answer = try? pipe.receive(limit: 1, seconds: 1)
    else { return nil }
    switch Kind(rawValue: answer[0]) {
    case .here: return true
    case .notHere, .locked, .remote: return false
    default: return nil
    }
  }

  /// For Integration/windows, which sends what `open` never would. Returns the kind of the answer.
  package static func sendRaw(_ data: Data) -> String {
    guard let pipe = try? Pipe.connect(pipeName, owner: owner, seconds: 10) else { return "no connection" }
    try? pipe.write(data, seconds: 5)
    return (try? pipe.receive(limit: 100, seconds: 20)).map { "\($0[0])" } ?? "closed"
  }

  /// As in screen.h.
  enum Kind: UInt8 {
    case show = 1, sign, make, isHere
    case choseKey = 10, choseHello, typed, confirmed, signed, made
    case cancelled = 20, timeIsUp, switchedAway, keyFailed, broken
    case notHere = 30, locked, remote, cannotStart, here
  }

  static func problem(_ kind: Kind, _ data: Data) -> Error {
    switch kind {
    case .cancelled: return Denied("Cancelled")
    case .timeIsUp: return Denied("Nobody answered in time")
    case .switchedAway: return Denied("Cancelled, because Windows showed another screen")
    case .notHere: return Denied("This needs an approval at the computer itself, where you are not signed in")
    case .locked: return Denied("This needs an approval, and the computer is locked")
    case .remote: return Denied("This needs an approval at the computer itself, not over Remote Desktop")
    case .keyFailed:
      let code = data.prefix(4).reversed().reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
      return Denied(keyProblem(code))
    default: return Failure("Windows could not show the question")
    }
  }

  static func keyProblem(_ code: UInt32) -> String {
    switch code {
    // NTE_USER_CANCELLED, ERROR_CANCELLED and ERROR_TIMEOUT.
    case 0x8009_0036, 0x8007_04c7, 0x8007_05b4: return "Nobody approved this with the key"
    // NTE_NOT_FOUND and NTE_DEVICE_NOT_FOUND.
    case 0x8009_0011, 0x8009_0035: return "The key is not here, or Windows Hello is not set up"
    // NTE_INVALID_PARAMETER and NTE_NOT_SUPPORTED, which Windows calls "NotSupportedError", and
    // ERROR_NOT_SUPPORTED.
    case 0x8009_0027, 0x8009_0029, 0x8007_0032:
      return "This key cannot sign in the way that secret needs (ES256). Some computers offer only RS256 for "
        + "Windows Hello. Use a security key or a passphrase"
    default: return "The key could not approve this (\(String(code, radix: 16)))"
    }
  }

  static func message(_ question: Question) throws -> Data {
    func part(_ text: String, limit: Int) throws -> Data {
      let units = Array(safe(text).utf16)
      guard units.count < limit else { throw Failure("The question is too long to show") }
      return Data([UInt8(units.count & 255), UInt8(units.count >> 8)])
        + units.flatMap { [UInt8($0 & 255), UInt8($0 >> 8)] }
    }
    let seconds = UInt8(min(max(question.seconds, 1), 200))
    return try Data([Kind.show.rawValue, question.ways.rawValue, seconds, 0])
      + part(question.text, limit: 30_000) + part(question.note ?? "", limit: 500)
  }

  /// A text must look like what it says. Signs that nobody sees, or that turn the direction, become visible.
  private static func safe(_ text: String) -> String {
    text.unicodeScalars.map { scalar -> String in
      if scalar == "\n" { return "\r\n" }
      switch scalar.properties.generalCategory {
      case .control, .format, .privateUse, .surrogate, .unassigned, .lineSeparator, .paragraphSeparator:
        return "\u{fffd}"
      default: return String(scalar)
      }
    }.joined()
  }

  final class Connection: OpenScreen, @unchecked Sendable {
    private let pipe: Pipe
    init(_ pipe: Pipe) { self.pipe = pipe }
    // The screen notices that nobody waits for it any more.
    deinit { pipe.cancel() }

    func cancel() { pipe.cancel() }

    private func receive(seconds: TimeInterval) throws -> (kind: Kind, data: Data) {
      let answer: Data
      // Whatever ends the connection, nobody has approved anything.
      do { answer = try pipe.receive(limit: 10_000, seconds: seconds) } catch { throw Denied("Cancelled") }
      guard let kind = Kind(rawValue: answer[0]) else { throw Failure("Windows could not show the question") }
      return (kind, Data(answer.dropFirst()))
    }

    func ask(_ question: Question) throws -> UserAnswer {
      let message = try InstalledScreen.message(question)
      // It may already have said why it shows nothing.
      try? pipe.send(message, seconds: 10)
      // The screen itself counts the seconds.
      let (kind, data) = try receive(seconds: question.seconds + 30)
      switch kind {
      case .choseKey where question.ways.contains(.key): return .key
      case .choseHello where question.ways.contains(.hello): return .hello
      case .confirmed where question.ways.contains(.confirm): return .confirmed
      case .typed where !question.ways.isDisjoint(with: [.passphrase, .newPassphrase]): return .typed(data)
      default: throw InstalledScreen.problem(kind, data)
      }
    }

    func make(_ name: String) throws -> Data {
      let units = Array(name.utf16.prefix(250))
      try? pipe.send(
        Data([Kind.make.rawValue, UInt8(units.count), 0])
          + units.flatMap { [UInt8($0 & 255), UInt8($0 >> 8)] }, seconds: 10)
      let (kind, data) = try receive(seconds: 210)
      guard kind == .made else { throw InstalledScreen.problem(kind, data) }
      return data
    }

    func sign(_ clientData: Data, with credential: Data) throws -> (authenticatorData: Data, signature: Data)
    {
      let size = Data([UInt8(clientData.count & 255), UInt8(clientData.count >> 8)])
      try? pipe.send(Data([Kind.sign.rawValue]) + size + clientData + credential, seconds: 10)
      let (kind, data) = try receive(seconds: 210)
      guard kind == .signed, data.count > 2 else { throw InstalledScreen.problem(kind, data) }
      let count = Int(data[0]) | Int(data[1]) << 8
      guard data.count > 2 + count else { throw InstalledScreen.problem(.broken, data) }
      return (Data(data[2..<2 + count]), Data(data[(2 + count)...]))
    }
  }
}
