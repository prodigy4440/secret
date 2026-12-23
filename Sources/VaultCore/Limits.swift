import Foundation

/// How a credential is opened.
package enum Mode: String, Codable, CaseIterable {
  /// An approval every time.
  case ask
  /// One approval for a terminal session, for some minutes.
  case session
  /// No approval.
  case open

  fileprivate var strictness: Int {
    switch self {
    case .ask: return 2
    case .session: return 1
    case .open: return 0
    }
  }
}

/// A program that may get a value.
package struct Program: Codable, Equatable, Hashable {
  /// For people to read.
  package let path: String
  /// What the system checks. On a Mac, a code requirement.
  package let identity: String

  package init(path: String, identity: String) {
    self.path = path
    self.identity = identity
  }
}

/// What the user allowed for a credential. Saved with its value and again in its note.
package struct Limits: Codable, Equatable {
  package static let minutes = 5...480

  package var mode: Mode
  /// Only for `session`.
  package var minutes: Int?
  /// Nil means every program.
  package var programs: [Program]?

  package init(mode: Mode, minutes: Int? = nil, programs: [Program]? = nil) {
    self.mode = mode
    self.minutes = minutes
    self.programs = programs
  }

  package static let strictest = Limits(mode: .ask)

  /// Whether changing `old` to this allows nothing new.
  package func tightens(_ old: Limits) -> Bool { stricter(old) == self }

  /// For prompts.
  package var text: String {
    switch mode {
    case .ask: return "ask"
    case .session: return "session, \(minutes ?? 0) minutes"
    case .open: return "open, without any approval"
    }
  }

  /// For the user's own terminal.
  package var fullText: String {
    guard let programs else { return text }
    return text + (programs.isEmpty ? ", with no program" : ", only with ")
      + programs.map(\.quotedPath).joined(separator: ", ")
  }

  package func check() throws {
    guard (mode == .session) == (minutes != nil), minutes.map(Self.minutes.contains) ?? true,
      programs.map({ (1...Program.maximum).contains($0.count) }) ?? true
    else { throw Failure("Not a valid way to open a credential") }
  }

  /// The stricter of both in every part. Tightening writes only the note, so an old or exchanged
  /// file can never loosen a credential.
  package func stricter(_ other: Limits) -> Limits {
    let mode = mode.strictness >= other.mode.strictness ? mode : other.mode
    var minutes: Int?
    if mode == .session { minutes = [self.minutes, other.minutes].compactMap { $0 }.min() }
    var programs = self.programs ?? other.programs
    if let mine = self.programs, let theirs = other.programs {
      programs = mine.filter { program in theirs.contains { $0.identity == program.identity } }
    }
    return Limits(mode: mode, minutes: minutes, programs: programs)
  }
}

/// What a credential is. Saved from v0.8.0 on. Before, only its rule told.
package enum Kind: String, Codable {
  case password, broker, code
  /// Made up, to notice programs that look for credentials.
  case decoy

  package init(rule: String) {
    switch EntryKind(rule: rule) {
    case .password: self = .password
    case .brokerOnly: self = .broker
    case .code: self = .code
    }
  }
}
