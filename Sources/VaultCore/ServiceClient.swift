import Foundation

/// What `secret` says to the service, the same on every system: opening the vault when it is locked, asking
/// for approvals, and turning answers into errors. Each system only passes on one message and its answer.
package final class ServiceClient {
  /// Instead of an answer: the system knows why the service could not start, so it did nothing.
  package struct NotStarted: Error, CustomStringConvertible {
    package let description: String
    package init(_ description: String) { self.description = description }
  }
  /// Sends one message and waits for its answer, at most this long. Any error means that the service may or
  /// may not have acted. The user sees the reason of `NotStarted`. Whatever the closure holds is
  /// released with the client, which closes the connection.
  package typealias Exchange = (_ message: Data, _ seconds: TimeInterval) throws -> Data
  package typealias Prove = (Challenge, Data) throws -> Proof
  package typealias Unlock = (_ lock: Data, _ handle: Data) throws -> Data

  private let exchange: Exchange
  /// Opens the vault's index with the chip. Not used where the service does this itself.
  package var openVault: (VaultLock) throws -> Data
  /// Without a chip, asks for the passphrase that opens the vault. The note says what was wrong before.
  package var askPassphrase: (_ note: String?) throws -> Data
  package var clock: () -> TimeInterval
  package static let noDesktop = "A passphrase needs a logged-in desktop session"
  /// The same where the passphrase is typed into the terminal.
  package static let noTerminal = "This needs an approval, and secret can only ask for it in a terminal"
  /// The terminal of an agent belongs to the agent. It could answer there, read along, or show another text.
  /// So the agent is told what to ask of the user, and these two texts are for it.
  package static let lockedForAgent =
    "The vault is locked. Ask the user to run secret approve in a terminal of their own, which opens it. Try "
    + "again when they say so"
  #if os(Windows)
    package static let notApproved =
      "The user refused this, or did not approve it in time on the separate screen. Ask them before you try "
      + "again"
  #else
    package static let notApproved =
      "The user refused this, or did not approve it in time with secret approve in a terminal of their own. "
      + "Ask them before you try again"
  #endif
  /// When asking for it last did not help. One command asks the service several things, and must not ask
  /// the user again for each of them.
  private var refused: TimeInterval?
  /// Whether the user may be asked. Not for tab completion, where nobody would expect it.
  package var asks = true
  /// Tells the user about something that did not stop the request.
  package var warn: (String) -> Void = {
    try? FileHandle.standardError.write(contentsOf: Data("secret: \($0)\n".utf8))
  }
  /// Tab completion must not make the user wait.
  package var seconds: TimeInterval = 30

  /// `clock` keeps counting during sleep. It is `Service.clock`, which each system has.
  package init(
    clock: @escaping () -> TimeInterval, openVault: @escaping (VaultLock) throws -> Data,
    askPassphrase: @escaping (_ note: String?) throws -> Data, exchange: @escaping Exchange
  ) {
    self.clock = clock
    self.openVault = openVault
    self.askPassphrase = askPassphrase
    self.exchange = exchange
  }

  /// Opens the vault first if the service asks for it. That needs no approval, only this computer's chip or,
  /// without one, the passphrase.
  package func send(_ message: ClientMessage) throws -> ServiceMessage {
    let reply = try exchange(message)
    guard case .locked(let locks) = reply else { return reply }
    let opened = try locks.contains { $0.unlockingHandle.isEmpty } ? typeToOpen() : open(locks)
    if case .failed(let text, let denied) = opened { return .failed(text, denied: denied) }
    let second = try exchange(message)
    if case .locked = second { throw Failure("The vault could not be opened") }
    return second
  }

  private func open(_ locks: [VaultLock]) throws -> ServiceMessage {
    guard !locks.isEmpty else {
      throw Failure("The vault is locked. Open it with secret list, and try again")
    }
    let keys = locks.compactMap { try? openVault($0) }
    guard !keys.isEmpty else {
      throw Failure("This \(Words.computer)'s security chip could not open the vault")
    }
    return try exchange(.open(keys: keys))
  }

  private func typeToOpen() throws -> ServiceMessage {
    guard asks else { throw Failure("The vault is locked") }
    if let refused, clock() < refused + 10 { throw Denied("Authentication failed") }
    var note: String?
    var reply = try exchange(.askingForPassphrase)
    while true {
      if case .failed = reply { refused = clock() }
      guard reply == .wrongPassphrase || note == nil && reply == .done else { return reply }
      let typed: Data
      do { typed = try askPassphrase(note) } catch {
        refused = clock()
        // Nobody closed a window that could not open.
        let nobodyAsked = [Self.noDesktop, Self.noTerminal, Self.lockedForAgent].contains(
          (error as? Denied)?.description)
        if !nobodyAsked { _ = try? exchange(.notTyped) }
        throw error
      }
      reply = try exchange(.unlock(typed))
      guard reply != .done else { return reply }
      note = "That was not the right passphrase."
    }
  }

  private func exchange(_ message: ClientMessage) throws -> ServiceMessage {
    let data = try Wire.encode(message)
    let reply: Data
    do { reply = try exchange(data, seconds) } catch let error as NotStarted { throw error } catch {
      throw Unanswered()
    }
    guard let answer = try? Wire.decode(ServiceMessage.self, from: reply) else { throw Unanswered() }
    return answer
  }

  /// Sends a request and, if the service asks, the user's approval of it. If the user decides about it
  /// elsewhere, `isWanted` is asked again and again meanwhile, and `ready` once before it is carried out.
  package func perform(
    _ request: ServiceRequest, prove: Prove, unlock: Unlock, isWanted: () -> Bool = { true },
    ready: () throws -> Void = {}
  ) throws -> ServiceMessage {
    let message = ClientMessage.request(request)
    var reply = try send(message)
    if reply == .notYet {
      repeat {
        guard isWanted() else {
          _ = try? send(.cancel)
          throw Denied("Cancelled")
        }
        Thread.sleep(forTimeInterval: 0.2)
        reply = try send(.waiting)
      } while reply == .notYet
      guard reply == .done else { throw Denied(Self.notApproved) }
      do { try ready() } catch {
        _ = try? send(.cancel)
        throw error
      }
      reply = try send(.carryOut)
    } else if case .challenge = reply {
      // A wrong passphrase brings the same question again.
      while case .challenge(let challenge) = reply {
        let proof: Proof
        do { proof = try prove(challenge, Wire.encode(message)) } catch {
          _ = try? send(.cancel)
          throw error
        }
        reply = try send(.proof(proof))
      }
    } else if case .unlock(let id, let locks, let handle) = reply {
      let keys: [Data]
      do { keys = try locks.map { try unlock($0, handle) } } catch {
        _ = try? send(.cancel)
        throw error
      }
      reply = try send(.unlocked(id: id, keys: keys))
    }
    if case .warning(let text, let rest) = reply {
      warn(text)
      reply = rest
    }
    if case .failed(let text, let denied) = reply {
      if denied { throw Denied(text) }
      throw Failure(text)
    }
    return reply
  }
}
