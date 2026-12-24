#if !os(macOS)
  import Foundation
  import VaultCore

  // Takes the place of Move.swift, Import.swift and the login Keychain on systems without one. Credentials
  // are only in the vault there.

  let hasLoginKeychain = false

  /// Always empty.
  struct Store {
    let native: Bool
    let audit = Audit()
    let biometrics = false

    init(native: Bool = false) { self.native = native }

    func checkBackend() throws { if native { throw Places.noLoginKeychain } }
    func names() throws -> [String] { [] }

    private func missing(_ name: String) -> Failure { Failure("Unknown entry \(name)") }

    @discardableResult
    func authorize(
      _ name: String, _ action: String, creating: Bool = false, force: Bool = false, detail: String = ""
    ) throws -> String {
      try validate(name)
      throw creating ? Places.noLoginKeychain : missing(name)
    }
    func policy(_ name: String) throws -> String { throw missing(name) }
    func details(_ name: String) throws -> (description: String, modified: Date?) { throw missing(name) }
    func read(_ name: String) throws -> String { throw missing(name) }
    func change(_ name: String, _ change: Change) throws { throw missing(name) }
    func delete(_ name: String) throws { throw missing(name) }
    func rotate(_ name: String, prompt: () throws -> String) throws { throw missing(name) }
    func unprotect(_ name: String) throws { throw missing(name) }
    func save(_ name: String, _ value: String, replace: Bool, description: String? = nil) throws {
      throw Places.noLoginKeychain
    }
    func create(_ entry: BackupEntry) throws -> Bool { throw Places.noLoginKeychain }
    func confirm(_ reason: String, seconds: TimeInterval = 60, cancellation: Cancellation? = nil) throws {
      throw Places.noLoginKeychain
    }

    enum Change { case description(String), rule(String), name(String) }

    func fetch(_ url: URL, token: String) async throws -> Web.Reply { throw Places.noLoginKeychain }
    func checkEndpoint(_ url: URL, name: String) async throws { throw missing(name) }
    func fetchEndpoint(_ url: URL, name: String) async throws -> Web.Reply { throw missing(name) }
    func sendAction(
      _ url: URL, method: String, body: Data?, name: String, begin: () throws -> Void
    ) async throws -> Outcome { throw missing(name) }

    // These two are also for credentials in the vault.
    func review(_ text: String) throws { try Platform.review(text) }
    func agent(_ process: Int32) throws -> Client { try Platform.agent(process) }
  }

  struct Move {
    enum Step { case saved }
    let places: Places
    func run(_ args: [String]) throws { throw Places.noLoginKeychain }
    func importAll(apply: Bool) throws { throw Places.noLoginKeychain }
    func offerImport() throws {}
    static func forgetOld() throws { throw Places.noLoginKeychain }
  }
#endif
