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

  extension Places {
    /// Before an uninstall, for somebody who wants to go on without `secret`.
    func fillKeyring() throws {
      let keyring = try Keyring()
      let entries = try entriesToBackUp(besides: [])
      guard !entries.isEmpty else { throw Failure("No credentials to export") }
      print(
        "Other programs of yours can usually read the keyring of the desktop without asking you. "
          + "An encrypted backup is safer: secret backup FILE")
      // The arguments of secret-tool, which has no other way to take them.
      print(
        "While they are copied, other users of this computer can see their names and usernames, but not "
          + "their values.")
      _ = try request(
        .export(login: 0, production: false, path: ServiceRequest.desktopKeyring))
      let released = try entries.map(release)
      forget()
      // One of them would look like a real credential there.
      for entry in released where !entry.isDecoy { try keyring.save(entry) }
      let count = released.filter { !$0.isDecoy }.count
      print("Copied \(count) credential\(count == 1 ? "" : "s") to the keyring of the desktop.")
      if count < released.count { print("Decoys were left out.") }
      print("They have the attribute \"application\" with the value \"secret\" there.")
    }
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
