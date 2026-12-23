import Foundation
import Prompt
import Security

enum Client: String, Codable, CaseIterable {
  case codex, claude, omp

  var requirement: String {
    let signer: (String, String)
    switch self {
    case .codex: signer = ("2DC432GLL2", "identifier \"codex\"")
    case .claude: signer = ("Q6L2SF6YDW", "identifier \"com.anthropic.claude-code\"")
    case .omp: signer = ("VTLHGQC72S", "(identifier \"omp-darwin-arm64\" or identifier \"omp-darwin-x64\")")
    }
    return
      "anchor apple generic and certificate leaf[subject.OU] = \"\(signer.0)\" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and \(signer.1)"
  }

  func verifyExecutable(_ url: URL) throws {
    var code: SecStaticCode?
    var required: SecRequirement?
    guard SecStaticCodeCreateWithPath(url.resolvingSymlinksInPath() as CFURL, [], &code) == errSecSuccess,
      let code,
      SecRequirementCreateWithString(requirement as CFString, [], &required) == errSecSuccess, let required
    else {
      throw Denied("Signature unavailable")
    }
    let status = SecStaticCodeCheckValidity(code, [], required)
    guard status == errSecSuccess else { throw Denied("Signature verification failed (\(status))") }
  }

  static func identify(_ parent: pid_t) throws -> Client {
    var pid = parent
    for _ in 0..<8 {
      guard pid > 1, secret_process_chain_owned(pid, getuid()) != 0 else {
        throw Denied("Unverified process chain")
      }
      var code: SecCode?
      let attrs = [kSecGuestAttributePid as String: NSNumber(value: pid)]
      if SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, [], &code) == errSecSuccess,
        let code
      {
        for client in allCases {
          var requirement: SecRequirement?
          if SecRequirementCreateWithString(client.requirement as CFString, [], &requirement)
            == errSecSuccess,
            let requirement, SecCodeCheckValidity(code, [], requirement) == errSecSuccess
          {
            return client
          }
        }
      }
      var info = proc_bsdinfo()
      let size = Int32(MemoryLayout<proc_bsdinfo>.size)
      guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { break }
      pid = pid_t(info.pbi_ppid)
    }
    throw Denied("No approved signed client in parent chain")
  }
}

struct Workspace: Codable, Hashable {
  let path: String
  let device: Int64
  let inode: UInt64

  static func current() throws -> Workspace {
    let path = FileManager.default.currentDirectoryPath
    var actual = stat()
    var named = stat()
    guard path.hasPrefix("/"), !path.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
      stat(".", &actual) == 0, stat(path, &named) == 0,
      actual.st_dev == named.st_dev, actual.st_ino == named.st_ino
    else { throw Denied("Workspace unavailable") }
    return Workspace(path: path, device: Int64(actual.st_dev), inode: actual.st_ino)
  }
  var label: String { "\(device)-\(inode)" }
}

struct AccessRule: Codable, Hashable {
  /// What the agent may do with the credential. None of these return its value. `otp` returns codes
  /// made from an authenticator setup key.
  enum Kind: String, Codable {
    case metadata, check, fetch, action, otp

    /// Changes and codes can do more harm, so access to them ends sooner.
    var isShort: Bool { self == .action || self == .otp }
  }

  let id: UUID
  let agent: Client
  let workspace: Workspace
  let name: String
  let url: String?
  let minutes: Int
  let kind: Kind
  let fields: FieldList?
  let action: Action?
  // Grants written by v0.4.0 have no dates and never expire.
  let created: Date?
  let expires: Date?

  init(
    id: UUID, agent: Client, workspace: Workspace, name: String, url: String?, minutes: Int,
    kind: Kind? = nil, fields: FieldList? = nil, action: Action? = nil, created: Date? = nil,
    expires: Date? = nil
  ) {
    self.id = id
    self.agent = agent
    self.workspace = workspace
    self.name = name
    self.url = url
    self.minutes = minutes
    self.kind = kind ?? (url == nil ? .metadata : .check)
    self.fields = fields
    self.action = action
    self.created = created
    self.expires = expires
  }

  func active(at now: Date) -> Bool {
    guard let created, let expires else { return created == nil && expires == nil }
    return created <= now && now < expires
  }

  func validateRule() throws {
    try validate(name)
    guard (0...15).contains(minutes), minutes == 0 || (url != nil && !production(name)) else {
      throw Failure("Use 0–15 minutes for non-production broker checks only")
    }
    if let url { _ = try endpoint(url) }
    guard (kind == .metadata || kind == .otp) == (url == nil), (kind == .fetch) == (fields != nil),
      (kind == .action) == (action != nil), action == nil || (action?.url == url && minutes == 0)
    else {
      throw Failure("Grant type does not match its limits")
    }
    switch (created, expires) {
    case (nil, nil): break
    case (let created?, let expires?):
      let seconds = expires.timeIntervalSince(created)
      guard Self.lifetime.contains(seconds), !kind.isShort || seconds <= Self.shortLifetime else {
        throw Failure("Grants last from 1 hour to 90 days, or 30 days for actions and codes")
      }
    default: throw Failure("Incomplete grant dates")
    }
  }

  static let lifetime: ClosedRange<TimeInterval> = 3600...(90 * 86400)
  static let shortLifetime: TimeInterval = 30 * 86400

  /// A credential can have one normal grant, plus any number of differently named actions.
  func conflicts(with other: AccessRule) -> Bool {
    agent == other.agent && workspace == other.workspace && name == other.name
      && action?.name == other.action?.name
  }
}

/// Grants are nested under "grant" so v0.4.0 refuses them instead of ignoring newer limits.
enum GrantFormat {
  private struct Envelope: Codable {
    let version: Int
    let grant: AccessRule
  }
  private struct V040: Codable {
    let id: UUID
    let agent: Client
    let workspace: Workspace
    let name: String
    let url: String?
    let minutes: Int
  }
  private static let oldKeys: Set = ["id", "agent", "workspace", "name", "url", "minutes"]
  private static let newKeys = oldKeys.union([
    "kind", "fields", "action", "created", "expires",
  ])

  static func encode(_ rule: AccessRule) throws -> Data {
    guard rule.created != nil, rule.expires != nil else { throw Failure("New grants must expire") }
    return try JSONEncoder().encode(Envelope(version: 2, grant: rule))
  }

  static func decode(_ data: Data) throws -> AccessRule {
    guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
      throw Failure("Expected a grant")
    }
    if json["version"] == nil {
      guard Set(json.keys).isSubset(of: oldKeys) else { throw Failure("Unknown grant setting") }
      let old = try JSONDecoder().decode(V040.self, from: data)
      return AccessRule(
        id: old.id, agent: old.agent, workspace: old.workspace, name: old.name, url: old.url,
        minutes: old.minutes)
    }
    guard Set(json.keys) == ["version", "grant"], let grant = json["grant"] as? [String: Any],
      Set(grant.keys).isSubset(of: newKeys)
    else { throw Failure("Unknown grant setting") }
    let envelope = try JSONDecoder().decode(Envelope.self, from: data)
    guard envelope.version == 2, envelope.grant.created != nil, envelope.grant.expires != nil else {
      throw Failure("Unsupported grant")
    }
    return envelope.grant
  }
}

/// The credential only ever goes to the host the user registered for it.
func checkHost(of url: String, matches registered: String) throws {
  let target = try endpoint(url)
  let known = try endpoint(registered)
  guard target.host?.lowercased() == known.host?.lowercased(),
    target.port ?? 443 == known.port ?? 443
  else { throw Denied("Actions must use the host registered with secret protect") }
}

struct AccessFile {
  let directory: URL
  init(directory: URL = Audit.directory.appendingPathComponent("access")) { self.directory = directory }
  func file(_ id: UUID) -> URL { directory.appendingPathComponent(id.uuidString + ".json") }

  /// Changes whenever many grants are revoked, so that one being approved right then is dropped.
  private var revocation: URL { directory.appendingPathExtension("revoked") }
  private func lastRevocation() -> Data? { try? Data(contentsOf: revocation) }

  private func grantFiles() throws -> [URL] {
    guard FileManager.default.fileExists(atPath: directory.path) else { return [] }
    return try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
      .filter { $0.pathExtension == "json" }
  }

  private func load(_ url: URL) throws -> AccessRule {
    do {
      let info = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
      guard info.isRegularFile == true, info.isSymbolicLink != true else {
        throw Failure("Not a regular file")
      }
      let rule = try GrantFormat.decode(Data(contentsOf: url))
      guard file(rule.id).lastPathComponent == url.lastPathComponent else {
        throw Failure("Grant ID mismatch")
      }
      try rule.validateRule()
      return rule
    } catch {
      // One unreadable grant blocks all of them, so say which file needs attention.
      throw Denied(
        "Invalid or newer grant file. Update secret, or remove the file and grant again: \(url.path)")
    }
  }

  func rules() throws -> [AccessRule] {
    try grantFiles().map(load).sorted { $0.id.uuidString < $1.id.uuidString }
  }

  /// Removes matching grants, even if another file is damaged or the history cannot be written.
  func revoke(_ filter: GrantFilter, audit: Audit) throws -> (count: Int, damaged: [String]) {
    var count = 0
    var damaged: [String] = []
    var failed: [String] = []
    var marked = true
    if case .one = filter {
    } else {
      do {
        try FileManager.default.createDirectory(
          at: revocation.deletingLastPathComponent(), withIntermediateDirectories: true,
          attributes: [.posixPermissions: 0o700])
        try Data(UUID().uuidString.utf8).write(to: revocation, options: .atomic)
      } catch { marked = false }
    }
    for url in try grantFiles() {
      let rule = try? load(url)
      let id = UUID(uuidString: url.deletingPathExtension().lastPathComponent)
      guard rule.map(filter.matches) ?? (filter == .all || filter == id.map(GrantFilter.one)) else {
        if rule == nil { damaged.append(url.path) }
        continue
      }
      let label = rule.map { "/\($0.agent.rawValue)/\($0.workspace.label)" } ?? ""
      try? audit.begin("revoke" + label, rule?.name ?? "damaged-grant", native: false)
      if unlink(url.path) == 0 { count += 1 } else { failed.append(url.path) }
    }
    guard failed.isEmpty else {
      throw Failure("Could not remove \(failed.joined(separator: ", ")). Remove it yourself")
    }
    guard marked else {
      throw Failure("Do not approve any access prompt that is still open. It could not be cancelled")
    }
    return (count, damaged)
  }

  func insert(_ rule: AccessRule) throws {
    try rule.validateRule()
    try FileManager.default.createDirectory(
      at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let data = try GrantFormat.encode(rule)
    try data.write(to: file(rule.id), options: .withoutOverwriting)
  }

  func matching(_ agent: Client, _ workspace: Workspace, now: Date = Date()) throws -> [AccessRule] {
    let selected = try rules().filter { $0.agent == agent && $0.workspace == workspace && $0.active(at: now) }
    for (index, rule) in selected.enumerated() {
      guard !selected[..<index].contains(where: rule.conflicts) else { throw Denied("Duplicate rules") }
    }
    return selected
  }

  func manage(_ args: [String], store: Store) throws {
    if args == ["list"] {
      try emitJSON(rules().map { $0.summary(at: Date()) })
      return
    }
    guard args.first == "allow" else { throw Failure(usage) }
    let request = try parseAllow(Array(args.dropFirst()))
    let agent = request.agent
    let name = request.name
    let workspace = try Workspace.current()
    let before = lastRevocation()
    try store.audit.begin("allow/\(agent.rawValue)/\(workspace.label)", name, native: false)
    guard request.kind != .otp else {
      throw Failure("No isolated authenticator code is called \(name). Run secret otp add \(name)")
    }
    let policy = try store.policy(name)
    let rule = try request.rule(workspace: workspace, policy: policy)
    guard try !rules().contains(where: { $0.conflicts(with: rule) && $0.active(at: Date()) }) else {
      throw Failure("Revoke the existing rule first")
    }
    // Terminal output may go to an agent, so the user reviews a change in a window.
    if rule.action != nil { try store.review(rule.reviewText) }
    let revoked = Denied("Access was revoked while this approval was open")
    do {
      try whileAllowed(Cancellation(), { lastRevocation() == before }) {
        try store.confirm(rule.approval, cancellation: $0)
      }
    } catch { throw lastRevocation() == before ? error : revoked }
    let expired = try rules().filter { $0.conflicts(with: rule) && !$0.active(at: Date()) }
    try insert(rule)
    // Checked after saving: a revocation either sees the new file, or is noticed here.
    guard lastRevocation() == before else {
      unlink(file(rule.id).path)
      throw revoked
    }
    for old in expired { try FileManager.default.removeItem(at: file(old.id)) }
    print("Allowed \(rule.id)")
  }
}
