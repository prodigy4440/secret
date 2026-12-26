import Foundation

package enum Client: String, Codable, CaseIterable {
  case codex, claude, omp

  package var requirement: String {
    let signer: (String, String)
    switch self {
    case .codex: signer = ("2DC432GLL2", "identifier \"codex\"")
    case .claude: signer = ("Q6L2SF6YDW", "identifier \"com.anthropic.claude-code\"")
    case .omp: signer = ("VTLHGQC72S", "(identifier \"omp-darwin-arm64\" or identifier \"omp-darwin-x64\")")
    }
    return
      "anchor apple generic and certificate leaf[subject.OU] = \"\(signer.0)\" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and \(signer.1)"
  }
}

package struct Workspace: Codable, Hashable {
  package let path: String
  let device: Int64
  package let inode: UInt64

  package init(path: String, device: Int64, inode: UInt64) {
    self.path = path
    self.device = device
    self.inode = inode
  }

  package var label: String { "\(device)-\(inode)" }
}

package struct AccessRule: Codable, Hashable {
  /// What the agent may do with the credential. None of these return its value. `otp` returns codes
  /// made from an authenticator setup key.
  package enum Kind: String, Codable {
    case metadata, check, fetch, action, otp

    /// Changes and codes can do more harm, so access to them ends sooner.
    package var isShort: Bool { self == .action || self == .otp }
  }

  package let id: UUID
  package let agent: Client
  package let workspace: Workspace
  package let name: String
  package let url: String?
  package let minutes: Int
  package let kind: Kind
  package let fields: FieldList?
  package let action: Action?
  // Grants written by v0.4.0 have no dates and never expire.
  package let created: Date?
  package let expires: Date?
  // Set only when the grant was allowed with --repo: the repository it covers, by common-dir identity.
  package let repoScope: RepoScope?

  package init(
    id: UUID, agent: Client, workspace: Workspace, name: String, url: String?, minutes: Int,
    kind: Kind? = nil, fields: FieldList? = nil, action: Action? = nil, created: Date? = nil,
    expires: Date? = nil, repoScope: RepoScope? = nil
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
    self.repoScope = repoScope
  }

  package func active(at now: Date) -> Bool {
    guard let created, let expires else { return created == nil && expires == nil }
    return created <= now && now < expires
  }

  package func validateRule() throws {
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

  package static let lifetime: ClosedRange<TimeInterval> = 3600...(90 * 86400)
  package static let shortLifetime: TimeInterval = 30 * 86400

  /// Whether this grant applies to a caller in `workspace` whose repository resolved to `repo`. An
  /// ordinary grant matches only its exact directory. A `--repo` grant also matches any directory whose
  /// repository identity equals its own, so sibling worktrees share it. `repo` is nil when the caller is
  /// in no repository or the worktree link did not verify, so repo matching then fails closed.
  package func covers(workspace: Workspace, repo: RepoScope?) -> Bool {
    if self.workspace == workspace { return true }
    if let repoScope, let repo, repoScope == repo { return true }
    return false
  }

  /// A credential can have one normal grant, plus any number of differently named actions.
  package func conflicts(with other: AccessRule) -> Bool {
    agent == other.agent && workspace == other.workspace && name == other.name
      && action?.name == other.action?.name
  }
}

/// Grants are nested under "grant" so v0.4.0 refuses them instead of ignoring newer limits.
package enum GrantFormat {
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
    "kind", "fields", "action", "created", "expires", "repoScope",
  ])

  package static func encode(_ rule: AccessRule) throws -> Data {
    guard rule.created != nil, rule.expires != nil else { throw Failure("New grants must expire") }
    // Only a repo-scoped grant needs version 3; an ordinary one stays version 2, which an older
    // version still reads. A repo grant has a key an older version does not know, so it refuses it.
    return try JSONEncoder().encode(Envelope(version: rule.repoScope == nil ? 2 : 3, grant: rule))
  }

  /// Whether a file that cannot be used now could still allow access to `name`, for example with a newer
  /// version of this program.
  package static func couldAllow(_ name: String, _ data: Data) -> Bool {
    guard let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return false }
    let grant = json["grant"] as? [String: Any] ?? json
    return (grant["name"] as? String).map { $0 == name } ?? true
  }

  package static func decode(_ data: Data) throws -> AccessRule {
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
    guard envelope.version == 2 || envelope.version == 3, envelope.grant.created != nil,
      envelope.grant.expires != nil
    else {
      throw Failure("Unsupported grant")
    }
    return envelope.grant
  }
}

/// The credential only ever goes to the host the user registered for it.
package func checkHost(of url: String, matches registered: String) throws {
  let target = try endpoint(url)
  let known = try endpoint(registered)
  guard target.host?.lowercased() == known.host?.lowercased(),
    target.port ?? 443 == known.port ?? 443
  else { throw Denied("Actions must use the host registered with secret protect") }
}
