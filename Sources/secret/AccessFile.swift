import Foundation
import VaultCore

struct AccessFile {
  let directory: URL
  init(directory: URL = Audit.directory.appendingPathComponent("access")) { self.directory = directory }
  func file(_ id: UUID) -> URL { directory.appendingPathComponent(id.uuidString + ".json") }

  /// Changes whenever many grants are revoked, so that one being approved right then is dropped.
  private var revocation: URL { directory.appendingPathExtension("revoked") }
  private func lastRevocation() -> Data? { try? Data(contentsOf: revocation) }
  func dropOpenApprovals() throws {
    try FileManager.default.createDirectory(
      at: revocation.deletingLastPathComponent(), withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700])
    try Data(UUID().uuidString.utf8).write(to: revocation, options: .atomic)
  }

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

  /// Like `rules`, but one bad file does not hide the others.
  func readable() throws -> (rules: [AccessRule], damaged: [URL]) {
    var rules: [AccessRule] = []
    var damaged: [URL] = []
    for url in try grantFiles() {
      if let rule = try? load(url) { rules.append(rule) } else { damaged.append(url) }
    }
    return (rules, damaged)
  }

  /// Whether a file that cannot be used now could allow access to `name` later.
  func couldAllow(_ name: String, _ url: URL) -> Bool {
    let info = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
    // Such a file is never used.
    if let info, info.isRegularFile != true || info.isSymbolicLink == true { return false }
    guard let data = try? Data(contentsOf: url) else { return true }
    return GrantFormat.couldAllow(name, data)
  }

  /// Removes matching grants, even if another file is damaged or the history cannot be written.
  func revoke(_ filter: GrantFilter, audit: Audit) throws -> (count: Int, damaged: [String]) {
    var count = 0
    var damaged: [String] = []
    var failed: [String] = []
    var marked = true
    if case .one = filter {
    } else {
      do { try dropOpenApprovals() } catch { marked = false }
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
      if UserFiles.remove(url.path) { count += 1 } else { failed.append(url.path) }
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
    guard request.kind != .signIn else {
      throw Failure("No login is called \(Login(password: name)?.name ?? name). Run secret login list")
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
      _ = UserFiles.remove(file(rule.id).path)
      throw revoked
    }
    for old in expired { try FileManager.default.removeItem(at: file(old.id)) }
    print("Allowed \(rule.id)")
  }
}

extension AccessRule {
  /// What allows the same again, for as long. Nil if this has already ended.
  var command: String? {
    guard active(at: Date()) else { return nil }
    var words = ["secret access allow", agent.rawValue, kind == .signIn ? login : name]
    switch kind {
    case .metadata: break
    case .check: words.append("--broker")
    case .fetch: words.append("--fetch " + (fields?.paths.joined(separator: ",") ?? ""))
    // The definition was in a file of the user.
    case .action: words.append("--action FILE")
    case .otp: words.append("--otp")
    case .signIn: words.append("--sign-in --browser \(browser ?? "")")
    }
    if minutes > 0 { words.append("--minutes \(minutes)") }
    if let created, let expires {
      let hours = Int(expires.timeIntervalSince(created) / 3600)
      words.append("--expires " + (hours % 24 == 0 ? "\(hours / 24)d" : "\(hours)h"))
    }
    return words.joined(separator: " ")
  }
}
