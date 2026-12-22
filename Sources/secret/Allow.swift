import Foundation

struct AllowRequest: Equatable {
  let agent: Client
  let name: String
  let kind: AccessRule.Kind
  let fields: FieldList?
  let action: Action?
  let minutes: Int
  let lifetime: TimeInterval
}

extension AllowRequest {
  /// The grant to save, for an entry with this rule.
  func rule(workspace: Workspace, policy: String) throws -> AccessRule {
    if let action { try checkHost(of: action.url, matches: policy) }
    guard kind != .otp || EntryKind(rule: policy) == .code else {
      throw Failure("\(name) is not an authenticator code")
    }
    let url = try kind == .metadata || kind == .otp ? nil : action?.url ?? endpoint(policy).absoluteString
    // Whole seconds keep the stored, displayed and enforced times the same.
    let created = Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down))
    let rule = AccessRule(
      id: UUID(), agent: agent, workspace: workspace, name: name, url: url, minutes: minutes,
      kind: kind, fields: fields, action: action, created: created,
      expires: created.addingTimeInterval(lifetime))
    try rule.validateRule()
    return rule
  }
}

extension GrantFilter {
  /// The words after `secret access revoke`.
  init?(_ args: [String]) {
    switch (args.first, args.count) {
    case ("--all", 1): self = .all
    case ("--agent", 2):
      guard let agent = Client(rawValue: args[1]) else { return nil }
      self = .agent(agent)
    case ("--workspace", 2):
      let path = Self.realPath(args[1])
      var info = stat()
      let found = stat(path, &info) == 0
      self = .workspace(
        Workspace(
          path: path, device: found ? Int64(info.st_dev) : 0, inode: found ? info.st_ino : 0))
    case (let id?, 1):
      guard let id = UUID(uuidString: id) else { return nil }
      self = .one(id)
    default: return nil
    }
  }

  /// Follows links as grants do. The last folders may no longer exist.
  private static func realPath(_ path: String) -> String {
    if let found = realpath(path, nil) {
      defer { free(found) }
      return String(cString: found)
    }
    let url = URL(fileURLWithPath: path).standardizedFileURL
    guard url.path != "/" else { return "/" }
    return URL(fileURLWithPath: realPath(url.deletingLastPathComponent().path))
      .appendingPathComponent(url.lastPathComponent).path
  }
}

func parseAllow(
  _ args: [String], read: (String) throws -> Data = readActionFile
) throws -> AllowRequest {
  guard args.count >= 2, let agent = Client(rawValue: args[0]) else { throw Failure(usage) }
  let name = args[1]
  try validate(name)
  var kind = AccessRule.Kind.metadata
  var fields: FieldList?
  var minutes = 0
  var action: Action?
  var lifetime: TimeInterval?
  var seen = Set<String>()
  var rest = args.dropFirst(2)
  while let option = rest.popFirst() {
    guard seen.insert(option).inserted else { throw Failure("Repeated option \(option)") }
    if option == "--broker" || option == "--otp" {
      kind = option == "--otp" ? .otp : .check
      continue
    }
    guard ["--fetch", "--action", "--minutes", "--expires"].contains(option), let value = rest.popFirst()
    else { throw Failure(usage) }
    switch option {
    case "--fetch":
      kind = .fetch
      fields = try FieldList(value)
    case "--action":
      kind = .action
      action = try Action(file: read(value))
    case "--minutes":
      guard let number = Int(value), (0...15).contains(number) else {
        throw Failure("Use 0–15 minutes")
      }
      minutes = number
    default: lifetime = try parseLifetime(value)
    }
  }
  guard seen.intersection(["--broker", "--fetch", "--action", "--otp"]).count <= 1 else {
    throw Failure("Choose one of --broker, --fetch, --action or --otp")
  }
  guard !kind.isShort || lifetime ?? 0 <= AccessRule.shortLifetime else {
    throw Failure("Access to actions and codes lasts 30 days at most")
  }
  guard !seen.contains("--minutes") || kind == .check || kind == .fetch else {
    throw Failure("Use --minutes with --broker or --fetch")
  }
  guard minutes == 0 || !production(name) else {
    throw Failure("Production credentials need approval every time")
  }
  return AllowRequest(
    agent: agent, name: name, kind: kind, fields: fields, action: action, minutes: minutes,
    lifetime: lifetime ?? (kind.isShort ? 7 : 30) * 86400)
}

func readActionFile(_ path: String) throws -> Data {
  guard let file = FileHandle(forReadingAtPath: path) else { throw Failure("Cannot read \(path)") }
  defer { try? file.close() }
  // One extra byte lets the size check notice a file that is too large.
  return try file.read(upToCount: Action.maximumSize + 1) ?? Data()
}

private func parseLifetime(_ text: String) throws -> TimeInterval {
  guard let match = text.wholeMatch(of: #/([0-9]{1,4})([hd])/#), let number = Double(match.1),
    case let seconds = number * (match.2 == "h" ? 3600 : 86400),
    AccessRule.lifetime.contains(seconds)
  else { throw Failure("Use an expiry from 1h to 90d") }
  return seconds
}

extension AccessRule {
  /// Text for the approval prompt when the user creates this grant.
  var approval: String {
    let until = expires.map { " until \($0.formatted(.iso8601))" } ?? ""
    let scope: String
    switch kind {
    case .otp:
      return "Allow \(agent.rawValue) to ask for sign-in codes of \(name), which it will see, "
        + "in \(workspace.path)\(until). Touch ID every time"
    case .metadata: scope = "see the name only of \(name)"
    case .check: scope = "check \(url ?? "") using \(name)"
    case .fetch:
      scope = "read \(fields?.paths.joined(separator: ", ") ?? "") from \(url ?? "") using \(name)"
    case .action:
      scope = "run \(action?.name ?? "") (\(action?.method ?? "") \(url ?? "")) using \(name)"
    }
    return "Allow \(agent.rawValue) to \(scope) in \(workspace.path)\(until). Reuse: \(minutes) min"
  }

  /// Text for the approval prompt each time the grant is used. It always names the fields a
  /// fetch grant can read, because one approval can cover both a check and a fetch.
  var usePrompt: String {
    let request =
      fields.map { "Read \($0.paths.joined(separator: ", ")) from \(url ?? "")" }
      ?? "GET \(url ?? "")"
    return "\(request) using \(name) for \(agent.rawValue) in \(workspace.path)."
      + " Reuse: \(minutes) min"
  }

  /// Text for the approval prompt before each code. The folder can be long, so it comes last.
  var codePrompt: String {
    "Give \(agent.rawValue) the current code for \(name), which it will see, in \(workspace.path)"
  }

  /// Everything the user should read before allowing a change.
  var reviewText: String {
    """
    Action: \(action?.name ?? "")
    Sends: \(action?.method ?? "") \(url ?? "")
    Agent: \(agent.rawValue)
    Project: \(workspace.path)
    Credential: \(name)
    Expires: \(expires?.formatted(.iso8601) ?? "never")

    \(action?.review ?? "")
    """
  }

  /// Text for the approval prompt before each change. The parts that vary come first.
  func actPrompt(_ choices: String) -> String {
    let values = choices.isEmpty ? "" : " with \(choices)"
    let address = (url ?? "").dropFirst("https://".count)
    return "Run \(action?.name ?? "")\(values): \(action?.method ?? "") \(address)"
      + " using \(name) for \(agent.rawValue) in \(workspace.path)"
  }

  func summary(at now: Date) -> GrantSummary {
    GrantSummary(
      id: id, agent: agent, workspace: workspace, name: name, url: url, minutes: minutes,
      kind: kind, fields: fields, action: action?.name, definition: action?.definition,
      expires: expires.map { $0.formatted(.iso8601) },
      expired: !active(at: now))
  }
}

/// Output of `secret access list`. The first six keys match v0.4.0.
struct GrantSummary: Encodable {
  let id: UUID
  let agent: Client
  let workspace: Workspace
  let name: String
  let url: String?
  let minutes: Int
  let kind: AccessRule.Kind
  let fields: FieldList?
  let action: String?
  let definition: String?
  let expires: String?
  let expired: Bool
  /// Present only for a grant that the isolated service holds.
  var isolated: Bool?
}
