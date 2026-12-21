import Foundation

struct AllowRequest: Equatable {
  let agent: Client
  let name: String
  let kind: AccessRule.Kind
  let fields: FieldList?
  let minutes: Int
  let lifetime: TimeInterval
}

func parseAllow(_ args: [String]) throws -> AllowRequest {
  guard args.count >= 2, let agent = Client(rawValue: args[0]) else { throw Failure(usage) }
  let name = args[1]
  try validate(name)
  var kind = AccessRule.Kind.metadata
  var fields: FieldList?
  var minutes = 0
  var lifetime: TimeInterval = 30 * 86400
  var seen = Set<String>()
  var rest = args.dropFirst(2)
  while let option = rest.popFirst() {
    guard seen.insert(option).inserted else { throw Failure("Repeated option \(option)") }
    if option == "--broker" {
      kind = .check
      continue
    }
    guard ["--fetch", "--minutes", "--expires"].contains(option), let value = rest.popFirst()
    else { throw Failure(usage) }
    switch option {
    case "--fetch":
      kind = .fetch
      fields = try FieldList(value)
    case "--minutes":
      guard let number = Int(value), (0...15).contains(number) else {
        throw Failure("Use 0–15 minutes")
      }
      minutes = number
    default: lifetime = try parseLifetime(value)
    }
  }
  guard !seen.isSuperset(of: ["--broker", "--fetch"]) else {
    throw Failure("Choose --broker or --fetch")
  }
  guard !seen.contains("--minutes") || kind != .metadata else {
    throw Failure("Use --minutes with --broker or --fetch")
  }
  guard minutes == 0 || !production(name) else {
    throw Failure("Production credentials need approval every time")
  }
  return AllowRequest(
    agent: agent, name: name, kind: kind, fields: fields, minutes: minutes, lifetime: lifetime)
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
    let scope: String
    switch kind {
    case .metadata: scope = "see the name only of \(name)"
    case .check: scope = "check \(url ?? "") using \(name)"
    case .fetch:
      scope = "read \(fields?.paths.joined(separator: ", ") ?? "") from \(url ?? "") using \(name)"
    }
    let until = expires.map { " until \($0.formatted(.iso8601))" } ?? ""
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

  func summary(at now: Date) -> GrantSummary {
    GrantSummary(
      id: id, agent: agent, workspace: workspace, name: name, url: url, minutes: minutes,
      kind: kind, fields: fields, expires: expires.map { $0.formatted(.iso8601) },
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
  let expires: String?
  let expired: Bool
}
