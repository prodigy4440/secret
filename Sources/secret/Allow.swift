import Foundation
import VaultCore

struct AllowRequest: Equatable {
  let agent: Client
  let name: String
  let kind: AccessRule.Kind
  let fields: FieldList?
  let action: Action?
  var browser: String?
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
    guard kind != .signIn || EntryKind(rule: policy) == .password else {
      throw Failure("\(name) is not the password of a login")
    }
    let url =
      try [.metadata, .otp, .signIn].contains(kind) ? nil : action?.url ?? endpoint(policy).absoluteString
    // Whole seconds keep the stored, displayed and enforced times the same.
    let created = Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down))
    let rule = AccessRule(
      id: UUID(), agent: agent, workspace: workspace, name: name, url: url, minutes: minutes,
      kind: kind, fields: fields, action: action, browser: browser, created: created,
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
      self = .workspace(Workspace(named: args[1]))
    case (let id?, 1):
      guard let id = UUID(uuidString: id) else { return nil }
      self = .one(id)
    default: return nil
    }
  }
}

func parseAllow(
  _ args: [String], read: (String) throws -> Data = readActionFile
) throws -> AllowRequest {
  guard args.count >= 2, let agent = Client(rawValue: args[0]) else { throw Failure(usage) }
  var name = args[1]
  try validate(name)
  var browser: String?
  var kind = AccessRule.Kind.metadata
  var fields: FieldList?
  var minutes = 0
  var action: Action?
  var lifetime: TimeInterval?
  var seen = Set<String>()
  var rest = args.dropFirst(2)
  while let option = rest.popFirst() {
    guard seen.insert(option).inserted else { throw Failure("Repeated option \(option)") }
    if let flag = ["--broker": AccessRule.Kind.check, "--otp": .otp, "--sign-in": .signIn][option] {
      kind = flag
      continue
    }
    guard ["--fetch", "--action", "--browser", "--minutes", "--expires"].contains(option),
      let value = rest.popFirst()
    else { throw Failure(usage) }
    switch option {
    case "--fetch":
      kind = .fetch
      fields = try FieldList(value)
    case "--action":
      kind = .action
      action = try Action(file: read(value))
    case "--browser":
      try Browser.check(name: value)
      browser = value
    case "--minutes":
      guard let number = Int(value), (0...15).contains(number) else {
        throw Failure("Use 0–15 minutes")
      }
      minutes = number
    default: lifetime = try parseLifetime(value)
    }
  }
  guard seen.intersection(["--broker", "--fetch", "--action", "--otp", "--sign-in"]).count <= 1 else {
    throw Failure("Choose one of --broker, --fetch, --action, --otp or --sign-in")
  }
  guard (kind == .signIn) == (browser != nil) else {
    throw Failure("Use --sign-in and --browser NAME together")
  }
  if kind == .signIn {
    try Login.check(name: name)
    name = Login(name: name).password
  }
  guard !kind.isShort || lifetime ?? 0 <= AccessRule.shortLifetime else {
    throw Failure("Access to actions, codes and sign-ins lasts 30 days at most")
  }
  guard !seen.contains("--minutes") || kind == .check || kind == .fetch else {
    throw Failure("Use --minutes with --broker or --fetch")
  }
  guard minutes == 0 || !production(name) else {
    throw Failure("Production credentials need approval every time")
  }
  return AllowRequest(
    agent: agent, name: name, kind: kind, fields: fields, action: action, browser: browser, minutes: minutes,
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
