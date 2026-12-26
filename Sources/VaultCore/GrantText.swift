import Foundation

extension AccessRule {
  /// The folder the grant names, marked when it covers the whole repository.
  package var place: String {
    repoScope == nil ? workspace.path : "\(workspace.path) (whole repository)"
  }

  /// Text for the approval prompt when the user creates this grant.
  package var approval: String {
    let until = expires.map { " until \($0.formatted(.iso8601))" } ?? ""
    let scope: String
    switch kind {
    case .otp:
      return "Allow \(Words.agent(agent)) to ask for sign-in codes of \(name), which it will see, "
        + "in \(place)\(until). Asks every time"
    case .metadata: scope = "see the name only of \(name)"
    case .check: scope = "check \(url ?? "") using \(name)"
    case .fetch:
      scope = "read \(fields?.paths.joined(separator: ", ") ?? "") from \(url ?? "") using \(name)"
    case .action:
      scope = "run \(action?.name ?? "") (\(action?.method ?? "") \(url ?? "")) using \(name)"
    }
    return "Allow \(Words.agent(agent)) to \(scope) in \(place)\(until). Reuse: \(minutes) min"
  }

  /// Text for the approval prompt each time the grant is used. It always names the fields a
  /// fetch grant can read, because one approval can cover both a check and a fetch.
  package var usePrompt: String {
    let request =
      fields.map { "Read \($0.paths.joined(separator: ", ")) from \(url ?? "")" }
      ?? "GET \(url ?? "")"
    return "\(request) using \(name) for \(Words.agent(agent)) in \(place)."
      + " Reuse: \(minutes) min"
  }

  /// Text for the approval prompt before each code. The folder can be long, so it comes last.
  package var codePrompt: String {
    "Give \(Words.agent(agent)) the current code for \(name), which it will see, in \(place)"
  }

  /// Everything the user should read before allowing a change.
  package var reviewText: String {
    """
    Action: \(action?.name ?? "")
    Sends: \(action?.method ?? "") \(url ?? "")
    Agent: \(Words.agent(agent))
    Project: \(place)
    Credential: \(name)
    Expires: \(expires?.formatted(.iso8601) ?? "never")

    \(action?.review ?? "")
    """
  }

  /// Text for the approval prompt before each change. The parts that vary come first.
  package func actPrompt(_ choices: String) -> String {
    let values = choices.isEmpty ? "" : " with \(choices)"
    let address = (url ?? "").dropFirst("https://".count)
    return "Run \(action?.name ?? "")\(values): \(action?.method ?? "") \(address)"
      + " using \(name) for \(Words.agent(agent)) in \(place)"
  }

  package func summary(at now: Date) -> GrantSummary {
    GrantSummary(
      id: id, agent: agent, workspace: workspace, name: name, url: url, minutes: minutes,
      kind: kind, fields: fields, action: action?.name, definition: action?.definition,
      expires: expires.map { $0.formatted(.iso8601) },
      expired: !active(at: now), agentVerified: Words.agentVerified,
      repo: repoScope != nil ? true : nil)
  }
}

/// Output of `secret access list`. The first six keys match v0.4.0.
package struct GrantSummary: Encodable {
  package let id: UUID
  package let agent: Client
  let workspace: Workspace
  package let name: String
  let url: String?
  let minutes: Int
  let kind: AccessRule.Kind
  let fields: FieldList?
  let action: String?
  let definition: String?
  package let expires: String?
  let expired: Bool
  /// Present only for a grant that the isolated service holds.
  package var isolated: Bool?
  /// Not there on a Mac, where it always is.
  var agentVerified: Bool?
  /// True when the grant covers the whole repository (allowed with --repo); absent otherwise.
  var repo: Bool?
}
