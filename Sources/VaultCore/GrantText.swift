import Foundation

extension AccessRule {
  /// Text for the approval prompt when the user creates this grant.
  package var approval: String {
    let until = expires.map { " until \($0.formatted(.iso8601))" } ?? ""
    let scope: String
    switch kind {
    case .otp:
      return "Allow \(Words.agent(agent)) to ask for sign-in codes of \(name), which it will see, "
        + "in \(workspace.path)\(until). Asks every time"
    case .signIn:
      return
        "Allow \(Words.agent(agent)) to sign in to \(login) in the browser \"\(browser ?? "")\", without "
        + "seeing the password or code, in \(workspace.path)\(until). Asks every time"
    case .metadata: scope = "see the name only of \(name)"
    case .check: scope = "check \(url ?? "") using \(name)"
    case .fetch:
      scope = "read \(fields?.paths.joined(separator: ", ") ?? "") from \(url ?? "") using \(name)"
    case .action:
      scope = "run \(action?.name ?? "") (\(action?.method ?? "") \(url ?? "")) using \(name)"
    }
    return "Allow \(Words.agent(agent)) to \(scope) in \(workspace.path)\(until). Reuse: \(minutes) min"
  }

  /// Text for the approval prompt each time the grant is used. It always names the fields a
  /// fetch grant can read, because one approval can cover both a check and a fetch.
  package var usePrompt: String {
    let request =
      fields.map { "Read \($0.paths.joined(separator: ", ")) from \(url ?? "")" }
      ?? "GET \(url ?? "")"
    return "\(request) using \(name) for \(Words.agent(agent)) in \(workspace.path)."
      + " Reuse: \(minutes) min"
  }

  /// Text for the approval prompt before each code. The folder can be long, so it comes last.
  package var codePrompt: String {
    "Give \(Words.agent(agent)) the current code for \(name), which it will see, in \(workspace.path)"
  }

  /// The name that the agent uses for a sign-in.
  package var login: String { Login(password: name)?.name ?? name }

  /// Text for the approval prompt before a password is filled in at this site.
  func signInPrompt(at places: [String], username: String?, opensOthers: Bool) -> String {
    "Sign in to \(login)" + (username.map { " as \"\(ServiceRequest.short($0))\"" } ?? "")
      + " at \(Self.text(places))"
      + " for \(Words.agent(agent)), in the browser \"\(browser ?? "")\""
      + (opensOthers ? ". Other sites that use this sign-in open too" : "") + ". Folder: \(workspace.path)"
  }

  /// The first is where the page is.
  private static func text(_ places: [String]) -> String {
    places[0]
      + (places.count > 1 ? ", which can send it to \(places.dropFirst().joined(separator: " or "))" : "")
  }

  func signInCodePrompt(at places: [String]) -> String {
    "Fill in the current code for \(login) at \(Self.text(places)) for \(Words.agent(agent)), which does not see it, "
      + "in the browser \"\(browser ?? "")\". Folder: \(workspace.path)"
  }

  /// Everything the user should read before allowing a change.
  package var reviewText: String {
    """
    Action: \(action?.name ?? "")
    Sends: \(action?.method ?? "") \(url ?? "")
    Agent: \(Words.agent(agent))
    Project: \(workspace.path)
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
      + " using \(name) for \(Words.agent(agent)) in \(workspace.path)"
  }

  package func summary(at now: Date) -> GrantSummary {
    GrantSummary(
      id: id, agent: agent, workspace: workspace, name: name, url: url, minutes: minutes,
      kind: kind, fields: fields, action: action?.name, definition: action?.definition, browser: browser,
      expires: expires.map { $0.formatted(.iso8601) },
      expired: !active(at: now), agentVerified: Words.agentVerified)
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
  let browser: String?
  package let expires: String?
  let expired: Bool
  /// Present only for a grant that the isolated service holds.
  package var isolated: Bool?
  /// Not there on a Mac, where it always is.
  var agentVerified: Bool?
}
