import Foundation

/// How a request failed. `connecting` means that no connection to the service was made.
package enum SendFailure { case connecting, other }

/// What is known about a change after trying to make it.
package enum Outcome {
  package enum Reply {
    case json(Any)
    case empty
    /// The change succeeded but its reply was unreadable, too large or contained the credential.
    case withheld
  }
  case succeeded(status: Int, reply: Reply)
  case rejected(status: Int)
  /// The service may have made the change. Never repeat it without asking the user.
  case unknown(status: Int?)
  case notSent

  /// A wrong `notSent` invites a harmful repeat, so any doubt becomes `unknown`.
  package static func classify(
    status: Int?, body: Data?, failure: SendFailure?, started: Bool, token: String
  ) -> Outcome {
    guard let status else {
      return failure == .connecting && !started ? .notSent : .unknown(status: nil)
    }
    switch status {
    case 200..<300:
      guard failure == nil, let body else { return .succeeded(status: status, reply: .withheld) }
      if body.isEmpty { return .succeeded(status: status, reply: .empty) }
      let json = try? rejectToken(token, body: body)
      return .succeeded(status: status, reply: json.map(Reply.json) ?? .withheld)
    // Redirects often follow a successful change, so only a clear refusal counts as one.
    case 408: return .unknown(status: status)
    case 400..<500: return .rejected(status: status)
    default: return .unknown(status: status)
    }
  }
}

package func jsonText(_ json: Any) throws -> String {
  String(
    decoding: try JSONSerialization.data(withJSONObject: json, options: [.sortedKeys]),
    as: UTF8.self)
}

extension Outcome {
  /// What the agent may see, and the word that history uses.
  package func report(fields: FieldList?) throws -> (text: String, audit: String) {
    var json: [String: Any]
    var audit = "success"
    switch self {
    case .succeeded(let status, let reply):
      json = ["outcome": "succeeded", "status": status]
      switch reply {
      case .empty: json["response"] = "empty"
      case .withheld: json["response"] = "withheld"
      case .json(let body):
        guard let selected = fields?.select(from: body) else { break }
        json["fields"] = selected.fields
        json["unavailable"] = selected.unavailable
      }
    case .rejected(let status):
      json = ["outcome": "rejected", "status": status]
      audit = "rejected"
    case .unknown(let status):
      json = ["outcome": "unknown"]
      json["status"] = status
      audit = "unknown"
    case .notSent:
      json = ["outcome": "not_sent"]
      audit = "failed"
    }
    return (try jsonText(json), audit)
  }
}
