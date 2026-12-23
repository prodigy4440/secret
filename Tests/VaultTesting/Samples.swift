import Foundation
import VaultCore

/// Made-up grants and actions for tests.
package struct Samples {
  package static let action = #"""
    {"name":"restart-staging","method":"POST","url":"https://api.example.com/restart",
     "body":{"service":"{{service}}","count":"{{count}}","environment":"staging","list":["{{service}}",{"price":19.99}]},
     "choices":{"service":["web","api"],"count":[1,2]},"return":["id","status"]}
    """#

  package let project = Workspace(path: "/work/app", device: 42, inode: 7)
  package let start = Date(timeIntervalSince1970: 1_800_000_000)

  package init() {}

  package func grant(
    kind: AccessRule.Kind = .fetch, url: String? = "https://example.invalid",
    fields: String? = "status", minutes: Int = 0, seconds: TimeInterval = 3600,
    name: String = "app/dev/key"
  ) throws -> AccessRule {
    AccessRule(
      id: UUID(), agent: .codex, workspace: project, name: name, url: url,
      minutes: minutes, kind: kind, fields: try fields.map { try FieldList($0) },
      created: start, expires: start.addingTimeInterval(seconds))
  }

  package func actionGrant(
    _ name: String = "restart", url: String? = nil, minutes: Int = 0, fields: String? = nil,
    seconds: TimeInterval = 3600, kind: AccessRule.Kind = .action
  ) throws -> AccessRule {
    let action = try Action(
      file: Data(#"{"name":"\#(name)","method":"POST","url":"https://a.example/x"}"#.utf8))
    return AccessRule(
      id: UUID(), agent: .codex, workspace: project, name: "app/dev/key", url: url ?? action.url,
      minutes: minutes, kind: kind, fields: try fields.map { try FieldList($0) }, action: action,
      created: start, expires: start.addingTimeInterval(seconds))
  }
}
