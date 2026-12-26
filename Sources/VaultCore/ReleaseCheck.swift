import Foundation

/// Finds the latest published version from the project's releases and compares it to this build. It
/// uses no credential: the request carries no token and the reply is public, so nothing secret is ever
/// in it. The body is untrusted, so parsing tolerates any junk and a too-large reply.
package enum ReleaseCheck {
  /// The public "latest release" endpoint. No token is sent.
  package static let url = URL(string: "https://api.github.com/repos/prodigy4440/secret/releases/latest")!

  /// Where a person goes to read about and download releases.
  package static let releasesPage = "https://github.com/prodigy4440/secret/releases"

  /// The machine-readable result of a check. `latest` is nil when the check could not run or found no
  /// release; `newer` is true only when a found release is higher than the running build.
  package struct VersionReport: Encodable, Equatable {
    package let version: String
    package let latest: String?
    package let newer: Bool

    package init(version: String, latest: String?, newer: Bool) {
      self.version = version
      self.latest = latest
      self.newer = newer
    }
  }

  /// Builds the report for `--json`. `latest` nil (check did not run) reads as not newer.
  package static func report(current: String, latest: String?) -> VersionReport {
    VersionReport(version: current, latest: latest, newer: latest.map { isNewer($0, than: current) } ?? false)
  }

  /// The human line for a version check. A non-nil `reason` means the check could not run and is shown as
  /// given; otherwise a higher `latest` announces the update and anything else reads as up to date.
  package static func describe(current: String, latest: String?, reason: String?) -> String {
    if let reason { return "secret \(current) — \(reason)" }
    if let latest, isNewer(latest, than: current) {
      return "secret \(current) — a newer version is available: \(latest) — \(releasesPage)"
    }
    return "secret \(current) is the latest"
  }

  /// The latest release tag (for example "v0.8.3"), or nil if the fetch fails or the reply is not a
  /// release with a tag. `fetch` performs the hardened GET; a failure is tolerated as "unknown".
  package static func latest(using fetch: (URL) throws -> Data) -> String? {
    guard let data = try? fetch(url), data.count <= 1_048_576 else { return nil }
    guard let object = try? JSONSerialization.jsonObject(with: data), let json = object as? [String: Any],
      let tag = json["tag_name"] as? String, !tag.isEmpty
    else { return nil }
    return tag
  }

  /// Whether `latest` names a higher version than `current`, by numeric dotted parts. A leading "v" and
  /// any non-numeric suffix are ignored, so "v0.8.4" and "0.8.4-beta" compare as 0.8.4.
  package static func isNewer(_ latest: String, than current: String) -> Bool {
    func parts(_ text: String) -> [Int] {
      text.drop(while: { !$0.isNumber }).split(separator: ".").map {
        Int($0.prefix(while: \.isNumber)) ?? 0
      }
    }
    let new = parts(latest), old = parts(current)
    for index in 0..<max(new.count, old.count) {
      let a = index < new.count ? new[index] : 0
      let b = index < old.count ? old[index] : 0
      if a != b { return a > b }
    }
    return false
  }
}
