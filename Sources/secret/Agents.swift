import Foundation
import VaultCore

struct AgentStatus: Encodable {
  let name: String
  let detected: Bool
  let skill: String
}

struct Agents {
  static let roots = ["claude": ".claude", "codex": ".agents", "omp": ".omp/agent"]
  private let fm = FileManager.default
  let home: URL
  let paths: [String]
  /// The one of a Linux package if the user has none. On Windows, it is always next to the program.
  var source: URL {
    #if os(Windows)
      if let folder = Platform.programFolder { return folder }
    #endif
    let own = home.appendingPathComponent(".local/share/secret/skills/secret")
    let shared = URL(fileURLWithPath: "/usr/share/secret/skills/secret")
    let isOwn = fm.fileExists(atPath: own.path) || !fm.fileExists(atPath: shared.path)
    return isOwn ? own : shared
  }

  init(
    home: URL = FileManager.default.homeDirectoryForCurrentUser,
    path: String = Launch.value(of: "PATH").map { String(cString: $0) } ?? ""
  ) {
    self.home = home
    paths = path.split(separator: Self.separator).map(String.init).filter(isFullPath)
  }

  #if os(Windows)
    private static let separator: Character = ";"
    /// Programs there have one of several endings.
    private func program(_ name: String) -> String? { try? Launch.find(name, paths.joined(separator: ";")) }
    /// A link needs a special right there, so each agent gets a copy.
    private func put(_ source: URL, at target: URL) throws {
      guard !fm.fileExists(atPath: target.path) else {
        throw Failure("Another guide is there. Delete it to get the one of this version")
      }
      try fm.createDirectory(at: target, withIntermediateDirectories: false)
      try fm.copyItem(
        at: source.appendingPathComponent("SKILL.md"), to: target.appendingPathComponent("SKILL.md"))
    }
  #else
    private static let separator: Character = ":"
    private func program(_ name: String) -> String? {
      paths.map { $0 + "/" + name }.first(where: fm.isExecutableFile(atPath:))
    }
    // This fails atomically if any file or dangling link already occupies the path.
    private func put(_ source: URL, at target: URL) throws {
      try fm.createSymbolicLink(at: target, withDestinationURL: source)
    }
  #endif

  func destination(_ key: String) throws -> URL {
    guard let root = Self.roots[key] else {
      throw Failure("Choose claude, codex or omp. Orca uses its hosted agent's skill.")
    }
    return home.appendingPathComponent(root + "/skills/secret", isDirectory: false)
  }

  func status() -> [AgentStatus] {
    (Array(Self.roots.keys) + ["orca"]).sorted().map { key in
      let detected = program(key) != nil
      guard let target = try? destination(key) else {
        return AgentStatus(name: key, detected: detected, skill: "hosted")
      }
      let file = target.appendingPathComponent("SKILL.md")
      let skill: String
      if fm.isReadableFile(atPath: file.path) {
        skill = "present"
      } else if fm.fileExists(atPath: target.path)
        || (try? fm.destinationOfSymbolicLink(atPath: target.path)) != nil
      {
        skill = "conflict"
      } else {
        skill = "missing"
      }
      return AgentStatus(name: key, detected: detected, skill: skill)
    }
  }

  func install(_ name: String) throws {
    let target = try destination(name)
    let guide = source.appendingPathComponent("SKILL.md")
    guard fm.isReadableFile(atPath: guide.path) else {
      throw Failure(
        "Missing shared skill"
          + (hasLoginKeychain ? ". Run ./install.sh first." : " at \(source.path). Install secret again"))
    }
    if fm.contentsEqual(atPath: guide.path, andPath: target.appendingPathComponent("SKILL.md").path) {
      return
    }
    let parent = target.deletingLastPathComponent()
    try fm.createDirectory(at: parent, withIntermediateDirectories: true)
    try put(source, at: target)
  }

  func run(_ args: [String]) throws {
    let rows = status()
    let detected = rows.filter { $0.detected && $0.name != "orca" }.map(\.name)
    if args == ["agents", "verify"] {
      var failed = false
      for client in Client.allCases {
        guard let path = program(client.rawValue) else {
          print("\(client.rawValue): not on PATH")
          continue
        }
        do {
          try client.verifyExecutable(URL(fileURLWithPath: path))
          print("\(client.rawValue): signature verified")
        } catch {
          print("\(client.rawValue): \(error)")
          failed = true
        }
      }
      if failed, Words.agentVerified == false {
        throw Denied("Agents cannot be verified here, so every prompt says \"agent not verified\"")
      }
      if failed { throw Denied("Unverified clients cannot call MCP tools") }
      return
    }
    var selected: [String]
    if args == ["agents", "list", "--json"] {
      try emitJSON(rows)
      return
    }
    if args == ["agents", "list"] || args == ["setup"] {
      for row in rows {
        print("\(row.name): \(row.detected ? "on PATH" : "not on PATH"), skill \(row.skill)")
      }
      print("Orca uses the skill of the agent running in its terminal.")
      if args[0] == "agents" { return }
      guard Console.takesInput else {
        throw Failure("Use an interactive terminal or secret agents install AGENT...")
      }
      selected = []
      for row in rows where row.detected && row.skill == "missing" {
        print("Link \(row.name) skill at \(try destination(row.name).path)? [y/N] ", terminator: "")
        fflush(stdout)
        guard let answer = readLine() else { throw Failure("Setup cancelled") }
        if ["y", "yes"].contains(answer.lowercased()) { selected.append(row.name) }
      }
      if selected.isEmpty {
        print("No changes.")
        return
      }
    } else if args.starts(with: ["agents", "install"]) {
      selected = args.count == 2 ? detected : Array(args.dropFirst(2))
      guard !selected.isEmpty else { throw Failure("No supported agent CLIs found on PATH") }
    } else {
      throw Failure(usage)
    }
    for key in selected { _ = try destination(key) }
    var failures = [String]()
    for key in selected {
      do {
        try install(key)
        print("\(key): skill ready")
      } catch {
        let message = (error as? Failure)?.description ?? error.localizedDescription
        failures.append("\(key): \(message) at \(try destination(key).path)")
      }
    }
    if !failures.isEmpty { throw Failure(failures.joined(separator: "\n")) }
    print("Restart agent sessions to refresh skill discovery.")
  }
}
