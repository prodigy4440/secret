import Foundation
import Prompt
import Security

enum Client: String, Codable, CaseIterable {
  case codex, claude, omp

  var requirement:String {
    let signer: (String,String)
    switch self {
    case .codex: signer = ("2DC432GLL2", "identifier \"codex\"")
    case .claude: signer = ("Q6L2SF6YDW","identifier \"com.anthropic.claude-code\"")
    case .omp: signer = ("VTLHGQC72S","(identifier \"omp-darwin-arm64\" or identifier \"omp-darwin-x64\")")
    }
    return "anchor apple generic and certificate leaf[subject.OU] = \"\(signer.0)\" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and \(signer.1)"
  }

  func verifyExecutable(_ url: URL) throws {
    var code: SecStaticCode?
    var required: SecRequirement?
    guard SecStaticCodeCreateWithPath(url.resolvingSymlinksInPath() as CFURL,[],&code) == errSecSuccess, let code,
      SecRequirementCreateWithString(requirement as CFString,[],&required) == errSecSuccess, let required else {
      throw Denied("Signature unavailable")
    }
    let status = SecStaticCodeCheckValidity(code,[],required)
    guard status == errSecSuccess else { throw Denied("Signature verification failed (\(status))") }
  }

  static func identify(_ parent: pid_t) throws -> Client {
    var pid = parent
    for _ in 0..<8 {
      guard pid > 1, secret_process_chain_owned(pid, getuid()) != 0 else {
        throw Denied("Unverified process chain")
      }
      var code: SecCode?
      let attrs = [kSecGuestAttributePid as String: NSNumber(value: pid)]
      if SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, [], &code) == errSecSuccess,
         let code {
        for client in allCases {
          var requirement: SecRequirement?
          if SecRequirementCreateWithString(client.requirement as CFString, [], &requirement) == errSecSuccess,
             let requirement, SecCodeCheckValidity(code, [], requirement) == errSecSuccess {
            return client
          }
        }
      }
      var info = proc_bsdinfo()
      let size = Int32(MemoryLayout<proc_bsdinfo>.size)
      guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { break }
      pid = pid_t(info.pbi_ppid)
    }
    throw Denied("No approved signed client in parent chain")
  }
}

struct Workspace: Codable, Hashable {
  let path:String
  let device:Int64
  let inode:UInt64

  static func current() throws -> Workspace {
    let path = FileManager.default.currentDirectoryPath
    var actual = stat(), named = stat()
    guard path.hasPrefix("/"), !path.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
          stat(".",&actual)==0,stat(path,&named)==0,
          actual.st_dev==named.st_dev, actual.st_ino==named.st_ino else { throw Denied("Workspace unavailable") }
    return Workspace(path:path,device:Int64(actual.st_dev),inode:actual.st_ino)
  }
  var label:String { "\(device)-\(inode)" }
}

struct AccessRule: Codable, Hashable {
  let id:UUID
  let agent:Client
  let workspace:Workspace
  let name:String
  let url:String?
  let minutes:Int

  func validateRule() throws {
    try validate(name)
    guard (0...15).contains(minutes), minutes == 0 || (url != nil && !production(name)) else {
      throw Failure("Use 0–15 minutes for non-production broker checks only")
    }
    if let url { _ = try endpoint(url) }
  }
}

struct AccessFile {
  let directory: URL
  init(directory:URL = Audit.directory.appendingPathComponent("access")) { self.directory = directory }
  func file(_ id:UUID) -> URL { directory.appendingPathComponent(id.uuidString+".json") }

  func rules() throws -> [AccessRule] {
    guard FileManager.default.fileExists(atPath:directory.path) else { return [] }
    let urls = try FileManager.default.contentsOfDirectory(at:directory,includingPropertiesForKeys:nil)
    return try urls.filter { $0.pathExtension == "json" }.map { url in
      let info = try url.resourceValues(forKeys:[.isRegularFileKey,.isSymbolicLinkKey])
      guard info.isRegularFile == true, info.isSymbolicLink != true else { throw Denied("Invalid rule file") }
      let rule = try JSONDecoder().decode(AccessRule.self,from:Data(contentsOf:url))
      guard file(rule.id).lastPathComponent == url.lastPathComponent else { throw Denied("Rule ID mismatch") }
      try rule.validateRule()
      return rule
    }.sorted { $0.id.uuidString < $1.id.uuidString }
  }

  func insert(_ rule:AccessRule) throws {
    try rule.validateRule()
    try FileManager.default.createDirectory(at:directory,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
    let data = try JSONEncoder().encode(rule)
    try data.write(to:file(rule.id),options:.withoutOverwriting)
  }

  func matching(_ agent:Client,_ workspace:Workspace) throws -> [AccessRule] {
    let selected = try rules().filter { $0.agent == agent && $0.workspace == workspace }
    guard Set(selected.map(\.name)).count == selected.count else { throw Denied("Duplicate rules") }
    return selected
  }

  func manage(_ args:[String],store:Store) throws {
    if args == ["list"] { try emitJSON(rules()); return }
    if args.count == 2, args[0]=="revoke", let id = UUID(uuidString:args[1]) {
      guard let rule = try rules().first(where: { $0.id == id }) else { throw Failure("Unknown rule") }
      try store.audit.begin("revoke/\(rule.agent.rawValue)/\(rule.workspace.label)",rule.name,native:false)
      try FileManager.default.removeItem(at:file(id))
      print("Revoked \(id)")
      return
    }
    guard [3,4,6].contains(args.count), args[0]=="allow", let agent=Client(rawValue:args[1]),
          args.count == 3 || args[3]=="--broker", args.count != 6 || args[4]=="--minutes" else { throw Failure(usage) }
    let name = args[2], workspace = try Workspace.current()
    let minutes = args.count == 6 ? Int(args[5]) ?? -1 : 0
    try validate(name)
    try store.audit.begin("allow/\(agent.rawValue)/\(workspace.label)",name,native:false)
    let policy = try store.policy(name)
    let url = args.count > 3 ? try endpoint(policy).absoluteString : nil
    let rule = AccessRule(id:UUID(),agent:agent,workspace:workspace,name:name,url:url,minutes:minutes)
    try rule.validateRule()
    guard try !matching(agent,workspace).contains(where: { $0.name == name }) else { throw Failure("Revoke the existing rule first") }
    try store.confirm("Allow \(agent.rawValue) in \(workspace.path) to see \(name): \(url ?? "metadata only"), reuse \(minutes) min")
    try insert(rule)
    print("Allowed \(rule.id)")
  }
}
