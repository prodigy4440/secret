import Foundation
import Prompt
import Security
import VaultCore

extension Client {
  package func verifyExecutable(_ url: URL) throws {
    var code: SecStaticCode?
    var required: SecRequirement?
    guard SecStaticCodeCreateWithPath(url.resolvingSymlinksInPath() as CFURL, [], &code) == errSecSuccess,
      let code,
      SecRequirementCreateWithString(requirement as CFString, [], &required) == errSecSuccess, let required
    else {
      throw Denied("Signature unavailable")
    }
    let status = SecStaticCodeCheckValidity(code, [], required)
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
        let code
      {
        for client in allCases {
          var requirement: SecRequirement?
          if SecRequirementCreateWithString(client.requirement as CFString, [], &requirement)
            == errSecSuccess,
            let requirement, SecCodeCheckValidity(code, [], requirement) == errSecSuccess
          {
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

extension Workspace {
  package static func current() throws -> Workspace {
    let path = FileManager.default.currentDirectoryPath
    var actual = stat()
    var named = stat()
    guard path.hasPrefix("/"), !path.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
      stat(".", &actual) == 0, stat(path, &named) == 0,
      actual.st_dev == named.st_dev, actual.st_ino == named.st_ino
    else { throw Denied("Workspace unavailable") }
    return Workspace(path: path, device: Int64(actual.st_dev), inode: actual.st_ino)
  }
}
