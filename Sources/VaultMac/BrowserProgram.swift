import Foundation
import Prompt
import Security
import VaultCore

/// The browsers whose extensions may talk to `secret`.
enum BrowserProgram {
  /// Google's own requirement for Chrome, without trusting the copy that the program brings along.
  static let requirement =
    "anchor apple generic and certificate leaf[subject.OU] = \"EQHXZ8M8AV\" and certificate "
    + "leaf[field.1.2.840.113635.100.6.1.13] exists and (identifier \"com.google.Chrome\" or identifier "
    + "\"com.google.Chrome.beta\" or identifier \"com.google.Chrome.dev\" or identifier \"com.google.Chrome.canary\")"

  static func check(_ pid: pid_t) throws {
    var code: SecCode?
    var required: SecRequirement?
    let attributes = [kSecGuestAttributePid as String: NSNumber(value: pid)]
    guard pid > 1, secret_process_chain_owned(pid, getuid()) != 0,
      SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, [], &code) == errSecSuccess, let code,
      SecRequirementCreateWithString(requirement as CFString, [], &required) == errSecSuccess, let required,
      SecCodeCheckValidity(code, [], required) == errSecSuccess
    else { throw Denied("Only Google Chrome can start this") }
  }
}
