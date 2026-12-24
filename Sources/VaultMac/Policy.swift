import Foundation
import LocalAuthentication
import Security
import VaultCore

/// A cancelled request closes the prompt without approving it.
func authenticate(
  _ reason: String, seconds: TimeInterval = 60, cancellation: Cancellation? = nil
) throws {
  let context = LAContext()
  context.localizedFallbackTitle = ""
  var error: NSError?
  guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
    throw Denied("Biometric authentication unavailable")
  }
  let done = DispatchSemaphore(value: 0)
  final class Result: @unchecked Sendable { var ok = false }
  let result = Result()
  context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) {
    ok, _ in
    result.ok = ok
    done.signal()
  }
  cancellation?.onCancel {
    context.invalidate()
    done.signal()
  }
  guard done.wait(timeout: .now() + seconds) == .success, result.ok,
    cancellation?.isCancelled != true
  else {
    context.invalidate()
    throw Denied("Authentication failed")
  }
}

extension Store {
  package func policy(_ name: String) throws -> String {
    guard let data = try attributes(name)[kSecAttrGeneric as String] as? Data, !data.isEmpty else {
      return ""
    }
    guard let value = String(data: data, encoding: .utf8) else { throw Failure("Invalid policy") }
    return value
  }

  package func authorize(
    _ name: String, _ action: String, creating: Bool = false, force: Bool = false,
    detail: String = ""
  ) throws -> String {
    try validate(name)
    try audit.begin(action, name, native: native)
    let rule = creating ? "" : try policy(name)
    if EntryKind(rule: rule) != .password
      && !["broker", "delete", "rename", "rotate"].contains(action)
    {
      throw Denied("Broker-only entry")
    }
    if action == "unprotect" {
      try checkRemovable(name: name, rule: rule, native: native)
    }
    if force || production(name) || !rule.isEmpty || native {
      try confirm("\(action) \(name) \(detail) \(rule)")
    }
    return rule
  }
}

extension Store {
  package func rotate(_ name: String, prompt: () throws -> String) throws {
    let rule = try authorize(name, "rotate")
    let replacement = try prompt()
    if EntryKind(rule: rule) != .password {
      try validateBearer(replacement)
    }
    guard try policy(name) == rule else { throw Failure("Policy changed. Retry rotation.") }
    try update(name, [kSecValueData as String: Data(replacement.utf8)])
  }
}

extension Store {
  package func unprotect(_ name: String) throws {
    let rule = try authorize(
      name, "unprotect", force: true, detail: "Remove Touch ID protection from this credential")
    guard try policy(name) == rule else { throw Denied("Policy changed. Retry unprotect.") }
    try update(name, [kSecAttrGeneric as String: Data()])
  }
}
