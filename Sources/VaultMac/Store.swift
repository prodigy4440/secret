import Foundation
import LocalAuthentication
import Security
import VaultCore

package struct Store {
  package let native: Bool
  package let audit = Audit()

  package init(native: Bool = false) { self.native = native }

  package func confirm(_ reason: String, seconds: TimeInterval = 60, cancellation: Cancellation? = nil)
    throws
  {
    try authenticate(reason, seconds: seconds, cancellation: cancellation)
  }

  package func review(_ text: String) throws { try showReview(text) }

  package var biometrics: Bool {
    LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
  }

  package func agent(_ pid: pid_t) throws -> Client { try Client.identify(pid) }

  package func checkEndpoint(_ url: URL, name: String) async throws {
    _ = try await Broker().fetch(url, token: read(name), statusOnly: true)
  }

  package func fetchEndpoint(_ url: URL, name: String) async throws -> Broker.Reply {
    try await Broker().fetch(url, token: read(name))
  }

  /// Calls `begin` after reading the credential, immediately before sending.
  package func sendAction(
    _ url: URL, method: String, body: Data?, name: String, begin: () throws -> Void
  ) async throws -> Outcome {
    let token = try read(name)
    try validateBearer(token)
    try begin()
    return try await Sender().send(url, method: method, body: body, token: token)
  }

  package func checkBackend() throws {
    guard native else { return }
    guard let task = SecTaskCreateFromSelf(nil),
      let identity = SecTaskCopyValueForEntitlement(
        task, "com.apple.application-identifier" as CFString, nil) as? String,
      !identity.isEmpty
    else {
      throw Failure(
        "Native mode requires a signed build with a provisioned application identifier. No login Keychain fallback."
      )
    }
  }

  func query(_ name: String? = nil) -> [String: Any] {
    var q: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: native ? "local.secret.native.v1" : "local.secret.cli.v1",
    ]
    if native { q[kSecUseDataProtectionKeychain as String] = true }
    if let name { q[kSecAttrAccount as String] = name }
    return q
  }

  func creationAttributes(_ name: String) throws -> [String: Any] {
    var attrs = query(name)
    if native {
      guard
        let acl = SecAccessControlCreateWithFlags(
          nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet, nil)
      else { throw Failure("Unable to create biometric access control") }
      attrs[kSecAttrAccessControl as String] = acl
    }
    return attrs
  }

  private func check(_ status: OSStatus) throws {
    if status == errSecAuthFailed || status == errSecUserCanceled
      || status == errSecInteractionNotAllowed
    {
      throw Denied("Keychain authentication denied")
    }
    if status != errSecSuccess {
      throw Failure(SecCopyErrorMessageString(status, nil) as String? ?? "Keychain error \(status)")
    }
  }

  package func save(_ name: String, _ value: String, replace: Bool = true, description: String? = nil)
    throws
  {
    var data: [String: Any] = [kSecValueData as String: Data(value.utf8)]
    if let description { data[kSecAttrComment as String] = description }
    let item = try creationAttributes(name).merging(data) { _, v in v }
    let status = SecItemAdd(item as CFDictionary, nil)
    if replace && status == errSecDuplicateItem {
      try check(SecItemUpdate(query(name) as CFDictionary, data as CFDictionary))
    } else {
      try check(status)
    }
  }

  package func attributes(for entry: BackupEntry) throws -> [String: Any] {
    var item = try creationAttributes(entry.name)
    item[kSecValueData as String] = Data(entry.value.utf8)
    if !entry.description.isEmpty { item[kSecAttrComment as String] = entry.description }
    if !entry.rule.isEmpty { item[kSecAttrGeneric as String] = Data(entry.rule.utf8) }
    return item
  }

  /// Adds an entry with its rule in one step, so it never exists unprotected.
  /// Returns false if the name is taken, and never changes an existing entry.
  package func create(_ entry: BackupEntry) throws -> Bool {
    let status = SecItemAdd(try attributes(for: entry) as CFDictionary, nil)
    if status == errSecDuplicateItem { return false }
    try check(status)
    return true
  }

  package func read(_ name: String) throws -> String {
    var q = query(name)
    q[kSecReturnData as String] = true
    var item: CFTypeRef?
    try check(SecItemCopyMatching(q as CFDictionary, &item))
    guard let data = item as? Data, let value = String(data: data, encoding: .utf8),
      !value.contains("\0")
    else { throw Failure("Invalid stored text") }
    return value
  }

  package func names() throws -> [String] {
    var q = query()
    q[kSecReturnAttributes as String] = true
    q[kSecMatchLimit as String] = kSecMatchLimitAll
    var items: CFTypeRef?
    let status = SecItemCopyMatching(q as CFDictionary, &items)
    if status == errSecItemNotFound { return [] }
    try check(status)
    guard let rows = items as? [[String: Any]] else { throw Failure("Invalid Keychain response") }
    return rows.compactMap { $0[kSecAttrAccount as String] as? String }.sorted()
  }

  package func attributes(_ name: String) throws -> [String: Any] {
    var q = query(name)
    q[kSecReturnAttributes as String] = true
    var item: CFTypeRef?
    try check(SecItemCopyMatching(q as CFDictionary, &item))
    guard let attrs = item as? [String: Any] else { throw Failure("Missing attributes") }
    return attrs
  }

  package func update(_ name: String, _ changes: [String: Any]) throws {
    try check(SecItemUpdate(query(name) as CFDictionary, changes as CFDictionary))
  }

  package func delete(_ name: String) throws {
    try check(SecItemDelete(query(name) as CFDictionary))
  }
}
