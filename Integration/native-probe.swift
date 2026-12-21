// Disposable macOS Data Protection Keychain experiment. Never reads the CLI service.
import Foundation
import LocalAuthentication
import Security

struct ProbeFailure: Error, CustomStringConvertible {
  let description: String
  init(_ message: String) { description = message }
}

func check(_ status: OSStatus, _ operation: String) throws {
  guard status == errSecSuccess else {
    let message = SecCopyErrorMessageString(status, nil) as String? ?? "Unknown error"
    throw ProbeFailure("\(operation) (\(status)): \(message)")
  }
}

func probe() throws {
  guard
    let access = SecAccessControlCreateWithFlags(
      nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet, nil)
  else { throw ProbeFailure("Unable to create biometric access control") }
  guard CommandLine.arguments.dropFirst().elementsEqual(["--live"]) else {
    print(
      "ACL construction passed. Use --live in a logged-in session for the disposable item test.")
    return
  }
  guard LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
  else { throw ProbeFailure("Biometrics unavailable. No item created.") }
  let id = UUID().uuidString
  let base: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecUseDataProtectionKeychain as String: true,
    kSecAttrService as String: "local.secret.native-test",
    kSecAttrAccount as String: id,
  ]
  let sample = Data(UUID().uuidString.utf8)
  var item = base
  item[kSecValueData as String] = sample
  item[kSecAttrAccessControl as String] = access
  try check(SecItemAdd(item as CFDictionary, nil), "Create disposable item")
  var removed = false
  defer {
    if !removed && SecItemDelete(base as CFDictionary) != errSecSuccess {
      FileHandle.standardError.write(
        Data("Check cleanup of local.secret.native-test / \(id)\n".utf8))
    }
  }
  var query = base
  let silent = LAContext()
  silent.interactionNotAllowed = true
  query[kSecUseAuthenticationContext as String] = silent
  query[kSecReturnData as String] = true
  var result: CFTypeRef?
  let status = SecItemCopyMatching(query as CFDictionary, &result)
  guard status == errSecInteractionNotAllowed || status == errSecAuthFailed else {
    throw ProbeFailure("Unexpected noninteractive read status \(status)")
  }
  let interactive = LAContext()
  interactive.localizedReason = "Verify access to a disposable Secret test entry"
  query[kSecUseAuthenticationContext as String] = interactive
  try check(SecItemCopyMatching(query as CFDictionary, &result), "Read disposable item")
  guard result as? Data == sample else { throw ProbeFailure("Readback mismatch") }
  try check(SecItemDelete(base as CFDictionary), "Delete disposable item")
  removed = true
  print("Native denial, biometric read and cleanup passed.")
}

do { try probe() } catch {
  FileHandle.standardError.write(Data("\(error)\n".utf8))
  exit(1)
}
