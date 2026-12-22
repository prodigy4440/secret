import Foundation
import LocalAuthentication
import Security

func production(_ name: String) -> Bool {
  name.lowercased().split(separator: "/").contains { ["prod", "production"].contains($0) }
}

/// What an entry's rule makes it.
enum EntryKind: Equatable {
  /// The value may be released, with or without Touch ID.
  case password
  /// The value only goes to the address in the rule. Includes rules this version does not know.
  case brokerOnly
  /// An authenticator setup key. Only the codes made from it are released, and only by the service.
  case code

  static let codeRule = "otp"

  init(rule: String) {
    switch rule {
    case "", "touch": self = .password
    case Self.codeRule: self = .code
    default: self = .brokerOnly
    }
  }
}

struct Denied: Error, CustomStringConvertible {
  let description: String
  init(_ message: String) { description = message }
}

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

final class Audit {
  private var pending: [(String, String)] = []
  func begin(_ action: String, _ name: String, native: Bool) throws {
    let label = (native ? "native/" : "") + action
    try Self.record(label, name, "attempt")
    pending.append((label, name))
  }
  func finish(_ result: String) {
    for (action, name) in pending {
      do { try Self.record(action, name, result) } catch {
        FileHandle.standardError.write(Data("Warning: audit outcome could not be recorded\n".utf8))
      }
    }
    pending.removeAll()
  }
  #if FIXTURE
    static let directory = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
      .appendingPathComponent("audit")
  #else
    static let directory = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(
      ".local/state/secret")
  #endif
  static let path = directory.appendingPathComponent("audit.log").path
  private static func verify(_ fd: Int32) throws {
    var st = stat()
    guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_nlink == 1,
      st.st_uid == getuid(), st.st_mode & 0o077 == 0
    else { throw Failure("Unsafe audit log") }
  }

  static func history() throws -> Data {
    let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
    if fd < 0 && errno == ENOENT { return Data() }
    guard fd >= 0 else { throw Failure("Cannot read audit log") }
    let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    defer { try? file.close() }
    try verify(fd)
    return try file.readToEnd() ?? Data()
  }

  private static func record(_ action: String, _ name: String, _ result: String) throws {
    try validate(name)
    try FileManager.default.createDirectory(
      at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0o600)
    guard fd >= 0 else { throw Failure("Cannot open audit log") }
    defer { close(fd) }
    try verify(fd)
    let line = "\(ISO8601DateFormatter().string(from:Date())) \(action) \(name) \(result)\n"
    guard write(fd, line, line.utf8.count) == line.utf8.count else {
      throw Failure("Audit write failed")
    }
  }
}

extension Store {
  func policy(_ name: String) throws -> String {
    guard let data = try attributes(name)[kSecAttrGeneric as String] as? Data, !data.isEmpty else {
      return ""
    }
    guard let value = String(data: data, encoding: .utf8) else { throw Failure("Invalid policy") }
    return value
  }

  func authorize(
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
  func rotate(_ name: String, prompt: () throws -> String) throws {
    let rule = try authorize(name, "rotate")
    let replacement = try prompt()
    if EntryKind(rule: rule) != .password {
      try validateBearer(replacement)
    }
    guard try policy(name) == rule else { throw Failure("Policy changed. Retry rotation.") }
    try update(name, [kSecValueData as String: Data(replacement.utf8)])
  }
}

func checkRemovable(name: String, rule: String, native: Bool) throws {
  guard !native, !production(name), rule == "touch" else {
    throw Denied("Only explicit Touch ID protection on non-production login entries can be removed")
  }
}

extension Store {
  func unprotect(_ name: String) throws {
    let rule = try authorize(
      name, "unprotect", force: true, detail: "Remove Touch ID protection from this credential")
    guard try policy(name) == rule else { throw Denied("Policy changed. Retry unprotect.") }
    try update(name, [kSecAttrGeneric as String: Data()])
  }
}
