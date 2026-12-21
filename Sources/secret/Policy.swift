import Foundation
import LocalAuthentication
import Security

func production(_ name: String) -> Bool {
  name.lowercased().split(separator: "/").contains { ["prod", "production"].contains($0) }
}

func authenticate(_ reason: String) throws {
  let context = LAContext()
  context.localizedFallbackTitle = ""
  var error: NSError?
  guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
    throw Failure("Biometric authentication unavailable")
  }
  let done = DispatchSemaphore(value: 0)
  final class Result: @unchecked Sendable { var ok = false }
  let result = Result()
  context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) {
    ok, _ in
    result.ok = ok
    done.signal()
  }
  guard done.wait(timeout: .now() + 60) == .success, result.ok else {
    context.invalidate()
    throw Failure("Authentication failed")
  }
}

enum Audit {
  static let directory = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(
    ".local/state/secret")
  static let path = directory.appendingPathComponent("audit.log").path
  static func record(_ action: String, _ name: String) throws {
    try validate(name)
    try FileManager.default.createDirectory(
      at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0o600)
    guard fd >= 0 else { throw Failure("Cannot open audit log") }
    defer { close(fd) }
    var st = stat()
    guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_nlink == 1,
      st.st_uid == getuid(), st.st_mode & 0o077 == 0
    else { throw Failure("Unsafe audit log") }
    let line = "\(ISO8601DateFormatter().string(from:Date())) \(action) \(name)\n"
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
    try Audit.record(action, name)
    let rule = creating ? "" : try policy(name)
    if !rule.isEmpty && rule != "touch"
      && !["broker", "delete", "rename", "rotate"].contains(action)
    {
      throw Failure("Broker-only entry")
    }
    if force || production(name) || !rule.isEmpty {
      try authenticate("\(action) \(name) \(detail) \(rule)")
    }
    return rule
  }
}

extension Store {
  func rotate(_ name: String, prompt: () throws -> String) throws {
    let rule = try authorize(name, "rotate")
    let replacement = try prompt()
    if !rule.isEmpty && rule != "touch" {
      try validateBearer(replacement)
    }
    guard try policy(name) == rule else { throw Failure("Policy changed. Retry rotation.") }
    try update(name, [kSecValueData as String: Data(replacement.utf8)])
  }
}
