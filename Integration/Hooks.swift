// Replaces Sources/secret/Hooks.swift in the CI build.
import Foundation
import Security
import VaultCore
import VaultMac

extension Platform {
  private static let setting = ProcessInfo.processInfo.environment

  static func reached(_ step: Move.Step) throws {
    if setting["FIXTURE_STOP_MOVE"] == step.rawValue { _exit(9) }
    if setting["FIXTURE_PAUSE_MOVE"] == step.rawValue {
      FileManager.default.createFile(atPath: "paused", contents: nil)
      while access("paused", F_OK) == 0 { usleep(20_000) }
    }
    // Another program changes the login Keychain at the last moment.
    if step == .verified, let name = setting["FIXTURE_CHANGE_MOVE"] {
      try Store().update(name, [kSecValueData as String: Data("after".utf8)])
    }
    if step == .verified, let name = setting["FIXTURE_DESCRIBE_MOVE"] {
      try Store().update(name, [kSecAttrComment as String: "after"])
    }
    // A program that ignores the lock changes the isolated entry before the approval.
    if step == .starting, let name = setting["FIXTURE_PROTECT_MOVE"] {
      _ = try Places(Store()).request(.protect(name: name, rule: "https://service.example/me"))
    }
  }
}
