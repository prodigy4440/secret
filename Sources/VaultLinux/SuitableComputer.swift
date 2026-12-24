import Foundation
import VaultCore

/// Which computers can keep credentials safely.
struct SuitableComputer {
  /// What `uname -r` prints.
  var kernel = (try? String(contentsOfFile: "/proc/sys/kernel/osrelease", encoding: .utf8)) ?? ""
  var exists: (String) -> Bool = { FileManager.default.fileExists(atPath: $0) }
  /// The version of systemd, or nil if it cannot be asked.
  var version: () -> Int? = {
    guard let text = try? Command.check("/usr/bin/systemctl", ["--version"]) else { return nil }
    return String(decoding: text, as: UTF8.self).split(separator: " ").dropFirst().first
      .flatMap { Int($0.prefix { $0.isNumber }) }
  }

  func check() throws {
    // First, because systemd takes it for a container.
    guard !kernel.lowercased().contains("microsoft"), !exists("/proc/sys/fs/binfmt_misc/WSLInterop") else {
      throw Failure(
        "secret cannot protect credentials in WSL, because every Windows program of yours can become its "
          + "administrator. Nothing was changed")
    }
    // The service of a container belongs to whoever may start containers, often without a password.
    #if !FIXTURE
      let marks = ["/run/systemd/container", "/run/.containerenv", "/.dockerenv"]
      guard !marks.contains(where: exists) else {
        throw Failure(
          "secret cannot protect credentials in a container, because whoever controls the container can read "
            + "them. Install it on the computer itself. Nothing was changed")
      }
    #endif
    guard exists("/run/systemd/system") else {
      throw Failure(
        "secret needs systemd, which does not run on this computer. Nothing was changed")
    }
    // It keeps the key of the vaults encrypted from this version on.
    guard let version = version(), version >= 250 else {
      throw Failure("secret needs systemd 250 or newer. Nothing was changed")
    }
    try Protection.check()
  }
}
