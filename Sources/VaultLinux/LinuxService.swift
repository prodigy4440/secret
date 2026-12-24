import Foundation
import LinuxCalls
import VaultCore
import VaultUnix

/// The service itself, as systemd starts it. See the files in Linux/.
package enum LinuxService {
  package static let unit = "secret.service"
  /// Only root can put something else into /run.
  package static let socket = "/run/secret.socket"

  /// The account of the service, which owns the socket.
  static func account(_ socket: String = socket) throws -> UserID { try facts(socket).st_uid }

  private static func facts(_ socket: String) throws -> stat {
    var info = stat()
    guard lstat(socket, &info) == 0, info.st_mode & S_IFMT == S_IFSOCK else {
      throw Failure("The secret service is not installed. Run secret service install")
    }
    return info
  }

  /// What systemd gave.
  static func given(_ name: String) -> String? { Launch.value(of: name).map { String(cString: $0) } }

  /// With the key of a security chip, the service opens entries itself.
  static func vault(_ root: URL, key: ServiceKey?) throws -> Vault {
    try Vault(
      root: root, files: DiskFiles(), cleaning: true, sealing: true,
      entryKey: key.map { key in { @Sendable in try key.derive($0, uid: $1) } })
  }

  /// The part of `Installer.makeVault` that runs as the service.
  static func makeVault(for user: UserID) throws {
    guard getuid() != 0, let folder = given("STATE_DIRECTORY") else {
      throw Failure("Use sudo secret service enroll")
    }
    guard let key = try ServiceKey.given(given("CREDENTIALS_DIRECTORY")) else {
      throw Failure("The key of the service is missing")
    }
    let root = URL(fileURLWithPath: folder)
    try DataFormat.take(root)
    // The service may be writing right now, so its temporary files stay.
    let vault = try Vault(root: root, cleaning: false, sealing: true)
    guard try !vault.isSealed(uid: user) else { return }
    try key.enroll(user, in: vault)
  }

  /// Runs until systemd ends it.
  package static func serve(web: Web) throws -> Never {
    // Values are in its memory while it works.
    guard secret_forbid_dumps() == 0 else { throw Failure("Cannot protect the service") }
    try Protection.check()
    // systemd has opened the socket, and passes it as the first file after the usual three.
    guard given("LISTEN_PID") == "\(getpid())", given("LISTEN_FDS") == "1",
      let folder = given("STATE_DIRECTORY"), getuid() != 0
    else { throw Failure("Only systemd starts the service. See secret service status") }
    let listener: Int32 = 3
    guard secret_close_on_exec(listener) == 0 else { throw Failure("Cannot use the socket") }
    let key = try ServiceKey.given(given("CREDENTIALS_DIRECTORY"))
    let root = URL(fileURLWithPath: folder)
    try DataFormat.take(root)
    let vault = try self.vault(root, key: key)
    vault.prepare()
    let service = Service(
      vault: vault, web: web, clock: Service.clock, date: Date.init, maximumEntries: 2000,
      computer: LinuxComputer(hasChip: key != nil))
    print(
      key == nil
        ? "There is no key from a security chip here, so the passphrase locks each vault"
        : "The key from systemd opens the vaults")
    fflush(stdout)
    // systemd gave the socket the group of the real program.
    let host = ServiceHost(service: service, listener: listener, group: try facts(socket).st_gid, key: key)
    // systemd asks for the end like this, for example during an update. Linux/secret.service gives it time.
    signal(SIGTERM, SIG_IGN)
    let asked = DispatchSource.makeSignalSource(signal: SIGTERM, queue: DispatchQueue(label: "end"))
    asked.setEventHandler {
      host.finish(seconds: 75)
      exit(0)
    }
    asked.resume()
    #if FIXTURE
      try Platform.stopForTest(at: "service \(version)")
    #endif
    host.start()
    while true {
      withExtendedLifetime((host, asked)) { _ = sleep(3600) }
    }
  }
}
