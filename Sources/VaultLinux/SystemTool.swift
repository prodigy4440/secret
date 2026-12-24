import Foundation
import LinuxCalls
import VaultCore

// Swift's Glibc and Musl overlays do not expose `getresgid`, so bind it to the C symbol directly. It reads
// the real, effective and saved group IDs together, which is the only way to prove the group was given up.
@_silgen_name("getresgid")
private func getresgid(
  _ real: UnsafeMutablePointer<gid_t>, _ effective: UnsafeMutablePointer<gid_t>,
  _ saved: UnsafeMutablePointer<gid_t>
) -> Int32

/// A program of the distribution that does something for `secret`. Only root can have changed it. It gets no
/// variables of the user, and nothing about the request beyond its arguments and input.
struct SystemTool: Sendable {
  struct Result {
    /// -1 if a signal ended it.
    let status: Int32
    let output: Data
    let errors: String
  }

  let path: String
  /// Its own first argument. One file can be several programs, and then goes by this.
  private let name: String

  /// Only tests use one that they made themselves.
  init(unchecked path: String) { (self.path, name) = (path, path) }

  /// Nil if it is not installed.
  init?(_ path: String) throws {
    guard let real = realpath(path, nil) else { return nil }
    defer { free(real) }
    (self.path, name) = (String(cString: real), path)
    guard Self.isProtected(self.path) else { throw Failure("Others than root can change \(path)") }
  }

  /// Whether only root can change a file, or put another one in its place.
  static func isProtected(_ path: String) -> Bool {
    var info = stat()
    guard path.hasPrefix("/"), lstat(path, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { return false }
    var url = URL(fileURLWithPath: path)
    while true {
      guard lstat(url.path, &info) == 0, info.st_uid == 0, info.st_mode & (S_IWGRP | S_IWOTH) == 0 else {
        return false
      }
      if url.path == "/" { return true }
      url.deleteLastPathComponent()
      guard lstat(url.path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR else { return false }
    }
  }

  /// Runs it to its end, but no longer than `seconds`. `meanwhile` is called many times a second, and stops the
  /// program by throwing. It stays with the terminal, so it can ask for a PIN there, and Ctrl-C ends it too.
  func run(
    _ arguments: [String], input: Data = Data(), environment: [String: String] = [:], seconds: TimeInterval,
    limit: Int = 65_536,
    meanwhile: () throws -> Void = {}
  ) throws -> Result {
    var ends: [[Int32]] = []
    defer { ends.joined().filter { $0 >= 0 }.forEach { close($0) } }
    for _ in 0..<3 {
      // Unlike a pipe, a closed one of these can be written to without a signal.
      var pair: [Int32] = [-1, -1]
      guard secret_socket_pair(&pair) == 0 else { throw Failure("Cannot start \(path)") }
      ends.append(pair)
    }
    let child = try start(arguments, environment, files: ends.map { $0[1] })
    for index in ends.indices {
      close(ends[index][1])
      ends[index][1] = -1
    }
    var hasEnded = false
    defer {
      if !hasEnded {
        kill(child, SIGKILL)
        _ = Self.wait(for: child)
      }
    }
    // Always small enough to fit.
    let sent = input.withUnsafeBytes { send(ends[0][0], $0.baseAddress, $0.count, Int32(MSG_NOSIGNAL)) }
    guard input.isEmpty || sent == input.count || errno == EPIPE else { throw Failure("Cannot use \(path)") }
    shutdown(ends[0][0], Int32(SHUT_WR))

    let end = Service.clock() + seconds
    var texts = [Data(), Data()]
    var open = [ends[1][0], ends[2][0]]
    while open.contains(where: { $0 >= 0 }) {
      try meanwhile()
      guard Service.clock() < end else { throw TimedOut() }
      var files = open.map { pollfd(fd: $0, events: Int16(POLLIN), revents: 0) }
      guard poll(&files, nfds_t(files.count), 50) > 0 else { continue }
      for index in files.indices where files[index].revents != 0 {
        var buffer = [UInt8](repeating: 0, count: 4096)
        let count = read(open[index], &buffer, buffer.count)
        if count > 0 { texts[index] += buffer.prefix(count) } else { open[index] = -1 }
        guard texts[index].count <= limit else { throw Failure("\(path) wrote too much") }
      }
    }
    // It has closed everything, so it is about to end. Something that only pretends to is stopped.
    while true {
      var status: Int32 = 0
      let found = waitpid(child, &status, WNOHANG)
      if found == child {
        hasEnded = true
        let isNormal = status & 0x7f == 0
        return Result(
          status: isNormal ? (status >> 8) & 0xff : -1, output: texts[0],
          errors: String(decoding: texts[1], as: UTF8.self))
      }
      guard found == 0 || errno == EINTR else { throw Failure("Cannot use \(path)") }
      try meanwhile()
      guard Service.clock() < end else { throw TimedOut() }
      usleep(10_000)
    }
  }

  struct TimedOut: Error, CustomStringConvertible {
    var description: String { "A program of the system did not answer in time" }
  }

  #if canImport(Glibc)
    private static let stream = Int32(SOCK_STREAM.rawValue | SOCK_CLOEXEC.rawValue)
  #else
    // Musl, in the static release build, spells these as plain numbers.
    private static let stream = Int32(SOCK_STREAM | SOCK_CLOEXEC)
  #endif

  /// Refuses to start anything unless the special group is well and truly gone: the real, effective and
  /// saved group IDs all match, and `secret-client` is not a supplementary group either.
  static func checkGroupIsGone(_ name: String = "secret-client") throws {
    var real = gid_t(), effective = gid_t(), saved = gid_t()
    guard getresgid(&real, &effective, &saved) == 0, real == effective, effective == saved else {
      throw Failure("secret still has a group that it must give up before it can run a tool")
    }
    guard let entry = getgrnam(name) else { return }
    let client = entry.pointee.gr_gid
    guard effective != client else {
      throw Failure("secret still has the secret-client group")
    }
    var groups = [gid_t](repeating: 0, count: 256)
    let count = getgroups(Int32(groups.count), &groups)
    guard count >= 0 else { throw Failure("Cannot read this program's groups") }
    guard !groups.prefix(Int(count)).contains(client) else {
      throw Failure("secret still has the secret-client group")
    }
  }

  private static func wait(for child: pid_t) -> Int32 {
    var status: Int32 = 0
    while waitpid(child, &status, 0) < 0 { if errno != EINTR { return -1 } }
    return status
  }

  private func start(_ arguments: [String], _ environment: [String: String], files: [Int32]) throws -> pid_t {
    // With that group, a tool could reach the service in the place of `secret`.
    try Self.checkGroupIsGone()
    var actions = posix_spawn_file_actions_t()
    posix_spawn_file_actions_init(&actions)
    defer { posix_spawn_file_actions_destroy(&actions) }
    for (index, file) in files.enumerated() { posix_spawn_file_actions_adddup2(&actions, file, Int32(index)) }
    // Everything that `secret` opens closes itself, but its caller may have left something open, and
    // a tool gets nothing but the three from here.
    #if canImport(Glibc)
      posix_spawn_file_actions_addclosefrom_np(&actions, 3)
    #else
      // Musl's static SDK has no `addclosefrom`, so close each inherited descriptor above 2 by hand. The
      // dup2s above run first, so the sockets we handed over are closed only after they became 0, 1 and 2.
      guard let dir = opendir("/proc/self/fd") else { throw Failure("Cannot start \(path)") }
      do {
        let own = dirfd(dir)
        while let entry = readdir(dir) {
          let name = withUnsafePointer(to: entry.pointee.d_name) {
            String(cString: UnsafeRawPointer($0).assumingMemoryBound(to: CChar.self))
          }
          if let fd = Int32(name), fd > 2, fd != own { posix_spawn_file_actions_addclose(&actions, fd) }
        }
        closedir(dir)
      }
    #endif
    // Not a folder that the user chose.
    posix_spawn_file_actions_addchdir_np(&actions, "/")
    var options = posix_spawnattr_t()
    posix_spawnattr_init(&options)
    defer { posix_spawnattr_destroy(&options) }
    // Commands run on a thread that blocks most signals, and `secret` ignores some while it asks.
    var none = sigset_t(), all = sigset_t()
    sigemptyset(&none)
    sigemptyset(&all)
    for number in [SIGHUP, SIGINT, SIGQUIT, SIGPIPE, SIGTERM, SIGTSTP, SIGTTIN, SIGTTOU] {
      sigaddset(&all, number)
    }
    posix_spawnattr_setsigmask(&options, &none)
    posix_spawnattr_setsigdefault(&options, &all)
    posix_spawnattr_setflags(&options, Int16(POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF))
    func texts(_ list: [String]) -> [UnsafeMutablePointer<CChar>?] { list.map { strdup($0) } + [nil] }
    let words = texts([name] + arguments)
    let variables = texts(["PATH=/usr/bin:/bin", "LC_ALL=C"] + environment.map { "\($0)=\($1)" })
    defer { (words + variables).forEach { free($0) } }
    var child: pid_t = 0
    guard posix_spawn(&child, path, &actions, &options, words, variables) == 0 else {
      throw Failure("Cannot start \(path)")
    }
    return child
  }
}
