import Foundation

@testable import VaultCore
@testable import VaultTesting
#if canImport(VaultMac)
  @testable import VaultMac
#elseif canImport(VaultLinux)
  @testable import VaultLinux
#elseif canImport(VaultWindows)
  @testable import VaultWindows
#endif

/// A made-up path, written as a full one of this system.
func fullPath(_ path: String) -> String {
  #if os(Windows)
    "C:" + path.replacingOccurrences(of: "/", with: "\\")
  #else
    path
  #endif
}

/// How tests look at a vault's files and damage them. These are real files. A system without its own file
/// storage has them in memory.
enum Disk {
  #if canImport(VaultMac) || canImport(VaultLinux)
    static let system: any Files = DiskFiles()
    static func read(_ file: URL) throws -> Data { try Data(contentsOf: file) }
    static func write(_ data: Data, to file: URL) throws { try data.write(to: file) }
    static func remove(_ file: URL) throws { try FileManager.default.removeItem(at: file) }
    @discardableResult
    static func setMode(_ file: URL, _ mode: mode_t) -> Int32 { chmod(file.path, mode) }
    static func mode(_ file: URL) throws -> Int? {
      try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? Int
    }
    static func list(_ folder: URL) throws -> [String] {
      try FileManager.default.contentsOfDirectory(atPath: folder.path)
    }
    static func exists(_ file: URL) -> Bool { FileManager.default.fileExists(atPath: file.path) }
    static func files(under root: URL) -> [URL] {
      let all = FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil)!
      return all.compactMap { $0 as? URL }.filter { !$0.hasDirectoryPath }
    }
  #elseif canImport(VaultWindows)
    static let system: any Files = try! WindowsFiles()
    static func read(_ file: URL) throws -> Data { try Data(contentsOf: file) }
    static func write(_ data: Data, to file: URL) throws { try data.write(to: file) }
    static func remove(_ file: URL) throws { try FileManager.default.removeItem(at: file) }
    /// The closest that Windows has: only for the owner, also for everybody, or for nobody.
    @discardableResult
    static func setMode(_ file: URL, _ mode: UInt16) -> Int32 {
      func icacls(_ arguments: String...) -> Int32 {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "C:\\Windows\\System32\\icacls.exe")
        process.arguments = [file.withUnsafeFileSystemRepresentation { String(cString: $0!) }] + arguments
        process.standardOutput = FileHandle.nullDevice
        guard (try? process.run()) != nil else { return -1 }
        process.waitUntilExit()
        return process.terminationStatus
      }
      guard let owner = try? ServiceAccount.current(), icacls("/reset") == 0 else { return -1 }
      if mode == 0 { return icacls("/inheritance:r") }
      let isFolder = (try? FileManager.default.contentsOfDirectory(atPath: file.path)) != nil
      let children = isFolder ? "(OI)(CI)" : ""
      guard icacls("/inheritance:r", "/grant", "*\(owner):\(children)F") == 0 else { return -1 }
      return mode & 0o077 == 0 ? 0 : icacls("/grant", "*S-1-1-0:R")
    }
    static func mode(_ file: URL) throws -> Int? {
      do { _ = try system.read(file, limit: .max) } catch is Damaged { return 0o644 }
      return 0o600
    }
    static func list(_ folder: URL) throws -> [String] {
      try FileManager.default.contentsOfDirectory(atPath: folder.path)
    }
    static func exists(_ file: URL) -> Bool { FileManager.default.fileExists(atPath: file.path) }
    static func files(under root: URL) -> [URL] {
      let all = FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil)!
      return all.compactMap { $0 as? URL }.filter { !$0.hasDirectoryPath }
    }
  #else
    static let system: any Files = MemoryFiles.shared
    static func read(_ file: URL) throws -> Data { try MemoryFiles.shared.content(file) }
    static func write(_ data: Data, to file: URL) throws { MemoryFiles.shared.put(data, at: file) }
    static func remove(_ file: URL) throws { try MemoryFiles.shared.remove(file) }
    @discardableResult
    static func setMode(_ file: URL, _ mode: UInt32) -> Int32 {
      MemoryFiles.shared.setMode(file, mode) ? 0 : -1
    }
    static func mode(_ file: URL) throws -> Int? {
      MemoryFiles.shared.state(file).map { Int($0.mode) }
    }
    static func list(_ folder: URL) throws -> [String] { try MemoryFiles.shared.list(folder) }
    static func exists(_ file: URL) -> Bool { MemoryFiles.shared.state(file) != nil }
    static func files(under root: URL) -> [URL] { MemoryFiles.shared.files(under: root) }
  #endif
}

extension Data {
  init(disk file: URL) throws { self = try Disk.read(file) }
  func save(to file: URL) throws { try Disk.write(self, to: file) }
}

#if !canImport(VaultMac) && !canImport(VaultLinux)
  extension Vault {
    init(
      root: URL, cleaning: Bool = true, sealing: Bool = false,
      isUpdating: @escaping @Sendable () -> Bool = { false }
    ) throws {
      try self.init(
        root: root, files: Disk.system, cleaning: cleaning, sealing: sealing,
        isUpdating: isUpdating)
    }
  }
#endif

#if !canImport(VaultMac)
  extension Web {
    init() {
      self.init(
        fetch: { _, _, _ in throw Failure("Tests send no requests") },
        send: { _, _, _, _ in throw Failure("Tests send no requests") })
    }
  }

  /// Knows nothing about its user, so nothing is ever covered by an earlier approval.
  struct UnknownMac: Computer {
    func terminal(of process: Int32) -> Terminal? { nil }
    func isPresent(_ uid: UserID) -> Bool? { nil }
    func secondsAsleep() -> Double { 0 }
    var hasChip: Bool { true }
    var usesTouchID: Bool { true }
  }

  extension Service {
    convenience init(
      vault: Vault, web: Web = Web(), uptime: @escaping () -> TimeInterval,
      date: @escaping () -> Date = { Date() }, maximumEntries: Int = 2000,
      computer: any Computer = UnknownMac()
    ) {
      self.init(
        vault: vault, web: web, clock: uptime, date: date, maximumEntries: maximumEntries,
        computer: computer)
    }
  }
#endif
