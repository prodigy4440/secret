import Foundation
import VaultCore
import WindowsCalls

/// The history in the user's own folder. The service keeps another one.
package final class Audit {
  private var pending: [(String, String)] = []
  package init() {}

  package func begin(_ action: String, _ name: String, native: Bool) throws {
    let label = (native ? "native/" : "") + action
    try Self.record(label, name, "attempt")
    pending.append((label, name))
  }
  package func finish(_ result: String) {
    for (action, name) in pending {
      do { try Self.record(action, name, result) } catch {
        try? FileHandle.standardError.write(
          contentsOf: Data("Warning: audit outcome could not be recorded\n".utf8))
      }
    }
    pending.removeAll()
  }

  /// Tests use another one.
  nonisolated(unsafe) static var folder = "secret"

  /// Stays on this computer, unlike the other folder for programs, which Windows can copy to a server.
  package static var directory: URL {
    let place = ProcessInfo.processInfo.environment["LOCALAPPDATA"]
    return
      (place.map { URL(fileURLWithPath: $0) }
      ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("AppData/Local"))
      .appendingPathComponent(folder)
  }
  static var path: URL { directory.appendingPathComponent("audit.log") }

  /// With the same checks as for the files of the service, but for this user: nobody else can open them.
  static func files() throws -> WindowsFiles {
    let files = try WindowsFiles()
    do { try files.makeFolder(directory) } catch { throw Failure("Unsafe folder for the history") }
    return files
  }

  package static func history() throws -> Data {
    guard hasHistory else { return Data() }
    let files = try files()
    do { return try files.read(path, limit: .max) } catch is Damaged {
      throw Failure("Unsafe audit log")
    } catch { throw Failure("Cannot read audit log") }
  }

  package static var hasHistory: Bool { (try? WindowsFiles().state(path)) != nil }
  package static func deleteHistory() throws {
    let files = try files()
    do { try files.delete(path) } catch { throw Failure("Could not delete the audit log") }
  }

  private static func record(_ action: String, _ name: String, _ result: String) throws {
    try validate(name)
    let line = "\(ISO8601DateFormatter().string(from: Date())) \(action) \(name) \(result)\n"
    let files = try files()
    do { try files.append(Data(line.utf8), to: path) } catch is Damaged {
      throw Failure("Unsafe audit log")
    } catch { throw Failure("Audit write failed") }
  }
}

/// Lets one command at a time change credentials. Ends with the process.
package enum ChangeLock {
  package static func take() throws { _ = try take(tries: 20) }

  /// The lock itself, which only tests let go.
  static func take(tries: Int) throws -> win_handle {
    let files = try Audit.files()
    let path = wide(try WindowsFiles.path(Audit.directory.appendingPathComponent("changes.lock")))
    let access = wide("O:\(files.owner)D:P(A;;FA;;;\(files.owner))(A;;FA;;;SY)(A;;FA;;;BA)")
    for _ in 0..<tries {
      var file: win_handle?
      let error = win_hold(path, access, &file)
      if error == 0, let file { return file }
      guard error == UInt32(win_in_use) else { throw Failure("Cannot open the lock for changes") }
      Thread.sleep(forTimeInterval: 0.1)
    }
    throw Failure("Another secret command is changing credentials. Finish it, then try again")
  }
}
