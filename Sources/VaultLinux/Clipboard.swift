import Foundation
import VaultCore
import VaultUnix

/// The clipboard of the desktop, through a tool of the distribution. That tool offers the text to other programs
/// for as long as it runs. When it is stopped, the text is gone, unless a program that collects everything that
/// is copied has kept it.
struct Clipboard {
  private struct Done: Error {}

  let tool: SystemTool
  let arguments: [String]
  let environment: [String: String]

  private static let wayland = "/usr/bin/wl-copy", x11 = "/usr/bin/xclip"

  static func installed() throws -> Clipboard {
    func value(_ name: String) -> String? { Launch.value(of: name).map { String(cString: $0) } }
    guard value("WAYLAND_DISPLAY") != nil || value("DISPLAY") != nil else {
      throw Failure("There is a clipboard only on a desktop. Use secret get")
    }
    guard
      let path = choose(
        has: { value($0) != nil }, tool: { FileManager.default.fileExists(atPath: $0) ? $0 : nil }),
      let tool = try SystemTool(path)
    else {
      throw Failure(
        "Copying needs the package \(value("WAYLAND_DISPLAY") != nil ? "wl-clipboard" : "xclip"). Install it, or "
          + "use secret get")
    }
    var environment: [String: String] = [:]
    for name in ["DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR", "HOME"] {
      environment[name] = value(name)
    }
    return Clipboard(
      tool: tool,
      arguments: path == wayland ? ["--foreground"] : ["-selection", "clipboard", "-quiet"],
      environment: environment)
  }

  static func choose(has variable: (String) -> Bool, tool: (String) -> String?) -> String? {
    (variable("WAYLAND_DISPLAY") ? tool(wayland) : nil) ?? (variable("DISPLAY") ? tool(x11) : nil)
  }

  /// Until something else is copied, `isDone` says so, or the time is over.
  func offer(_ value: String, seconds: TimeInterval, isDone: () -> Bool) throws {
    do {
      let result = try tool.run(
        arguments, input: Data(value.utf8), environment: environment, seconds: seconds
      ) { if isDone() { throw Done() } }
      guard result.status == 0 else { throw Failure("Clipboard unavailable") }
    } catch is Done {} catch is SystemTool.TimedOut {}
  }
}

package func copyValue(_ value: String, seconds: UInt32 = 30) throws {
  let clipboard = try Clipboard.installed()
  try stayingAlive {
    print("Copied for \(seconds)s. Press Return to clear early.")
    fflush(stdout)
    try clipboard.offer(value, seconds: TimeInterval(seconds)) { wantsToClear(within: 0) }
  }
}
