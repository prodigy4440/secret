import AppKit
import VaultCore

package func copyValue(_ value: String, seconds: UInt32 = 30) throws {
  // Stay alive on Ctrl-C until the clipboard is cleared.
  try stayingAlive {
    #if FIXTURE
      // Tests must not replace what the user has copied.
      let board = NSPasteboard(name: .init("secret-fixture"))
      defer { board.releaseGlobally() }
    #else
      let board = NSPasteboard.general
    #endif
    board.clearContents()
    guard board.setString(value, forType: .string) else { throw Failure("Clipboard unavailable") }
    let generation = board.changeCount
    defer {
      if board.changeCount == generation { board.clearContents() }
    }
    print("Copied for \(seconds)s. Press Return to clear early.")
    waitForClear(seconds: seconds)
  }
}
