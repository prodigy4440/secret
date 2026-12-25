import Foundation
import VaultCore
import WindowsCalls

/// Windows leaves the text out of the clipboard's history and does not send it to other devices. Any program of
/// the user can still read the clipboard until it is cleared.
struct Clipboard {
  let text: [UInt16]

  init(_ value: String) { text = Array(value.utf16) }

  func copy() throws {
    guard win_copy(text, UInt32(text.count)) == 0 else { throw Failure("Clipboard unavailable") }
  }
  /// Leaves alone what the user has copied since.
  func clear() -> Bool { win_uncopy(text, UInt32(text.count)) == 0 }
}

package func copyValue(_ value: String, seconds: UInt32 = 30) throws {
  let clipboard = Clipboard(value)
  try stayingAlive {
    try clipboard.copy()
    print("Copied for \(seconds)s. Press Return to clear early.")
    fflush(stdout)
    waitForClear(seconds: seconds)
    guard clipboard.clear() else {
      throw Failure("The clipboard could not be cleared. Copy something else now")
    }
  }
}
