import AppKit
import VaultCore

/// Shows the complete text of a change and returns only if the user approves it.
func showReview(_ text: String) throws {
  // Over SSH or without a desktop nobody could see the window.
  guard let session = CGSessionCopyCurrentDictionary() as? [String: Any],
    session[kCGSessionOnConsoleKey as String] as? Bool == true
  else { throw Denied("Approving an action needs a logged-in desktop session") }
  func ask() -> Bool {
    MainActor.assumeIsolated {
      let alert = reviewAlert(text)
      let quit = QuitRefusesReview()
      NSApplication.shared.delegate = quit
      return withExtendedLifetime(quit) { alert.runModal() == .alertSecondButtonReturn }
    }
  }
  // main() keeps the main run loop going for this.
  guard Thread.isMainThread ? ask() : DispatchQueue.main.sync(execute: ask) else {
    throw Denied("Action not approved")
  }
}

/// Quitting would exit with success and record nothing, so treat it as a refusal.
private final class QuitRefusesReview: NSObject, NSApplicationDelegate {
  func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
    sender.abortModal()
    return .terminateCancel
  }
}

@MainActor
func reviewAlert(_ text: String) -> NSAlert {
  let app = NSApplication.shared
  app.setActivationPolicy(.accessory)
  let alert = NSAlert()
  alert.alertStyle = .warning
  alert.messageText = "Allow this agent to make changes?"
  alert.informativeText =
    "Read the whole definition. The agent can run it with any of the listed choices, "
    + "and you confirm each run with Touch ID."
  let scroll = NSTextView.scrollableTextView()
  scroll.frame = NSRect(x: 0, y: 0, width: 520, height: 420)
  scroll.borderType = .bezelBorder
  scroll.autohidesScrollers = false
  let view = scroll.documentView as? NSTextView
  view?.isEditable = false
  view?.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
  view?.string = text
  view?.isHorizontallyResizable = false
  alert.accessoryView = scroll
  // Cancel comes first, so pressing Return never approves.
  alert.addButton(withTitle: "Cancel")
  alert.addButton(withTitle: "Approve").keyEquivalent = ""
  // Laying out first lets the text open at the top, where the address and agent are.
  alert.layout()
  view?.scrollToBeginningOfDocument(nil)
  app.activate(ignoringOtherApps: true)
  return alert
}
