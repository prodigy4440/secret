import AppKit
import Carbon.HIToolbox
import VaultCore

/// The only place where the vault's passphrase is typed. In a terminal, another program could start
/// `secret` and type for the user.
package enum PassphraseWindow {
  static let noDesktop = "A passphrase needs a logged-in desktop session"

  /// Asks for the passphrase that approves `text`.
  static func ask(
    _ text: String, note: String?, seconds: TimeInterval, cancellation: Cancellation? = nil
  ) throws -> Data {
    try show(isNew: false, text: text, note: note, seconds: seconds, cancellation: cancellation)
  }

  /// Asks for a new passphrase, twice, until it can be used.
  /// Without a chip, nothing else opens the vault.
  package static func new(hasChip: Bool = true) throws -> Data {
    var note: String?
    while true {
      do {
        return try show(
          isNew: true, text: hasChip ? "" : " If you forget it, only a backup helps.", note: note,
          seconds: 600, cancellation: nil)
      } catch let
        error
        as Failure
      { note = error.description }
    }
  }

  private static func show(
    isNew: Bool, text: String, note: String?, seconds: TimeInterval, cancellation: Cancellation?
  ) throws -> Data {
    // Over SSH or without a desktop nobody could see the window.
    guard let session = CGSessionCopyCurrentDictionary() as? [String: Any],
      session[kCGSessionOnConsoleKey as String] as? Bool == true
    else { throw Denied(noDesktop) }
    func ask() -> Result<Data, Error> {
      MainActor.assumeIsolated {
        let input = PassphraseInput(isNew: isNew, text: text, note: note)
        return Result { try input.run(seconds: seconds, cancellation: cancellation) }
      }
    }
    // main() keeps the main run loop going for this.
    return try (Thread.isMainThread ? ask() : DispatchQueue.main.sync(execute: ask)).get()
  }
}

/// Accepts only what is typed on the keyboard.
@MainActor
final class PassphraseInput: NSObject, NSApplicationDelegate {
  enum Outcome { case waiting, done, cancelled, changed }

  let alert = NSAlert()
  let fields: [NSSecureTextField]
  private(set) var shownText = ""
  private let isNew: Bool
  private let suggestion = NSTextField(labelWithString: "")
  /// What was typed into each field. Anything else was put there by another program, or pasted.
  private var known: [String]
  private var outcome = Outcome.waiting

  init(isNew: Bool, text: String, note: String?) {
    self.isNew = isNew
    let titles = isNew ? ["New passphrase", "Repeat it"] : ["Passphrase"]
    fields = titles.map { title in
      let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 440, height: 24))
      field.placeholderString = title
      field.setAccessibilityLabel(title)
      return field
    }
    known = titles.map { _ in "" }
    super.init()

    NSApplication.shared.setActivationPolicy(.accessory)
    alert.messageText = isNew ? "Choose a passphrase for your vault" : "Enter the passphrase of your vault"
    let explanation =
      isNew
      ? "Use \(Passphrase.minimum) characters or more, and not the passphrase of a backup. "
        + "secret asks for it only in a window like this one, never in a terminal.\(text)"
      : "secret is trying to \(text)."
    shownText = [note, explanation].compactMap { $0 }.joined(separator: "\n\n")

    let view = NSStackView()
    view.orientation = .vertical
    view.alignment = .leading
    let scroll = NSTextView.scrollableTextView()
    let shown = scroll.documentView as? NSTextView
    shown?.isEditable = false
    shown?.isSelectable = false
    shown?.drawsBackground = false
    shown?.font = .systemFont(ofSize: NSFont.systemFontSize)
    shown?.string = shownText
    scroll.drawsBackground = false
    // Always visible, so that nobody misses the rest of a long prompt.
    scroll.scrollerStyle = .legacy
    scroll.autohidesScrollers = true
    // Long prompts can be scrolled, so nothing is ever cut off.
    let height: CGFloat = shownText.utf8.count < 300 ? 90 : 240
    view.addArrangedSubview(scroll)
    for field in fields { view.addArrangedSubview(field) }
    if isNew {
      let button = NSButton(title: "Suggest one", target: self, action: #selector(suggest))
      button.refusesFirstResponder = true
      // Other programs with access to the screen's contents must not read it there. VoiceOver cannot
      // either, so its users choose their own.
      suggestion.cell?.setAccessibilityElement(false)
      suggestion.font = .monospacedSystemFont(ofSize: 13, weight: .regular)
      view.addArrangedSubview(button)
      view.addArrangedSubview(suggestion)
    }
    NSLayoutConstraint.activate(
      [
        scroll.widthAnchor.constraint(equalToConstant: 440),
        scroll.heightAnchor.constraint(equalToConstant: height),
      ] + fields.map { $0.widthAnchor.constraint(equalToConstant: 440) })
    view.frame = NSRect(origin: .zero, size: view.fittingSize)
    alert.accessoryView = view
    alert.addButton(withTitle: isNew ? "Use This Passphrase" : "Approve")
    alert.addButton(withTitle: "Cancel")
    alert.layout()
    // Asks macOS to leave it out of screenshots and shared screens. Newer versions may not always.
    alert.window.sharingType = .none
    alert.window.initialFirstResponder = fields[0]
    alert.window.makeFirstResponder(fields[0])
  }

  @objc private func suggest() {
    suggestion.stringValue = Passphrase.suggestion()
    // It has to be typed, so that the user has seen it and can write it down first.
    alert.layout()
  }

  func handle(_ event: NSEvent) -> Outcome {
    // Zero for the keyboard. Otherwise the process that made the event.
    guard event.cgEvent?.getIntegerValueField(.eventSourceUnixProcessID) == 0 else { return .waiting }
    guard isTyped else { return .changed }
    switch Int(event.keyCode) {
    case kVK_Escape: return .cancelled
    case kVK_Return, kVK_ANSI_KeypadEnter: return .done
    case kVK_Tab:
      let next = (fields.firstIndex { $0.currentEditor() != nil } ?? -1) + 1
      alert.window.makeFirstResponder(fields[next % fields.count])
    default:
      // Handled here, so the text is known before anything else can change it.
      alert.window.sendEvent(event)
      known = fields.map(\.stringValue)
    }
    return .waiting
  }

  private var isTyped: Bool { fields.map(\.stringValue) == known }

  /// Fails if the text cannot be used. `Denied` ends the question, and `Failure` lets the user correct it.
  func passphrase() throws -> Data {
    guard isTyped else {
      throw Denied("The passphrase was pasted or put in by another program. Type it on the keyboard")
    }
    guard Set(known).count == 1 else { throw Failure("The two passphrases are not the same.") }
    // An old one is simply wrong if it is too short.
    guard isNew else { return Data(known[0].precomposedStringWithCanonicalMapping.utf8) }
    return Data(try Passphrase.bytes(known[0]))
  }

  func run(seconds: TimeInterval, cancellation: Cancellation?) throws -> Data {
    let app = NSApplication.shared
    app.delegate = self
    let keys = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [self] event in
      MainActor.assumeIsolated {
        outcome = handle(event)
        if outcome != .waiting { app.stopModal(withCode: .abort) }
      }
      return nil
    }
    let end = Service.clock() + seconds
    // Only timers run while the window is open.
    let timer = Timer(timeInterval: 0.2, repeats: true) { [self] _ in
      MainActor.assumeIsolated {
        guard cancellation?.isCancelled == true || Service.clock() > end else { return }
        outcome = .cancelled
        app.abortModal()
      }
    }
    for mode in [RunLoop.Mode.modalPanel, .common] { RunLoop.main.add(timer, forMode: mode) }
    defer {
      timer.invalidate()
      if let keys { NSEvent.removeMonitor(keys) }
      for field in fields { field.stringValue = "" }
      known = fields.map { _ in "" }
      alert.window.orderOut(nil)
    }
    app.activate(ignoringOtherApps: true)
    let button = alert.runModal()
    guard outcome != .cancelled, outcome == .done || outcome == .changed || button == .alertFirstButtonReturn
    else { throw Denied("Authentication failed") }
    return try passphrase()
  }

  /// Quitting would exit with success and record nothing, so treat it as a refusal.
  func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
    outcome = .cancelled
    sender.abortModal()
    return .terminateCancel
  }
}
