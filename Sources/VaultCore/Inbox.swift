import Foundation

/// Tracks whether the client still wants a request, and whether it is too late to stop it.
package final class Cancellation: @unchecked Sendable {
  private let lock = NSLock()
  private var cancelled = false
  private var sending = false
  private var handler: (() -> Void)?

  package init() {}

  package var isCancelled: Bool { lock.withLock { cancelled } }

  /// Runs once if the client gives up before sending begins.
  package func onCancel(_ action: @escaping () -> Void) {
    let runNow = lock.withLock {
      if !cancelled { handler = action }
      return cancelled && !sending
    }
    if runNow { action() }
  }

  func cancel() {
    let action = lock.withLock { () -> (() -> Void)? in
      cancelled = true
      defer { handler = nil }
      return sending ? nil : handler
    }
    action?()
  }

  /// The user is asked again, so nothing was sent and the client can still give up.
  package func askAgain() { lock.withLock { sending = false } }

  /// The last check before a change leaves this Mac. Returns false if the client gave up.
  package func beginSending() -> Bool {
    lock.withLock {
      guard !cancelled else { return false }
      sending = true
      return true
    }
  }
}

/// Shows a prompt that closes when the client gives up, or when `allowed` turns false.
package func whileAllowed<T>(
  _ call: Cancellation, _ allowed: @escaping () -> Bool, _ prompt: (Cancellation) throws -> T
) throws -> T {
  let open = Cancellation()
  call.onCancel { open.cancel() }
  let timer = DispatchSource.makeTimerSource(queue: .global())
  timer.schedule(deadline: .now() + 0.5, repeating: 0.5)
  timer.setEventHandler { if !allowed() { open.cancel() } }
  timer.resume()
  defer { timer.cancel() }
  return try prompt(open)
}

/// Keeps reading while a request is being handled, so the server notices a client giving up.
/// Requests are still handled one at a time, in order.
package final class Inbox: @unchecked Sendable {
  /// A client with more unhandled messages than this is treated as gone.
  static let limit = 4096

  package struct Item {
    package let line: String
    package let call: Cancellation
  }

  private let condition = NSCondition()
  private var waiting = [Item]()
  private var calls = [(id: String?, call: WeakCall)]()
  private var closed = false
  private struct WeakCall { weak var value: Cancellation? }

  package convenience init(read: @escaping () -> String? = { readLine() }) {
    self.init { take in while let line = read(), take(line) {} }
  }

  /// `first` are lines that somebody else has read already. `readAll` gives every later one to its
  /// argument, until there are no more or that returns false.
  package init(first: [String] = [], readAll: @escaping ((String) -> Bool) -> Void) {
    first.forEach { _ = receive($0) }
    Thread.detachNewThread { [self] in
      readAll(receive)
      condition.lock()
      closed = true
      let open = calls.compactMap(\.call.value)
      condition.broadcast()
      condition.unlock()
      open.forEach { $0.cancel() }
    }
  }

  package var isClosed: Bool {
    condition.lock()
    defer { condition.unlock() }
    return closed
  }

  /// Waits for the next line. Returns nil once the client has gone and nothing is waiting.
  package func next() -> Item? {
    condition.lock()
    defer { condition.unlock() }
    while waiting.isEmpty && !closed { condition.wait() }
    return waiting.isEmpty ? nil : waiting.removeFirst()
  }

  /// The lines that nobody has taken yet, without those that the client gave up.
  package var untaken: [String] {
    condition.lock()
    defer { condition.unlock() }
    return waiting.filter { !$0.call.isCancelled }.map(\.line)
  }

  /// Returns false when the client has queued too much.
  private func receive(_ line: String) -> Bool {
    let json =
      line.utf8.count <= 65536
      ? (try? JSONSerialization.jsonObject(with: Data(line.utf8))) as? [String: Any] : nil
    if json?["method"] as? String == "notifications/cancelled" {
      guard let id = Self.key((json?["params"] as? [String: Any])?["requestId"]) else { return true }
      condition.lock()
      let matching = calls.filter { $0.id == id }.compactMap(\.call.value)
      condition.unlock()
      matching.forEach { $0.cancel() }
      return true
    }
    let call = Cancellation()
    condition.lock()
    defer { condition.unlock() }
    guard waiting.count < Self.limit else { return false }
    // Scan for finished calls only once they outnumber waiting ones, so a long queue stays fast.
    if calls.count > 2 * waiting.count + 16 { calls.removeAll { $0.call.value == nil } }
    calls.append((Self.key(json?["id"]), WeakCall(value: call)))
    // An oversized line is refused anyway, so do not keep it.
    waiting.append(Item(line: line.utf8.count <= 65536 ? line : "", call: call))
    condition.signal()
    return true
  }

  /// 1 and "1" are different request IDs.
  package static func key(_ id: Any?) -> String? {
    if let text = id as? String { return "text \(text)" }
    guard let number = id as? NSNumber, !isBoolean(number) else { return nil }
    return "number \(number)"
  }
}
