import Foundation
import XCTest

final class TemporaryTests: XCTestCase {
  static func look(_ place: String) {
    let short = #/[a-z]+/#, long = #/[a-zA-Z0-9_][a-zA-Z0-9_.-]*(/[a-zA-Z0-9_][a-zA-Z0-9_.-]*)*/#
    var text = place
    do { text += " short \(try short.wholeMatch(in: "app") != nil)" } catch { text += " short \(error)" }
    do { text += " long \(try long.wholeMatch(in: "app/key") != nil)" } catch { text += " long \(error)" }
    do { text += " name \(try long.wholeMatch(in: "app") != nil)" } catch { text += " name \(error)" }
    print("LOOK", text)
  }
  func testWhere() async {
    Self.look("test")
    for size in [0, 1 << 20, 1 << 23] {
      let done = DispatchSemaphore(value: 0)
      let thread = Thread {
        Self.look("thread \(size)")
        done.signal()
      }
      if size > 0 { thread.stackSize = size }
      thread.start()
      await withCheckedContinuation { next in
        DispatchQueue.global().async {
          done.wait()
          Self.look("queue")
          next.resume()
        }
      }
    }
    await Task.detached { Self.look("task") }.value
  }
}
