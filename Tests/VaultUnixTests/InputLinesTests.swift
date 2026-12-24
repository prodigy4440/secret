import Foundation
import XCTest

@testable import VaultUnix

final class InputLinesTests: XCTestCase {
  private func lines(_ text: String, rest: String = "", limit: Int = .max) -> ([String], String) {
    let pipe = Pipe()
    pipe.fileHandleForWriting.write(Data(text.utf8))
    try? pipe.fileHandleForWriting.close()
    let input = InputLines(pipe.fileHandleForReading.fileDescriptor, rest: Data(rest.utf8))
    var found: [String] = []
    input.forEach {
      found.append($0)
      return found.count < limit
    }
    return (found, input.holding { String(decoding: $0, as: UTF8.self) })
  }

  func testGivesEveryLineOnce() {
    XCTAssertEqual(lines("a\nb\r\n\nc").0, ["a", "b", "", "c"])
    XCTAssertEqual(lines("").0, [])
  }

  func testGoesOnWithWhatWasReadBefore() {
    XCTAssertEqual(lines("lf\nnext\n", rest: "first\nha").0, ["first", "half", "next"])
  }

  func testKeepsWhatNobodyTook() {
    let (taken, rest) = lines("a\nb\nhal", limit: 1)
    XCTAssertEqual(taken, ["a"])
    XCTAssertEqual(rest, "b\nhal")
  }

  func testAcceptsALongLineInParts() {
    let long = String(repeating: "x", count: 300_000)
    let pipe = Pipe()
    let input = InputLines(pipe.fileHandleForReading.fileDescriptor)
    Thread {
      pipe.fileHandleForWriting.write(Data((long + "\nend\n").utf8))
      try? pipe.fileHandleForWriting.close()
    }.start()
    var found: [String] = []
    input.forEach {
      found.append($0)
      return true
    }
    XCTAssertEqual(found, [long, "end"])
  }
}
