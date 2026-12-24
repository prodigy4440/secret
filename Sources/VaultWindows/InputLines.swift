import Foundation
import VaultCore

/// Standard input line by line, for a program that has to notice each line as soon as it is there.
package final class InputLines: @unchecked Sendable {
  private let input: FileHandle
  private var rest: Data

  package init(_ input: FileHandle = .standardInput, rest: Data = Data()) {
    self.input = input
    self.rest = rest
  }

  /// Gives every line to `take`, until the input ends or `take` returns false. Only one thread may call this.
  package func forEach(_ take: (String) -> Bool) {
    var searched = 0
    while true {
      while let end = rest[(rest.startIndex + searched)...].firstIndex(of: 10) {
        let line = rest[..<end]
        rest = Data(rest[(end + 1)...])
        searched = 0
        guard take(String(decoding: line.last == 13 ? line.dropLast() : line, as: UTF8.self)) else { return }
      }
      searched = rest.count
      // Waits for some, and is empty only at the end.
      let more = input.availableData
      guard !more.isEmpty else {
        if !rest.isEmpty { _ = take(String(decoding: rest, as: UTF8.self)) }
        rest = Data()
        return
      }
      rest += more
    }
  }

  /// Only for another start of this program, which Windows never needs. See `Platform.needsAnotherStart`.
  package func holding<T>(_ work: (Data) throws -> T) rethrows -> T { try work(Data()) }
}
