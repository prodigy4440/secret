import Foundation
import VaultCore
import VaultMac

// The CI build replaces this file.
extension Platform {
  /// For `secret review`.
  static var now: Date { Date() }

  /// The CI build stops here to test interrupted moves.
  static func reached(_ step: Move.Step) throws {}
}
