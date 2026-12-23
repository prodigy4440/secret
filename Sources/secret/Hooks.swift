import VaultCore
import VaultMac

// The CI build replaces this file.
extension Platform {
  /// The CI build stops here to test interrupted moves.
  static func reached(_ step: Move.Step) throws {}
}
