import Crypto
import Foundation
import VaultCore
import WindowsCalls

/// Locks each user's vault with a key in this computer's security chip that belongs to the service's
/// account. The chip's key is RSA, which every such chip can use to open something. Whether Windows also
/// offers key agreement there is not documented, so each user gets a normal agreement key, and the chip
/// encrypts that. The encrypted key is the `unlockingHandle`.
package struct ChipKeys: Sendable {
  package static let chip = "Microsoft Platform Crypto Provider"
  static let failed =
    "This computer's security chip could not open the vault. Nothing was deleted. "
    + "If the chip was cleared or replaced, restore an encrypted backup"

  let provider: String
  let name: String

  /// Only tests, which have no chip, use another provider.
  package init(provider: String = Self.chip, name: String = ServiceAccount.name) {
    self.provider = provider
    self.name = name
  }

  package var isAvailable: Bool { win_key_available(wide(provider)) == 0 }

  private final class Key {
    let key: win_key
    init(_ key: win_key) { self.key = key }
    deinit { win_key_free(key) }

    typealias Work = (
      win_key, UnsafeRawPointer?, UInt32, UnsafeMutableRawPointer?, UInt32, UnsafeMutablePointer<UInt32>?
    )
      -> UInt32
    func apply(_ work: Work, to data: Data) -> Data? {
      var out = [UInt8](repeating: 0, count: 512)
      var count: UInt32 = 0
      let error = data.withUnsafeBytes {
        work(key, $0.baseAddress, UInt32($0.count), &out, UInt32(out.count), &count)
      }
      defer { out.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) } }
      return error == 0 ? Data(out.prefix(Int(count))) : nil
    }
  }

  private func open() -> Key? {
    var key: win_key = 0
    return win_key_open(wide(provider), wide(name), &key) == 0 ? Key(key) : nil
  }

  /// For a new vault. Proves that the chip can open it again before anything depends on that, and never
  /// replaces a key, because other users' vaults may need it.
  package func create() throws -> (unlocking: Data, handle: Data) {
    var new: win_key = 0
    if win_key_create(wide(provider), wide(name), &new) == 0 { win_key_free(new) }
    let user = P256.KeyAgreement.PrivateKey()
    guard let key = open(), let handle = key.apply(win_key_wrap, to: user.rawRepresentation),
      try unwrap(handle).rawRepresentation == user.rawRepresentation
    else { throw Failure("This computer's security chip cannot keep a key") }
    return (user.publicKey.x963Representation, handle)
  }

  private func unwrap(_ handle: Data) throws -> P256.KeyAgreement.PrivateKey {
    guard let content = open()?.apply(win_key_unwrap, to: handle),
      let key = try? P256.KeyAgreement.PrivateKey(rawRepresentation: content)
    else { throw Failure(Self.failed) }
    return key
  }

  /// The key for one lock, as `EnclaveKeys.unlock` makes it on a Mac. Here only the service can do it.
  package func unlock(_ lock: Data, handle: Data, for purpose: Lock.Purpose = .entry) throws -> Data {
    let key = try unwrap(handle)
    return try Lock.key(key.publicKey, lock: lock, for: purpose) {
      try key.sharedSecretFromKeyAgreement(with: $0)
    }
  }

  /// Every vault that this key locks is lost afterwards. For removing the service.
  package func delete() throws {
    var key: win_key = 0
    guard win_key_open(wide(provider), wide(name), &key) == 0, win_key_delete(key) == 0 else {
      throw Failure("Cannot delete the key in the security chip")
    }
  }
}
