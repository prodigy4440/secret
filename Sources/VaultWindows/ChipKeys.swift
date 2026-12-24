import Crypto
import Foundation
import VaultCore
import WindowsCalls

/// Locks each user's vault with a key in this computer's security chip that belongs to the service's
/// account. The chip's key is RSA, which every such chip can use to open something. Whether Windows also
/// offers key agreement there is not documented, so each user gets a normal agreement key, and the chip
/// encrypts that. The encrypted key is the `unlockingHandle`, after the number of the chip's key.
///
/// Each vault has its own key in the chip. A key that the chip lost keeps its name, and would otherwise keep
/// everybody from a new one, because it can neither be used nor safely replaced.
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
      defer { for i in out.indices { out[i] = 0 } }
      return error == 0 ? Data(out.prefix(Int(count))) : nil
    }
  }

  private static let numberSize = 16

  private func open(_ number: Data) -> Key? {
    guard number.count == Self.numberSize else { return nil }
    var key: win_key = 0
    return win_key_open(wide(provider), wide(name(number)), &key) == 0 ? Key(key) : nil
  }

  private func name(_ number: Data) -> String {
    "\(name)-" + number.map { String(format: "%02x", $0) }.joined()
  }

  /// For a new vault. Proves that the chip can open it again before anything depends on that.
  package func create() throws -> (unlocking: Data, handle: Data) {
    let failure = Failure("This computer's security chip cannot keep a key")
    let number = Data((0..<Self.numberSize).map { _ in UInt8.random(in: 0...255) })
    let name = name(number)
    var new: win_key = 0
    guard win_key_create(wide(provider), wide(name), &new) == 0 else { throw failure }
    let user = P256.KeyAgreement.PrivateKey()
    guard let content = Key(new).apply(win_key_wrap, to: user.rawRepresentation),
      let again = try? unwrap(number + content), again.rawRepresentation == user.rawRepresentation
    else {
      try? delete(name)
      throw failure
    }
    return (user.publicKey.x963Representation, number + content)
  }

  private func unwrap(_ handle: Data) throws -> P256.KeyAgreement.PrivateKey {
    guard
      let content = open(Data(handle.prefix(Self.numberSize)))?
        .apply(win_key_unwrap, to: Data(handle.dropFirst(Self.numberSize))),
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

  /// The vaults of all users. The service opens entries itself, so a client never needs a key.
  package func vault(_ root: URL, files: any Files) throws -> Vault {
    // The vault knows which key of the chip is a user's. It stays for as long as the program.
    final class Later: @unchecked Sendable { var vault: Vault? }
    let later = Later()
    let vault = try Vault(
      root: root, files: files, cleaning: true, sealing: true,
      entryKey: { [self] lock, uid in
        guard let vault = later.vault else { throw Failure(Self.failed) }
        return try unlock(lock, handle: vault.keys(uid: uid).unlockingHandle)
      })
    later.vault = vault
    return vault
  }

  /// Every vault that this key locks is lost afterwards. For removing the service.
  package func delete() throws {
    // One that cannot be deleted must not keep the others.
    let failed = try names().filter { (try? delete($0)) == nil }
    guard failed.isEmpty else { throw Failure("Cannot delete every key in the security chip") }
  }

  private func delete(_ name: String) throws {
    var key: win_key = 0
    guard win_key_open(wide(provider), wide(name), &key) == 0, win_key_delete(key) == 0 else {
      throw Failure("Cannot delete the key in the security chip")
    }
  }

  /// Those of this account that belong to `name`.
  package func names() throws -> [String] {
    final class Names { var all: [String] = [] }
    let found = Names()
    let error = win_key_names(wide(provider), Unmanaged.passUnretained(found).toOpaque()) { context, name in
      Unmanaged<Names>.fromOpaque(context!).takeUnretainedValue().all
        .append(String(decodingCString: name!, as: UTF16.self))
    }
    guard error == 0 else { throw Failure("Cannot read the keys in the security chip") }
    return found.all.filter { $0.hasPrefix("\(name)-") }
  }
}
