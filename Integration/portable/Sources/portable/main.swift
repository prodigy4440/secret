// Usage: portable make FILE (on a Mac), then portable check FILE (on every system).
// All keys and values here are made up and fixed, so every system must get the same bytes.
import Argon2
import Foundation

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

struct Sample: Codable, Equatable {
  let lock: Data
  let box: Data
  let signer: Data
  let signature: Data
}

let value = Data("made-up value \u{1F511}".utf8)
let details = Data(#"{"name":"example/dev/key","mode":"ask"}"#.utf8)
let recipient = try P256.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: 0x11, count: 32))
let once = try P256.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: 0x22, count: 32))
let nonce = try AES.GCM.Nonce(data: Data(repeating: 0x33, count: 12))

/// The same steps as Lock.key in secret.
func key(_ shared: SharedSecret, lock: Data) -> SymmetricKey {
  shared.hkdfDerivedSymmetricKey(
    using: SHA256.self, salt: lock + recipient.publicKey.x963Representation,
    sharedInfo: Data("local.secret.entry.v1".utf8), outputByteCount: 32)
}

func seal() throws -> (lock: Data, box: Data) {
  let lock = once.publicKey.x963Representation
  let shared = try once.sharedSecretFromKeyAgreement(with: recipient.publicKey)
  let box = try AES.GCM.seal(
    value, using: key(shared, lock: lock), nonce: nonce, authenticating: details)
  return (lock, box.combined!)
}

func open(_ sample: Sample, box: Data, details: Data) throws -> Data {
  let sender = try P256.KeyAgreement.PublicKey(x963Representation: sample.lock)
  let shared = try recipient.sharedSecretFromKeyAgreement(with: sender)
  return try AES.GCM.open(
    AES.GCM.SealedBox(combined: box), using: key(shared, lock: sample.lock), authenticating: details)
}

/// Argon2id. Memory is in KiB.
func derive(
  _ password: [UInt8], salt: [UInt8], secret: [UInt8] = [], extra: [UInt8] = [],
  passes: UInt32, memory: UInt32, lanes: UInt32
) -> [UInt8]? {
  var (password, salt, secret, extra) = (password, salt, secret, extra)
  var out = [UInt8](repeating: 0, count: 32)
  let (a, b, c, d) = (password.count, salt.count, secret.count, extra.count)
  let status = out.withUnsafeMutableBufferPointer { out in
    password.withUnsafeMutableBufferPointer { password in
      salt.withUnsafeMutableBufferPointer { salt in
        secret.withUnsafeMutableBufferPointer { secret in
          extra.withUnsafeMutableBufferPointer { extra in
            var context = argon2_context()
            context.out = out.baseAddress
            context.outlen = 32
            context.pwd = password.baseAddress
            context.pwdlen = UInt32(a)
            context.salt = salt.baseAddress
            context.saltlen = UInt32(b)
            context.secret = c > 0 ? secret.baseAddress : nil
            context.secretlen = UInt32(c)
            context.ad = d > 0 ? extra.baseAddress : nil
            context.adlen = UInt32(d)
            context.t_cost = passes
            context.m_cost = memory
            context.lanes = lanes
            context.threads = 1
            context.version = 0x13
            return argon2id_ctx(&context)
          }
        }
      }
    }
  }
  return status == 0 ? out : nil
}

var failed = false
func check(_ name: String, _ right: Bool) {
  print(right ? "ok     " : "FAILED ", name)
  if !right { failed = true }
}

let args = CommandLine.arguments
guard args.count == 3, ["make", "check"].contains(args[1]) else {
  print("Usage: portable make|check FILE")
  exit(64)
}
let file = URL(fileURLWithPath: args[2])
if args[1] == "make" {
  let signer = try P256.Signing.PrivateKey(rawRepresentation: Data(repeating: 0x44, count: 32))
  let sealed = try seal()
  let sample = Sample(
    lock: sealed.lock, box: sealed.box, signer: signer.publicKey.x963Representation,
    signature: try signer.signature(for: details).rawRepresentation)
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
  try (encoder.encode(sample) + Data("\n".utf8)).write(to: file)
  exit(0)
}

let sample = try JSONDecoder().decode(Sample.self, from: Data(contentsOf: file))
let sealed = try seal()
check("encrypting gives the same bytes as on a Mac", sealed.lock == sample.lock && sealed.box == sample.box)
check("an entry made on a Mac opens", try open(sample, box: sample.box, details: details) == value)
var changed = sample.box
changed[changed.count - 1] ^= 1
check("a changed value is refused", (try? open(sample, box: changed, details: details)) == nil)
check(
  "changed details are refused",
  (try? open(sample, box: sample.box, details: details + Data(" ".utf8))) == nil)
let signer = try P256.Signing.PublicKey(x963Representation: sample.signer)
let signature = try P256.Signing.ECDSASignature(rawRepresentation: sample.signature)
check("a signature made on a Mac is valid", signer.isValidSignature(signature, for: details))
check("a signature for something else is refused", !signer.isValidSignature(signature, for: value))

// The published test values: kats/argon2id in the reference code.
let expected: [UInt8] = [
  0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c, 0x08, 0xc0, 0x37, 0xa3, 0x4a, 0x8b, 0x53, 0xc9,
  0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e, 0xb5, 0x25, 0x20, 0xe9, 0x6b, 0x01, 0xe6, 0x59,
]
let published = derive(
  Array(repeating: 1, count: 32), salt: Array(repeating: 2, count: 16),
  secret: Array(repeating: 3, count: 8), extra: Array(repeating: 4, count: 12), passes: 3,
  memory: 32, lanes: 4)
check("Argon2id gives the published result", published == expected)
let start = Date()
let slow = derive(
  Array("made-up passphrase".utf8), salt: Array(repeating: 5, count: 16), passes: 3,
  memory: 65_536, lanes: 1)
check("Argon2id works with 64 MiB", slow != nil)
print(String(format: "        64 MiB and 3 passes took %.2f seconds", Date().timeIntervalSince(start)))
exit(failed ? 1 : 0)
