#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif
import Foundation

package enum Approval {
  package static let seconds: TimeInterval = 60

  private struct Statement: Codable {
    let label: String
    let challenge: Challenge
    let request: Data
    let uid: UserID
  }

  /// What the user's approval signs: the text they saw and the exact request behind it.
  package static func statement(_ challenge: Challenge, request: Data, uid: UserID) throws -> Data {
    try Wire.encode(
      Statement(
        label: "local.secret.approval.v1", challenge: challenge,
        request: Data(SHA256.hash(data: request)), uid: uid))
  }

  /// The kind of the saved key decides which signature it must be. Any other is refused.
  package static func isSigned(_ proof: Proof, statement: Data, by keys: UserKeys) -> Bool {
    guard proof.passphrase == nil, proof.finger == nil, let signature = proof.signature else { return false }
    if let kind = keys.signingKind {
      guard let data = proof.authenticatorData else { return false }
      return SecurityKey.isSigned(signature, data, statement: statement, by: keys.signing, kind: kind)
    }
    guard proof.authenticatorData == nil,
      let key = try? P256.Signing.PublicKey(x963Representation: keys.signing),
      let signature = try? P256.Signing.ECDSASignature(rawRepresentation: signature)
    else { return false }
    return key.isValidSignature(signature, for: statement)
  }
}

/// Stops a program from showing prompt after prompt until the user gives in.
package struct Refusals {

  package init() {
  }
  private var times: [UserID: [TimeInterval]] = [:]
  private var paused: [UserID: TimeInterval] = [:]

  /// Returns true when this refusal starts a pause.
  package mutating func add(uid: UserID, now: TimeInterval) -> Bool {
    let recent = (times[uid] ?? []).filter { now - $0 < 60 } + [now]
    times[uid] = recent
    guard recent.count >= 3 else { return false }
    paused[uid] = now + 60
    times[uid] = nil
    return true
  }

  package func isPaused(uid: UserID, now: TimeInterval) -> Bool { now < paused[uid] ?? 0 }
}

/// Short MCP approvals. Kept in memory only, and tied to one connection.
package struct Leases {

  package init() {
  }
  private struct Key: Hashable {
    let grant: UUID
    let connection: UUID
  }
  private struct Lease {
    let limits: Data
    let revision: UUID
    let uid: UserID
    let deadline: TimeInterval
  }
  private var leases: [Key: Lease] = [:]

  /// Production entries and change actions need a fingerprint every time.
  package mutating func allow(
    name: String, grant: UUID, limits: Data, revision: UUID, connection: UUID, uid: UserID,
    minutes: Int, changes: Bool, now: TimeInterval
  ) {
    let key = Key(grant: grant, connection: connection)
    leases[key] = nil
    leases = leases.filter { now < $0.value.deadline }
    guard (1...15).contains(minutes), !changes, !production(name) else { return }
    leases[key] = Lease(
      limits: limits, revision: revision, uid: uid, deadline: now + Double(minutes * 60))
  }

  package func isActive(
    grant: UUID, limits: Data, revision: UUID, connection: UUID, now: TimeInterval
  ) -> Bool {
    guard let lease = leases[Key(grant: grant, connection: connection)] else { return false }
    return lease.limits == limits && lease.revision == revision && now < lease.deadline
  }

  var users: Set<UserID> { Set(leases.values.map(\.uid)) }
  mutating func clean(now: TimeInterval) { leases = leases.filter { now < $0.value.deadline } }
  package mutating func end(connection: UUID) { leases = leases.filter { $0.key.connection != connection } }
  package mutating func end(grant: UUID) { leases = leases.filter { $0.key.grant != grant } }
  package mutating func end(uid: UserID) { leases = leases.filter { $0.value.uid != uid } }
}
