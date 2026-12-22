import CryptoKit
import Foundation

enum Approval {
  static let seconds: TimeInterval = 60

  private struct Statement: Codable {
    let label: String
    let challenge: Challenge
    let request: Data
    let uid: uid_t
  }

  /// What the user's fingerprint signs: the text they saw and the exact request behind it.
  static func statement(_ challenge: Challenge, request: Data, uid: uid_t) throws -> Data {
    try Wire.encode(
      Statement(
        label: "local.secret.approval.v1", challenge: challenge,
        request: Data(SHA256.hash(data: request)), uid: uid))
  }

  static func isSigned(_ proof: Proof, statement: Data, by key: Data) -> Bool {
    guard let key = try? P256.Signing.PublicKey(x963Representation: key),
      let signature = try? P256.Signing.ECDSASignature(rawRepresentation: proof.signature)
    else { return false }
    return key.isValidSignature(signature, for: statement)
  }
}

/// Stops a program from showing prompt after prompt until the user gives in.
struct Refusals {
  private var times: [uid_t: [TimeInterval]] = [:]
  private var paused: [uid_t: TimeInterval] = [:]

  /// Returns true when this refusal starts a pause.
  mutating func add(uid: uid_t, now: TimeInterval) -> Bool {
    let recent = (times[uid] ?? []).filter { now - $0 < 60 } + [now]
    times[uid] = recent
    guard recent.count >= 3 else { return false }
    paused[uid] = now + 60
    times[uid] = nil
    return true
  }

  func isPaused(uid: uid_t, now: TimeInterval) -> Bool { now < paused[uid] ?? 0 }
}

/// Short MCP approvals. Kept in memory only, and tied to one connection.
struct Leases {
  private struct Key: Hashable {
    let grant: UUID
    let connection: UUID
  }
  private struct Lease {
    let limits: Data
    let revision: UUID
    let uid: uid_t
    let deadline: TimeInterval
  }
  private var leases: [Key: Lease] = [:]

  /// Production entries and change actions need a fingerprint every time.
  mutating func allow(
    name: String, grant: UUID, limits: Data, revision: UUID, connection: UUID, uid: uid_t,
    minutes: Int, changes: Bool, now: TimeInterval
  ) {
    let key = Key(grant: grant, connection: connection)
    leases[key] = nil
    leases = leases.filter { now < $0.value.deadline }
    guard (1...15).contains(minutes), !changes, !production(name) else { return }
    leases[key] = Lease(
      limits: limits, revision: revision, uid: uid, deadline: now + Double(minutes * 60))
  }

  func isActive(
    grant: UUID, limits: Data, revision: UUID, connection: UUID, now: TimeInterval
  ) -> Bool {
    guard let lease = leases[Key(grant: grant, connection: connection)] else { return false }
    return lease.limits == limits && lease.revision == revision && now < lease.deadline
  }

  mutating func end(connection: UUID) { leases = leases.filter { $0.key.connection != connection } }
  mutating func end(grant: UUID) { leases = leases.filter { $0.key.grant != grant } }
  mutating func end(uid: uid_t) { leases = leases.filter { $0.value.uid != uid } }
}
