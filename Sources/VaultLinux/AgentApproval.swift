import Foundation
import VaultCore

/// `secret approve`: shows what an agent waits for, in a terminal of the user, and approves or refuses it. One
/// request each time, so that nobody approves one that they have not read.
package struct AgentApproval {
  let client: ServiceClient
  let approver: Approver
  /// How long it waits for an agent that has not asked yet.
  var patience: TimeInterval = 600

  package init(client: ServiceClient, approver: Approver) {
    self.client = client
    self.approver = approver
  }

  package func run() throws {
    let terminal = try approver.terminal()
    let request = try choose(from: requests(terminal), terminal)
    let asked = request.challenge
    terminal.show(
      """

      An agent asks for your approval:
        \(ControllingTerminal.safe(asked.text))

      Nobody can check which program is asking, so approve this only if you expect it now. It is for one use.
      """)
    guard try terminal.line("Type yes to approve it, or no to refuse it: ") == "yes" else {
      try expect(client.send(.forAgent(asked.id, .cancel)))
      return terminal.show("Refused.")
    }
    try approve(request)
    terminal.show("Approved. The agent gets the answer, for this one use.")
  }

  /// Waits for the first one. The passphrase may be needed before, to open the vault for the agent too.
  private func requests(_ terminal: ControllingTerminal) throws -> [AgentRequest] {
    let end = Service.clock() + patience
    var isTold = false
    while true {
      let reply = try client.send(.agentRequests)
      if case .failed(let text, _) = reply { throw Failure(text) }
      guard case .agentRequests(let found) = reply else { throw Self.unexpected }
      guard found.isEmpty else { return found }
      guard Service.clock() < end else { throw Denied("No agent has asked for anything") }
      if !isTold { terminal.show("Waiting for the request of an agent. Ctrl-C stops this.") }
      isTold = true
      usleep(300_000)
    }
  }

  private func choose(from requests: [AgentRequest], _ terminal: ControllingTerminal) throws -> AgentRequest {
    guard requests.count > 1 else { return requests[0] }
    terminal.show("\nSeveral requests are waiting:")
    for (index, request) in requests.enumerated() {
      terminal.show("  \(index + 1)  \(ControllingTerminal.safe(request.challenge.text))")
    }
    guard let number = Int(try terminal.line("Type the number of one: ")),
      requests.indices.contains(number - 1)
    else { throw Denied("Cancelled. They are still waiting") }
    return requests[number - 1]
  }

  /// The proof is for exactly the request that was shown. Whatever stops this refuses it.
  private func approve(_ request: AgentRequest) throws {
    var asked = request.challenge
    let id = asked.id, message = try Wire.encode(ClientMessage.request(request.request))
    while true {
      let proof: Proof
      do {
        proof = try whileAllowed(Cancellation(), { (try? client.send(.forAgent(id, .waiting))) == .done }) {
          try approver.prove(
            asked, request: message, seconds: max(1, asked.expires - Service.clock()), cancellation: $0,
            isShown: true)
        }
      } catch {
        // If it is over already, that is the reason.
        try expect(client.send(.forAgent(id, .cancel)))
        throw error
      }
      let reply = try client.send(.forAgent(id, .proof(proof)))
      // After a wrong passphrase.
      guard case .challenge(let again) = reply else { return try expect(reply) }
      asked = again
    }
  }

  private func expect(_ reply: ServiceMessage) throws {
    if case .failed(let text, let denied) = reply { throw denied ? Denied(text) : Failure(text) }
    guard reply == .done else { throw Self.unexpected }
  }

  private static let unexpected = Failure("Unexpected answer from the service")
}
