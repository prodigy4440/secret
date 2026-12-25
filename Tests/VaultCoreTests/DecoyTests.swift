import XCTest

@testable import VaultCore
import VaultTesting

/// Made-up credentials that tell the user about programs looking for some.
final class DecoyTests: ServiceTestCase {
  override var sealing: Bool { true }

  private let sentence = "This is a decoy. A program is looking for credentials. "
  private let open = Limits(mode: .open)
  private let session = Limits(mode: .session, minutes: 15)
  private let make = Program(path: "/opt/bin/make", identity: "identifier \"make\" and anchor apple")
  private let tool = Program(path: "/opt/bin/tool", identity: "cdhash H\"11\"")
  private let computer = PretendComputer()
  private let files = FailingFiles(Disk.system)

  override func setUpWithError() throws {
    try super.setUpWithError()
    computer.terminals = [101: .init(leader: 100, started: "1", device: 7)]
    computer.terminals[100] = computer.terminals[101]
    try restart()
  }

  // MARK: Helpers

  private func restart() throws {
    vault = try Vault(root: root, files: files, cleaning: true, sealing: true)
    for (keys, peer) in [(keys, alice), (bobKeys, bob)] {
      try vault.unlock(
        with: vault.locks(uid: peer.uid).map { try keys.open($0.lock, for: .index) }, uid: peer.uid)
    }
    service = Service(vault: vault, uptime: { self.now }, computer: computer)
  }
  /// Another command.
  private func other(process: Int32? = nil) -> Peer {
    Peer(uid: alice.uid, connection: UUID(), process: process)
  }
  private func decoy(_ name: String, _ limits: Limits? = nil) throws {
    let peer = other()
    XCTAssertEqual(try send(.request(.addDecoy(name: name)), from: peer), .done)
    guard let limits else { return }
    XCTAssertEqual(try allow(.limit(name: name, to: limits), from: peer).reply, .done)
  }
  /// Sends a request and approves it if needed. Every command has its own connection.
  @discardableResult
  private func allow(_ request: ServiceRequest, from peer: Peer? = nil) throws -> (
    prompt: String?, reply: ServiceMessage
  ) {
    let peer = peer ?? other()
    switch try send(.request(request), from: peer) {
    case .challenge(let challenge):
      return (challenge.text, try send(.proof(proof(challenge, request)), from: peer))
    case .unlock(let id, let locks, _):
      return (nil, try send(.unlocked(id: id, keys: locks.map { try keys.open($0) }), from: peer))
    case let reply: return (nil, reply)
    }
  }
  private func prompt(_ request: ServiceRequest) throws -> String {
    // Three refusals in a minute would be too many.
    now += 61
    let peer = other()
    defer { _ = try? send(.cancel, from: peer) }
    return try challenge(request, from: peer).text
  }
  private func alerts(_ peer: Peer? = nil) throws -> [Notice] {
    guard
      case .alerts(let all, dropped: 0, lost: false, unreadable: false) = try send(
        .request(.alerts), from: peer)
    else {
      throw Failure("No alerts")
    }
    return all
  }
  private func clear() throws {
    if try !alerts().isEmpty { XCTAssertEqual(try allow(.clearAlerts).reply, .done) }
  }
  private func listed(_ name: String) throws -> IsolatedEntry {
    guard case .entries(let entries, _, _) = try send(.request(.list(after: ""))),
      let entry = entries.first(where: { $0.name == name })
    else { throw Failure("Not listed") }
    return entry
  }
  private func history() throws -> [String] {
    String(decoding: try vault.history(uid: alice.uid), as: UTF8.self).split(separator: "\n").map {
      // Without the time.
      $0.split(separator: " ").dropFirst().joined(separator: " ")
    }
  }
  /// As another version would.
  private func save(_ alerts: String, to file: URL? = nil) throws {
    let sealed = try XCTUnwrap(vault.sealed(alice.uid))
    let id = String(repeating: "0", count: 32)
    let index = try XCTUnwrap(sealed.locks().first)
    let key = try index.open(with: keys.open(index.lock, for: .index))
    try Record.seal(Data(alerts.utf8), .alerts, id: id, key: key).save(to: file ?? alertsFile)
  }
  private var alertsFile: URL {
    get throws { try XCTUnwrap(vault.sealed(alice.uid)).folder.appendingPathComponent("alerts") }
  }

  // MARK: Adding and listing

  func testOnlyAnApprovalTellsWhichAreDecoys() throws {
    try add("app/real")
    try decoy("app/b")
    try decoy("app/a")
    XCTAssertEqual(try prompt(.decoys), "show which credentials are decoys")
    XCTAssertEqual(try allow(.decoys).reply, .names(["app/a", "app/b"]))
    XCTAssertEqual(try alerts(), [], "Neither adding nor listing is a request for one")
    XCTAssertEqual(try allow(.delete(name: "app/a")).reply, .done)
    XCTAssertEqual(try allow(.decoys).reply, .names(["app/b"]))
    // Asked even if there are none.
    guard case .challenge = try send(.request(.decoys), from: bob) else { return XCTFail("Not asked") }
    let text = try history().joined(separator: "\n")
    XCTAssertFalse(text.contains("decoy") || text.contains("alert"), text)
  }

  func testDecoysNeedTheEncryptedVault() throws {
    let plain = try Vault(root: root.appendingPathComponent("plain"))
    try plain.enroll(keys.record, uid: alice.uid)
    service = Service(vault: plain, uptime: { self.now }, computer: computer)
    for request: ServiceRequest in [.addDecoy(name: "app/a"), .decoys, .clearAlerts] {
      assertFailed(try send(.request(request)), "encrypted vault")
    }
    XCTAssertEqual(try alerts(), [])
  }

  func testValuesLookUsual() throws {
    for (name, shape) in [
      ("aws/access-key-id", #"^AKIA[A-Z2-7]{16}$"#), ("aws/prod/root-key", #"^[A-Za-z0-9+/]{40}$"#),
      ("github/token", #"^[0-9a-f]{40}$"#), ("stripe/key", #"^sk_test_[A-Za-z0-9]{24}$"#),
      ("prod/stripe", #"^sk_live_[A-Za-z0-9]{24}$"#),
      ("slack/bot", #"^xoxb-[0-9]{12}-[0-9]{13}-[A-Za-z0-9]{24}$"#),
      ("openai", #"^sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}$"#),
      ("google/maps", #"^AIza[A-Za-z0-9_-]{35}$"#),
      ("app/database-url", #"^postgres://app:[A-Za-z0-9]{24}@db\.internal:5432/app$"#),
      // As `secret generate` makes them.
      ("app/key", #"^[A-Za-z0-9_-]{32}$"#),
    ] {
      let value = Decoy.value(for: name)
      XCTAssertNotNil(value.range(of: shape, options: .regularExpression), name)
      XCTAssertNotEqual(value, Decoy.value(for: name), name)
    }
  }

  // MARK: Looking like the others

  /// Does the same with a decoy and with another credential, and compares everything but the prompts.
  func testNothingElseTellsThemApart() throws {
    let names = ["app/one", "app/two"]
    try add("web/taken")
    func twin(_ make: (String) -> ServiceRequest, approving: Bool = true, line: UInt = #line) throws {
      now += 61
      var seen: [String] = []
      for name in names {
        let peer = other(process: 101)
        let request = make(name)
        var reply = try send(.request(request), from: peer)
        switch reply {
        case .challenge(let challenge) where approving:
          seen.append("asked \(challenge.locks.count) \(challenge.takesPassphrase) \(challenge.expires)")
          reply = try send(.proof(proof(challenge, request)), from: peer)
        case .unlock(let id, let locks, _) where approving:
          seen.append("not asked \(locks.count)")
          reply = try send(.unlocked(id: id, keys: locks.map { try keys.open($0) }), from: peer)
        case .challenge, .unlock:
          seen.append("asked")
          reply = try send(.cancel, from: peer)
        default: break
        }
        if case .values(let values) = reply { reply = .values(values.map { _ in "value" }) }
        seen.append("\(reply)".replacingOccurrences(of: name, with: "NAME"))
      }
      XCTAssertEqual(seen.prefix(seen.count / 2), seen.suffix(seen.count / 2), line: line)
    }
    func looksAlike(line: UInt = #line) throws {
      let parts = try names.map { name -> [String] in
        let entry = try listed(name)
        return [
          entry.description, entry.rule, "\(entry.kind)", "\(entry.mode!)", "\(entry.minutes ?? 0)",
          entry.expires ?? "", entry.use ?? "", entry.username ?? "", "\(entry.used == nil)",
          "\(entry.since == nil)", "\(entry.programs ?? [])",
        ]
      }
      XCTAssertEqual(parts[0], parts[1], line: line)
      XCTAssertEqual(try notices(names[0]), try notices(names[1]), line: line)
      let lines = try history()
      let own = names.map { name in
        lines.filter { $0.contains(" \(name)") }.map { $0.replacingOccurrences(of: name, with: "NAME") }
      }
      XCTAssertEqual(own[0], own[1], line: line)
      XCTAssertFalse(own[0].isEmpty, line: line)
    }
    // Whoever adds one with a mode does what everybody else does too.
    try twin {
      $0 == "app/two" ? .addDecoy(name: $0) : .add(name: $0, value: "v", description: "", rule: "touch")
    }
    try looksAlike()
    let purposes: [ServiceRequest.Purpose] = [.show, .copy, .output, .run(program: "make"), .move]
    for limits in [Limits.strictest, session, open] {
      try twin { .limit(name: $0, to: limits) }
      for purpose in purposes {
        try twin { .read(names: [$0], purpose: purpose) }
      }
      try twin({ .read(names: [$0], purpose: .show) }, approving: false)
      try looksAlike()
      try twin({ .code(name: $0, purpose: .show) })
      try twin { .broker(name: $0) }
      try twin { .compare(name: $0, value: "wrong") }
      try twin { .describe(name: $0, text: "note") }
      try twin { .setUsername(name: $0, username: "me") }
      try twin { .setUsername(name: $0, username: "") }
      try twin { .setSites(name: $0, sites: nil) }
      try twin { .expire(name: $0, date: "2030-01-01") }
      try twin { .expire(name: $0, date: "tomorrow") }
      try twin { .rotate(name: $0, value: "two") }
      try twin { .rename(name: $0, to: "web/taken") }
      try twin { .finishMove(name: $0) }
      try twin { .exportValue(name: $0, key: Data()) }
      try twin { .reopen(name: $0) }
      try twin { .add(name: $0, value: "v", description: "", rule: "touch") }
      try twin { .addDecoy(name: $0) }
      try twin { .limit(name: $0, to: Limits(mode: .session, minutes: 1)) }
      try looksAlike()
    }
    // The first program is a limit, and others need an approval. Whoever may not use it is told the same.
    for program in [make, tool, make] {
      try twin { .allowPrograms(name: $0, programs: [program], only: false) }
      for identity in [make.identity, tool.identity, "other", nil] {
        try twin { .read(names: [$0], purpose: .run(program: "make", identity: identity)) }
        try twin({ .read(names: [$0], purpose: .run(program: "make", identity: identity)) }, approving: false)
      }
      for purpose in [ServiceRequest.Purpose.show, .copy, .output, .move] {
        try twin { .read(names: [$0], purpose: purpose) }
      }
      try twin { .limit(name: $0, to: self.open) }
      try twin { .limit(name: $0, to: .strictest) }
      try twin { .rotate(name: $0, value: "three") }
      try twin { .broker(name: $0) }
      try twin { .compare(name: $0, value: "three") }
      try twin { .moveIn(names: [$0], limits: [self.open]) }
      try looksAlike()
    }
    // Several at once, one of them new, a replaced list, and then fewer, which needs no approval.
    let three = [make, tool, Program(path: "/opt/bin/other", identity: "cdhash H\"22\"")]
    let lists: [([Program], Bool)] = [
      (three, false), ([three[2]], false), (three, true), (Array(three.prefix(2)), true), ([make], true),
      ([tool, three[2]], true), (three, false), ([], false), ([], true),
      ([make, Program(path: "relative", identity: "x")], false),
      ([make, Program(path: "relative", identity: "x")], true),
      ((0..<21).map { Program(path: "/bin/\($0)", identity: "\($0)") }, true),
    ]
    for (programs, only) in lists {
      try twin({ .allowPrograms(name: $0, programs: programs, only: only) }, approving: false)
      try looksAlike()
      try twin { .allowPrograms(name: $0, programs: programs, only: only) }
      for identity in three.map(\.identity) {
        try twin { .read(names: [$0], purpose: .run(program: "make", identity: identity)) }
      }
      try looksAlike()
    }
    try twin { .allowPrograms(name: $0, programs: nil, only: true) }
    XCTAssertEqual(try listed("app/one").programs, [three[1], three[2], make], "Not all were refused")
    try twin { .allowPrograms(name: $0, programs: [Program(path: "x", identity: "")], only: false) }
    try twin { .allowPrograms(name: $0, programs: nil, only: false) }
    try twin { .allowPrograms(name: $0, programs: nil, only: false) }
    try looksAlike()
    // A real one can be made broker-only, so a decoy can too.
    try twin { .protect(name: $0, rule: "https://a.example/me") }
    try twin { .read(names: [$0], purpose: .show) }
    try twin { .protect(name: $0, rule: "touch") }
    try twin({ .broker(name: $0) }, approving: false)
    try looksAlike()
    XCTAssertEqual(try allow(.decoys).reply, .names(["app/two"]), "It is still a decoy")
    try twin { .delete(name: $0) }
    try twin { .read(names: [$0], purpose: .show) }
  }
  private func notices(_ name: String) throws -> [String] {
    guard case .notices(let all) = try send(.request(.notices)) else { throw Failure("No notices") }
    return all.filter { $0.name == name }.map { "\($0.count) \($0.use) \($0.program ?? "")" }
  }

  func testAFullDiskFailsTheSameWay() throws {
    try add("app/one")
    try decoy("app/two")
    let requests: [(String) -> ServiceRequest] = [
      { .read(names: [$0], purpose: .show) }, { .read(names: [$0], purpose: .run(program: "make")) },
      { .expire(name: $0, date: "tomorrow") }, { .expire(name: $0, date: "2030-01-01") },
      { .code(name: $0, purpose: .show) }, { .limit(name: $0, to: .strictest) },
      { .limit(name: $0, to: Limits(mode: .session, minutes: 1000)) }, { .rename(name: $0, to: "app/three") },
      { .rename(name: $0, to: $0) }, { .rename(name: $0, to: "../x") }, { .delete(name: $0) },
      { .compare(name: $0, value: "x") }, { .describe(name: $0, text: "x") },
      { .rotate(name: $0, value: "") },
      { .setUsername(name: $0, username: "me") }, { .protect(name: $0, rule: "x") }, { .broker(name: $0) },
      { .finishMove(name: $0) }, { .reopen(name: $0) }, { .exportValue(name: $0, key: Data()) },
      { .verify(name: $0, value: "x", key: Data()) }, { .moveIn(names: [$0], limits: [.strictest]) },
      // These come last, because the first one stays.
      { .allowPrograms(name: $0, programs: [self.make], only: false) },
      { .allowPrograms(name: $0, programs: nil, only: false) },
      { .allowPrograms(name: $0, programs: [Program(path: "x", identity: "")], only: false) },
      { .allowPrograms(name: $0, programs: [self.make, self.tool], only: false) },
      { .allowPrograms(name: $0, programs: [self.make, self.tool], only: true) },
      { .allowPrograms(name: $0, programs: [self.make], only: true) },
      { .allowPrograms(name: $0, programs: [self.make, Program(path: "x", identity: "y")], only: true) },
      { .read(names: [$0], purpose: .run(program: "make", identity: self.make.identity)) },
      { .read(names: [$0], purpose: .run(program: "make")) }, { .read(names: [$0], purpose: .show) },
    ]
    for (index, request) in requests.enumerated() {
      // Before and after there is anything about alerts, with every number of changes that still work.
      for left in 0..<6 {
        if left < 2 { try? Disk.remove(alertsFile) }
        var seen: [String] = []
        for name in ["app/one", "app/two"] {
          now += 61
          files.left = left
          let peer = other()
          let reply = try send(.request(request(name)), from: peer)
          let rest = files.left
          files.left = nil
          _ = try? send(.cancel, from: peer)
          let text: String
          switch reply {
          case .challenge, .unlock: text = "asked"
          default: text = "\(reply)".replacingOccurrences(of: name, with: "NAME")
          }
          if left == 0 { assertFailed(reply, "could not finish") }
          seen.append("\(text) \(rest ?? -1)")
        }
        XCTAssertEqual(seen[0], seen[1], "request \(index), \(left) changes")
      }
    }
    // What needs no file of the vault still answers.
    files.left = 0
    guard case .entries = try send(.request(.list(after: ""))) else { return XCTFail("Not listed") }
    files.left = nil
  }

  func testAlertsThatCannotBeReadBlockNothing() throws {
    try add("app/one")
    try decoy("app/two")
    try decoy("app/b", open)
    try allow(read("app/two"))
    files.unreadable = ["alerts"]
    for name in ["app/one", "app/two", "app/b"] {
      guard case .values = try allow(read(name)).reply else { return XCTFail("Not released") }
    }
    let text = "ALERT: the alerts about decoys cannot be read now"
    XCTAssertTrue(try prompt(read("app/one")).hasSuffix(". " + text))
    XCTAssertTrue(try prompt(.setDefault(open)).contains("ALERT: a program asked for 2 decoys"))
    let peer = other()
    let backup = ServiceRequest.export(login: 0, production: false, path: fullPath("/tmp/x"))
    let asked = try allow(backup, from: peer)
    XCTAssertEqual(asked.reply, .done)
    XCTAssertTrue(try XCTUnwrap(asked.prompt).contains("2 of them are decoys"))
    guard case .alerts(let new, dropped: 0, lost: false, unreadable: true) = try send(.request(.alerts))
    else {
      return XCTFail("Hidden")
    }
    XCTAssertEqual(new.map(\.name), ["app/b", "app/two"])
    XCTAssertEqual(new.map(\.count), [1, 1])
    // Everything counts once it can be read again.
    files.unreadable = []
    XCTAssertEqual(try alerts().map(\.count), [1, 2])
    try allow(read("app/two"))
    XCTAssertEqual(try alerts().map(\.count), [1, 3])
    try clear()
    XCTAssertEqual(try alerts(), [])
  }

  // MARK: The files

  private func sizes() throws -> [Int64?] {
    try [alertsFile, moreFile].map { Disk.system.state($0)?.size }
  }
  private var moreFile: URL {
    get throws { try alertsFile.deletingLastPathComponent().appendingPathComponent("alerts.more") }
  }
  /// The longest that anything can be.
  private func flood(_ numbers: Range<Int>) throws {
    let made = numbers.map { number in
      (
        id: String(format: "%032x", number),
        name: String(format: "%03d", number) + String(repeating: "n", count: 77)
      )
    }
    for decoy in made {
      try vault.alert(
        about: [decoy], use: "clear-notices", program: String(repeating: "p", count: 64), uid: alice.uid)
    }
  }

  /// Near a full disk, any difference in size would tell which ones are decoys.
  func testTheAlertsAlwaysTakeTheSameSpace() throws {
    try add("app/one")
    try decoy("app/two")
    let names = ["b", "c"].map { $0 + String(repeating: "x", count: 79) }
    try add(names[0])
    try decoy(names[1])
    for unreadable in [[], ["alerts"]] as [Set<String>] {
      files.unreadable = unreadable
      let written = unreadable.isEmpty ? 0 : 1
      var seen: Set<Int64?> = []
      for step in 0..<6 {
        for name in ["app/one", "app/two"] + names {
          now += 61
          let peer = other()
          _ = try send(.request(read(name)), from: peer)
          _ = try? send(.cancel, from: peer)
          seen.insert(try sizes()[written])
          XCTAssertEqual(try sizes()[1] == nil, unreadable.isEmpty)
        }
        // One more, many, as many as are kept, and more than that.
        let flooded = [0, 1, 40, 97, 98, 130]
        if step > 0 { try flood(flooded[step - 1]..<flooded[step]) }
        seen.insert(try sizes()[written])
      }
      XCTAssertEqual(seen.count, 1, "\(seen)")
      XCTAssertNotEqual(seen, [nil])
    }
  }

  #if canImport(VaultMac) || canImport(VaultLinux)
    /// The first failure is without space for the file, the second without space for its name.
    func testEveryFailureToWriteSaysTheSame() throws {
      let folder = root.appendingPathComponent("folder")
      try Disk.system.makeFolder(folder)
      let missing = folder.appendingPathComponent("no/file")
      for file in [folder, missing] {
        XCTAssertThrowsError(try Disk.system.write(Data(), to: file, replacing: true) { _ in }) {
          XCTAssertEqual("\($0)", "Cannot write a service file")
        }
      }
    }
  #endif

  func testTheOldestAlertsAreOnlyCounted() throws {
    try decoy("app/a", open)
    for _ in 0..<3 { try allow(read("app/a")) }
    now += 1
    Thread.sleep(forTimeInterval: 0.002)
    try flood(0..<104)
    guard case .alerts(let all, let dropped, lost: false, unreadable: false) = try send(.request(.alerts))
    else { return XCTFail("No alerts") }
    XCTAssertEqual(all.count, 100)
    XCTAssertEqual(dropped, 7, "Three requests for the first one, and four others")
    XCTAssertFalse(all.contains { $0.name == "app/a" })
    try add("app/real")
    XCTAssertTrue(
      try prompt(read("app/real")).contains("ALERT: a program asked for at least 100 decoys. Run"))
    try restart()
    // One that is dropped while the user is asked still counts.
    let peer = other()
    let challenge = try challenge(.clearAlerts, from: peer)
    XCTAssertEqual(challenge.text, "clear the alerts about 107 requests for decoys")
    try flood(200..<201)
    XCTAssertEqual(try send(.proof(proof(challenge, .clearAlerts)), from: peer), .done)
    guard case .alerts(let new, 1, lost: false, unreadable: false) = try send(.request(.alerts)) else {
      return XCTFail("Forgotten")
    }
    XCTAssertEqual(new.count, 1)
    XCTAssertEqual(try prompt(.clearAlerts), "clear the alerts about 2 requests for decoys")
    try allow(.clearAlerts)
    XCTAssertEqual(try alerts(), [])
  }

  func testTheSecondFileIsNotDeletedUnread() throws {
    try decoy("app/a", open)
    try allow(read("app/a"))
    files.unreadable = ["alerts"]
    try allow(read("app/a"))
    // Now it is the other way round.
    files.unreadable = ["alerts.more"]
    let waiting = try Disk.read(moreFile)
    try allow(read("app/a"))
    guard case .alerts(let new, dropped: 0, lost: false, unreadable: true) = try send(.request(.alerts))
    else { return XCTFail("Hidden") }
    XCTAssertEqual(new.map(\.count), [2])
    XCTAssertEqual(try Disk.read(moreFile), waiting)
    files.unreadable = []
    XCTAssertEqual(try alerts().map(\.count), [3])
    try allow(read("app/a"))
    XCTAssertEqual(try alerts().map(\.count), [4])
    XCTAssertNil(try sizes()[1])
    // One of a later version stays, a damaged one does not.
    try save(#"{"alerts":[],"new":1}"#, to: moreFile)
    Disk.setMode(try moreFile, 0o600)
    let later = try Disk.read(moreFile)
    try allow(read("app/a"))
    XCTAssertEqual(try Disk.read(moreFile), later)
    try Data("junk".utf8).save(to: moreFile)
    try allow(read("app/a"))
    XCTAssertNil(try sizes()[1])
    guard case .alerts(let all, dropped: 0, lost: true, unreadable: false) = try send(.request(.alerts))
    else { return XCTFail("Forgotten") }
    XCTAssertEqual(all.map(\.count), [6])
  }

  func testNothingIsReleasedIfNoFileOfAlertsCanBeRead() throws {
    try add("app/one")
    try decoy("app/two", open)
    try allow(read("app/two"))
    files.unreadable = ["alerts"]
    try allow(read("app/two"))
    files.unreadable = ["alerts", "alerts.more"]
    for name in ["app/one", "app/two"] {
      assertFailed(try send(.request(read(name))), "Run secret decoy clear")
    }
    let kept = try [alertsFile, moreFile].map(Disk.read)
    XCTAssertEqual(try allow(.clearAlerts).reply, .done)
    XCTAssertEqual(try aside().count, 2)
    XCTAssertEqual(Set(try aside().map(Disk.read)), Set(kept))
    files.unreadable = []
    XCTAssertEqual(try alerts(), [])
    guard case .values = try allow(read("app/one")).reply else { return XCTFail("Not released") }
  }
  private func aside() throws -> [URL] {
    let folder = try alertsFile.deletingLastPathComponent().appendingPathComponent("damaged")
    guard Disk.system.state(folder) != nil else { return [] }
    return try Disk.system.list(folder).filter { $0.hasPrefix("alerts-") }.map(folder.appendingPathComponent)
  }

  /// Or the user would see it for ever.
  func testAnUnreadableFileCanBeCleared() throws {
    try decoy("app/a", open)
    try allow(read("app/a"))
    files.unreadable = ["alerts"]
    let text = "clear the alerts about decoys, also those that cannot be read now"
    XCTAssertEqual(try prompt(.clearAlerts), text)
    XCTAssertEqual(try aside(), [], "Refused")
    // If it can be read by then, the user has not seen what it says.
    var peer = other()
    var challenge = try challenge(.clearAlerts, from: peer)
    files.unreadable = []
    XCTAssertEqual(try send(.proof(proof(challenge, .clearAlerts)), from: peer), .done)
    XCTAssertEqual(try alerts().map(\.count), [1])
    XCTAssertEqual(try aside(), [])

    files.unreadable = ["alerts"]
    let broken = try Disk.read(alertsFile)
    try allow(read("app/a"))
    peer = other()
    challenge = try self.challenge(.clearAlerts, from: peer)
    XCTAssertEqual(
      challenge.text, "clear the alerts about 1 request for decoys, also those that cannot be read now")
    XCTAssertEqual(try send(.proof(proof(challenge, .clearAlerts)), from: peer), .done)
    XCTAssertEqual(try aside().map(Disk.read), [broken])
    // Only the old file was unreadable, not every one with this name.
    files.unreadable = []
    XCTAssertEqual(try alerts(), [])
    XCTAssertFalse(try prompt(.setDefault(open)).contains("ALERT"))
    try allow(read("app/a"))
    XCTAssertEqual(try alerts().map(\.count), [1])
    try restart()
    XCTAssertEqual(try alerts().map(\.count), [1])
    // One of a later version is kept there too.
    try save(#"{"alerts":[],"new":1}"#)
    XCTAssertEqual(try allow(.clearAlerts).reply, .done)
    XCTAssertEqual(try aside().count, 2)
    XCTAssertEqual(try alerts(), [])
  }

  func testABackupIsOneAlertUntilItIsApproved() throws {
    let backup = ServiceRequest.export(login: 0, production: false, path: fullPath("/tmp/x"))
    try add("app/one")
    _ = try prompt(backup)
    XCTAssertEqual(try alerts(), [], "Without a decoy there is nothing to tell")
    try decoy("app/a", open)
    try decoy("app/b")
    try allow(read("app/a"))
    let real = try alerts()
    // Whoever approves one has asked for it.
    let peer = other()
    let challenge = try challenge(backup, from: peer)
    XCTAssertEqual(try alerts().map(\.name), ["", "app/a"], "Saved before the answer")
    XCTAssertTrue(
      challenge.text.hasSuffix("ALERT: a program asked for a decoy. Run secret list in a terminal"))
    XCTAssertEqual(try send(.proof(proof(challenge, backup)), from: peer), .done)
    XCTAssertEqual(try alerts(), real)
    try clear()
    // A refused or abandoned one stays, also after another one that was approved.
    XCTAssertFalse(try prompt(backup).contains("ALERT"))
    _ = try send(.request(backup), from: other())
    let left = try alerts()
    XCTAssertEqual(left.map(\.count), [2])
    XCTAssertEqual(left.map(\.use), ["backup"])
    XCTAssertTrue(
      try prompt(read("app/one")).hasSuffix("ALERT: a backup was requested. Run secret list in a terminal"))
    XCTAssertTrue(try XCTUnwrap(allow(backup).prompt).contains("ALERT: a backup was requested"))
    XCTAssertEqual(try alerts(), left)
    // One that comes while another one is being approved is not forgotten.
    let first = try self.challenge(backup, from: peer)
    _ = try send(.request(backup), from: other())
    XCTAssertEqual(try send(.proof(proof(first, backup)), from: peer), .done)
    XCTAssertEqual(try alerts().map(\.count), [3])
    XCTAssertEqual(
      try prompt(.clearAlerts), "clear the alerts about 3 requests for decoys or backups")
    // Nor is one that came after the others were cleared.
    let second = try self.challenge(backup, from: peer)
    try clear()
    _ = try send(.request(backup), from: other())
    XCTAssertEqual(try send(.proof(proof(second, backup)), from: peer), .done)
    XCTAssertEqual(try alerts().map(\.count), [1])
  }

  func testTheHistoryDoesNotTellThatDecoysWereListed() throws {
    try allow(.check)
    try allow(.decoys)
    let lines = try history()
    XCTAssertEqual(lines.count, 4)
    XCTAssertEqual(lines.prefix(2), lines.suffix(2))
  }

  /// Names that fit without the sentence must not be refused with it.
  func testLongNamesAreNotRefused() throws {
    let name = String(repeating: "a", count: Service.maximumName)
    let new = String(repeating: "b", count: Service.maximumName)
    try decoy(name)
    XCTAssertTrue(try prompt(.rename(name: name, to: new)).hasPrefix(sentence + "rename aaa"))
    XCTAssertEqual(try allow(.rename(name: name, to: new)).reply, .done)
    XCTAssertEqual(try alerts().map(\.name), [new])
  }

  func testGoingBackNamesThemOnlyAfterAnApproval() throws {
    try add("app/one")
    try decoy("app/two")
    guard case .downgrade(let plan) = try send(.request(.downgradePlan)) else { return XCTFail("No plan") }
    XCTAssertEqual(plan.left, [])
    try vault.prepareDowngrade(uid: alice.uid)
    try? Disk.remove(root.appendingPathComponent("users/501/entries/" + PlainVault.canary))
    let old = try PlainVault(root: root, files: Disk.system, cleaning: true)
    XCTAssertEqual(try old.all(uid: alice.uid).entries.map(\.name), ["app/one"])
  }

  // MARK: Alerts

  func testEveryRequestIsReportedBeforeItsAnswer() throws {
    let rule = AccessRule(
      id: UUID(), agent: .codex, workspace: Samples().project, name: "app/a", url: nil, minutes: 0,
      kind: .metadata, created: Date(), expires: Date().addingTimeInterval(3600))
    for (request, use) in [
      (.read(names: ["app/a"], purpose: .show), "show"), (.read(names: ["app/a"], purpose: .copy), "copy"),
      (.read(names: ["app/a"], purpose: .output), "output"),
      (.read(names: ["app/a"], purpose: .move), "move"),
      (.read(names: ["app/a"], purpose: .run(program: "make")), "run"), (.broker(name: "app/a"), "broker"),
      (.code(name: "app/a", purpose: .show), "code"), (.compare(name: "app/a", value: "x"), "compare"),
      (.delete(name: "app/a"), "delete"), (.rename(name: "app/a", to: "app/b"), "rename"),
      (.describe(name: "app/a", text: "x"), "describe"), (.rotate(name: "app/a", value: "x"), "rotate"),
      (.setUsername(name: "app/a", username: "x"), "username"),
      (.setSites(name: "app/a", sites: nil), "addresses"),
      (.protect(name: "app/a", rule: "touch"), "protect"),
      (.moveIn(names: ["app/a", "app/new"], limits: [open, open]), "move-in"),
      (.allowPrograms(name: "app/a", programs: nil, only: false), "program"),
      (.allowPrograms(name: "app/a", programs: [make], only: false), "program"),
      (.allowPrograms(name: "app/a", programs: [make, tool], only: false), "programs"),
      (.allowPrograms(name: "app/a", programs: [make], only: true), "programs"),
      (.limit(name: "app/a", to: .strictest), "mode"), (.expire(name: "app/a", date: ""), "expires"),
      (.allow(rule), "allow"), (.finishMove(name: "app/a"), "moved"), (.reopen(name: "app/a"), "verify"),
      (.verify(name: "app/a", value: "x", key: Data()), "verify"),
      (.exportValue(name: "app/a", key: Data()), "backup"),
      (.export(login: 0, production: false, path: fullPath("/tmp/x")), "backup"),
    ] as [(ServiceRequest, String)] {
      try? Disk.remove(root)
      try setUpWithError()
      try add("app/real")
      try decoy("app/a")
      // Nobody has answered anything yet, and the program stops right here.
      _ = try send(.request(request), from: other())
      try restart()
      let alert = try XCTUnwrap(alerts().first, use)
      XCTAssertEqual(
        [alert.name, alert.use, "\(alert.count)"], [request.isExport ? "" : "app/a", use, "1"])
      XCTAssertEqual(alert.program, use == "run" ? "make" : nil)
      XCTAssertLessThan(abs(alert.last - StoredEntry.Details.now()), 60_000)
      XCTAssertEqual(try alerts().count, 1)
    }
  }

  func testNothingIsReleasedIfTheAlertCannotBeSaved() throws {
    try add("app/real")
    try decoy("app/a", open)
    let before = try history()
    files.closed = "vault"
    for request in [read("app/a"), read("app/real", "app/a"), .delete(name: "app/a")] {
      assertFailed(try send(.request(request), from: other()))
    }
    XCTAssertEqual(try history(), before, "Refused before anything else")
    // Others neither, because a difference would tell which ones are decoys.
    assertFailed(try send(.request(read("app/real")), from: other()))
    files.closed = nil
    guard case .values = try allow(read("app/a")).reply else { return XCTFail("Not released") }
  }

  func testOneLineForEachDecoyWithItsCount() throws {
    try decoy("app/a", open)
    try decoy("app/b")
    for _ in 0..<3 { try allow(read("app/a")) }
    try allow(.read(names: ["app/a", "app/b"], purpose: .run(program: "make")))
    let all = try alerts()
    XCTAssertEqual(all.map(\.name), ["app/a", "app/b"])
    XCTAssertEqual(all.map(\.count), [4, 1])
    XCTAssertEqual(all.map(\.use), ["run", "run"])
    XCTAssertLessThanOrEqual(try XCTUnwrap(all.first).first, all[0].last)
    XCTAssertEqual(try alerts(bob), [])
    // What is not the name of a program is not shown to the user.
    _ = try send(.request(.read(names: ["app/a"], purpose: .run(program: "a\u{1B}[2J"))), from: other())
    XCTAssertEqual(try alerts()[0].count, 5)
    XCTAssertNil(try alerts()[0].program)
  }

  func testACommandWithSeveralRequestsCountsOnce() throws {
    try decoy("app/a")
    let peer = other()
    XCTAssertEqual(
      try allow(.export(login: 0, production: false, path: fullPath("/tmp/x")), from: peer).reply, .done)
    guard case .lock(let lock, _) = try send(.request(.reopen(name: "app/a")), from: peer),
      case .decoy = try send(.request(.exportValue(name: "app/a", key: keys.open(lock))), from: peer)
    else { return XCTFail("Not exported") }
    XCTAssertEqual(try alerts(), [])
    try allow(.read(names: ["app/a"], purpose: .move), from: peer)
    XCTAssertEqual(try send(.request(.finishMove(name: "app/a")), from: peer), .done)
    XCTAssertEqual(try alerts().map(\.count), [1], "Also after it is gone")
  }

  /// Everything that a restore needs, but only after the approval.
  func testABackupKeepsDecoys() throws {
    try add("app/real", "value-real")
    XCTAssertEqual(try restore("app/a", "value-a"), .done)
    XCTAssertEqual(try restore("app/b", "value-b", rule: "https://a.example/me"), .done)
    let peer = other()
    func value(_ name: String) throws -> ServiceMessage {
      let reply = try send(.request(.reopen(name: name)), from: peer)
      guard case .lock(let lock, _) = reply else { return reply }
      return try send(.request(.exportValue(name: name, key: keys.open(lock))), from: peer)
    }
    let refused = try ["app/real", "app/a"].map { try value($0) }
    assertDenied(refused[0], "approval")
    XCTAssertEqual(refused[0], refused[1])
    XCTAssertEqual(
      try allow(.export(login: 0, production: false, path: fullPath("/tmp/x")), from: peer).reply, .done)
    XCTAssertEqual(try value("app/real"), .values(["value-real"]))
    XCTAssertEqual(try value("app/a"), .decoy("value-a"))
    XCTAssertEqual(try value("app/b"), .decoy("value-b"))
  }

  /// Every value gives time for the next one.
  func testASlowOrAbandonedBackupIsNoAlert() throws {
    let backup = ServiceRequest.export(login: 0, production: false, path: fullPath("/tmp/x"))
    let names = (0..<6).map { "app/\($0)" }
    for (index, name) in names.enumerated() {
      XCTAssertEqual(try restore(name, "value", isDecoy: index % 2 == 0 ? true : nil), .done)
    }
    func value(_ name: String, from peer: Peer) throws -> ServiceMessage {
      let reply = try send(.request(.reopen(name: name)), from: peer)
      guard case .lock(let lock, _) = reply else { return reply }
      return try send(.request(.exportValue(name: name, key: keys.open(lock))), from: peer)
    }
    let slow = other()
    XCTAssertEqual(try allow(backup, from: slow).reply, .done)
    now += 290
    for (index, name) in names.enumerated() {
      XCTAssertEqual(try value(name, from: slow), index % 2 == 0 ? .decoy("value") : .values(["value"]))
      now += 50
    }
    XCTAssertEqual(try alerts(), [])
    // Halfway, the program stops or waits too long.
    for isGone in [true, false] {
      let peer = other()
      XCTAssertEqual(try allow(backup, from: peer).reply, .done)
      XCTAssertEqual(try value(names[0], from: peer), .decoy("value"))
      XCTAssertEqual(try value(names[1], from: peer), .values(["value"]))
      if isGone { service.disconnected(peer) } else { now += 301 }
      XCTAssertEqual(try alerts(), [], "The user approved it")
      // The rest is not part of it any more, and a decoy is refused like any other.
      let rest = try names[2...3].map { try value($0, from: peer) }
      assertDenied(rest[0], "approval")
      XCTAssertEqual(rest[0], rest[1])
      XCTAssertEqual(try alerts().map(\.name), [names[2]])
      try clear()
    }
    // One that nobody approved stays, also after an approved one that stopped halfway.
    service.disconnected(try asking(backup))
    let peer = other()
    XCTAssertEqual(try allow(backup, from: peer).reply, .done)
    XCTAssertEqual(try value(names[0], from: peer), .decoy("value"))
    service.disconnected(peer)
    XCTAssertEqual(try alerts().map(\.name), [""])
    XCTAssertEqual(try alerts().map(\.count), [1])
  }
  /// Whatever ends a backup that the user approved, it is no alert, and its rest is refused.
  func testABackupThatEndsEarlyIsNoAlert() throws {
    let backup = ServiceRequest.export(login: 0, production: false, path: fullPath("/tmp/x"))
    let names = (0..<44).map { "app/\($0)" }
    for (index, name) in names.enumerated() {
      XCTAssertEqual(try restore(name, "value", isDecoy: index % 2 == 0 ? true : nil), .done)
    }
    func value(_ name: String, from peer: Peer) throws -> ServiceMessage {
      let reply = try send(.request(.reopen(name: name)), from: peer)
      guard case .lock(let lock, _) = reply else { return reply }
      return try send(.request(.exportValue(name: name, key: keys.open(lock))), from: peer)
    }
    // Never longer than 30 minutes, however slowly the values are read.
    let slow = other()
    XCTAssertEqual(try allow(backup, from: slow).reply, .done)
    now += 250
    // One after 250 seconds, and then one every 50 seconds.
    for (index, name) in names[..<31].enumerated() {
      XCTAssertEqual(try value(name, from: slow), index % 2 == 0 ? .decoy("value") : .values(["value"]))
      now += 50
    }
    // The next one is real. The decoy after it is refused in the same words.
    XCTAssertEqual(try alerts(), [])
    let refused = try names[31...32].map { try value($0, from: slow) }
    assertDenied(refused[0], "approval")
    XCTAssertEqual(refused[0], refused[1])
    XCTAssertEqual(try alerts().map(\.name), [names[32]])
    try clear()

    // `secret lock` ends one halfway, and one that still waits for the user.
    let peer = other()
    XCTAssertEqual(try allow(backup, from: peer).reply, .done)
    XCTAssertEqual(try value(names[0], from: peer), .decoy("value"))
    let waiting = other()
    let asked = try challenge(backup, from: waiting)
    XCTAssertEqual(try send(.request(.lock), from: other()), .done)
    XCTAssertEqual(try alerts().map(\.count), [1], "Only the one that nobody approved")
    let rest = try names[1...2].map { try value($0, from: peer) }
    assertDenied(rest[0], "approval")
    XCTAssertEqual(rest[0], rest[1])
    let late = try send(.proof(proof(asked, backup)), from: waiting)
    XCTAssertEqual(try alerts().contains { $0.name.isEmpty }, late != .done)
  }

  /// A caller chooses this text, and one visible character can have several parts.
  func testNothingInAnAlertCanEndItsQuotes() throws {
    try decoy("app/a", open)
    for name in ["\"\u{301} x", "\"", "a\u{301}", "sh\u{301}", "/\u{301}x", "sh\n", "e\u{308}\""] {
      _ = try send(.request(.read(names: ["app/a"], purpose: .run(program: name))), from: other())
      let program = Program(path: "/bin/" + name, identity: "x")
      for only in [false, true] {
        _ = try send(
          .request(.allowPrograms(name: "app/a", programs: [program], only: only)), from: other())
      }
      for alert in try alerts() {
        XCTAssertNil(alert.program, name)
        XCTAssertTrue(["run", "program", "programs"].contains(alert.use), alert.use)
      }
      try allow(.allowPrograms(name: "app/a", programs: nil, only: false))
    }
  }

  /// A program that asks, and does not wait for the user.
  private func asking(_ request: ServiceRequest) throws -> Peer {
    let peer = other()
    _ = try challenge(request, from: peer)
    return peer
  }

  private func restore(
    _ name: String, _ value: String, rule: String = "touch", limits: Limits? = nil, expires: String? = nil,
    username: String? = nil, from peer: Peer? = nil, isDecoy: Bool? = true
  ) throws -> ServiceMessage {
    try send(
      .request(
        .add(
          name: name, value: value, description: "note", rule: rule, username: username, limits: limits,
          expires: expires, isDecoy: isDecoy)), from: peer ?? other())
  }

  func testARestoredDecoyIsStillOne() throws {
    let limits = Limits(mode: .open, programs: [make])
    try allow(.setDefault(open))
    for (name, isDecoy) in [("app/one", nil), ("app/two", true)] as [(String, Bool?)] {
      let peer = other()
      XCTAssertEqual(
        try restore(
          name, "made up", limits: limits, expires: "2030-01-01", username: "me", from: peer, isDecoy: isDecoy
        ),
        .done)
      // The client checks what it saved. This is no search.
      guard case .lock(let lock, _) = try send(.request(.reopen(name: name)), from: peer) else {
        return XCTFail("Not checked")
      }
      XCTAssertEqual(
        try send(.request(.verify(name: name, value: "made up", key: keys.open(lock))), from: peer), .done)
    }
    XCTAssertEqual(try alerts(), [])
    let both = try ["app/one", "app/two"].map(listed)
    for entry in both {
      XCTAssertEqual(Limits(mode: try XCTUnwrap(entry.mode), programs: entry.programs), limits)
      XCTAssertEqual([entry.expires, entry.username, entry.description], ["2030-01-01", "me", "note"])
    }
    XCTAssertEqual(try allow(.decoys).reply, .names(["app/two"]))
    XCTAssertEqual(
      try allow(.read(names: ["app/two"], purpose: .run(program: "make", identity: make.identity))).reply,
      .values(["made up"]))
    XCTAssertEqual(try alerts().map(\.name), ["app/two"])
    // Nothing makes a code a decoy, and nothing gets lost where there are no decoys.
    assertFailed(
      try restore(
        "app/code",
        "otpauth://totp/secret?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=30",
        rule: "otp"), "cannot be a decoy")
    let plain = try Vault(root: root.appendingPathComponent("plain"))
    try plain.enroll(keys.record, uid: alice.uid)
    service = Service(vault: plain, uptime: { self.now }, computer: computer)
    assertFailed(try restore("app/three", "x"), "encrypted vault")
  }

  func testAMoveIntoTheVaultReportsACopyThatIsADecoy() throws {
    try decoy("app/a")
    let move = ServiceRequest.moveIn(names: ["app/a", "app/new"], limits: [.strictest, .strictest])
    let peer = other()
    let challenge = try challenge(move, from: peer)
    XCTAssertTrue(challenge.text.hasPrefix("1 of these 2 is a decoy, the other is real. "), challenge.text)
    XCTAssertEqual(try send(.proof(proof(challenge, move)), from: peer), .done)
    guard case .lock(let lock, _) = try send(.request(.reopen(name: "app/a")), from: peer) else {
      return XCTFail("Not compared")
    }
    _ = try send(.request(.verify(name: "app/a", value: "x", key: keys.open(lock))), from: peer)
    XCTAssertEqual(try alerts().map(\.count), [1], "One command is one request")
  }

  func testAlertsStayUntilTheUserClearsThem() throws {
    assertFailed(try send(.request(.clearAlerts)), "No alerts")
    try decoy("app/a", open)
    try decoy("app/b", open)
    try allow(read("app/a"))
    try allow(read("app/b"))
    for _ in 0..<2 { XCTAssertEqual(try alerts().count, 2) }
    try allow(.clearNotices)
    XCTAssertEqual(try prompt(.clearAlerts), "clear the alerts about 2 requests for decoys")
    XCTAssertEqual(try alerts().count, 2, "Refused")
    // One that comes while the user is asked stays.
    let peer = other()
    let challenge = try challenge(.clearAlerts, from: peer)
    try allow(read("app/b"))
    XCTAssertEqual(try send(.proof(proof(challenge, .clearAlerts)), from: peer), .done)
    XCTAssertEqual(try alerts().map(\.name), ["app/b"])
    XCTAssertEqual(try alerts().map(\.count), [2])
    // Deleting the decoy does not delete the alert.
    try allow(.delete(name: "app/b"))
    try restart()
    XCTAssertEqual(try alerts().map(\.name), ["app/b"])
    try clear()
    XCTAssertEqual(try alerts(), [])
  }

  func testDamagedAlertsAreReportedAndReplaced() throws {
    try decoy("app/a", open)
    try allow(read("app/a"))
    try Data("junk".utf8).save(to: alertsFile)
    XCTAssertEqual(try send(.request(.alerts)), .alerts([], dropped: 0, lost: true, unreadable: false))
    XCTAssertTrue(try prompt(.setDefault(open)).contains("ALERT"))
    guard case .values = try allow(read("app/a")).reply else { return XCTFail("Not released") }
    guard case .alerts(let new, dropped: 0, lost: true, unreadable: false) = try send(.request(.alerts))
    else {
      return XCTFail("Forgotten")
    }
    XCTAssertEqual(new.map(\.count), [1])
    try allow(.clearAlerts)
    XCTAssertEqual(try alerts(), [])
  }

  func testAlertsOfALaterVersionAreNotReplaced() throws {
    try decoy("app/a", open)
    try allow(read("app/a"))
    for text in [#"{"alerts":[],"new":1}"#, #"{"alerts":[{"credential":"a","name":"b","new":1}]}"#] {
      XCTAssertThrowsError(try Alerts.decode(Data(text.utf8))) { XCTAssertTrue($0 is NeedsNewerVersion) }
    }
    XCTAssertThrowsError(try Alerts.decode(Data(#"{"alerts":1}"#.utf8))) { XCTAssertTrue($0 is Damaged) }
    try save(#"{"alerts":[],"new":1}"#)
    let later = try Disk.read(alertsFile)
    guard case .values = try allow(read("app/a")).reply else { return XCTFail("Not released") }
    guard case .alerts(let new, dropped: 0, lost: false, unreadable: true) = try send(.request(.alerts))
    else {
      return XCTFail("Hidden")
    }
    XCTAssertEqual(new.map(\.count), [1])
    XCTAssertEqual(try Disk.read(alertsFile), later)
  }

  func testRenamingKeepsOneLine() throws {
    try decoy("site/password")
    XCTAssertEqual(try allow(.rename(name: "site/password", to: "web/password")).reply, .done)
    XCTAssertEqual(try alerts().map(\.name), ["web/password"])
    XCTAssertEqual(try allow(.renameLogin(from: "web", to: "app", code: false)).reply, .done)
    XCTAssertEqual(try alerts().map(\.name), ["app/password"])
    try allow(read("app/password"))
    XCTAssertEqual(try alerts().map(\.count), [3])
    XCTAssertEqual(try allow(.decoys).reply, .names(["app/password"]))
    let login = ServiceRequest.deleteLogin(name: "app", code: false)
    XCTAssertTrue(try prompt(login).hasPrefix(sentence))
    XCTAssertEqual(try allow(login).reply, .done)
  }

  /// Nothing can take the place of a folder, so without this no credential could be used any more.
  func testAFolderInPlaceOfAFileCanBeCleared() throws {
    try add("app/one")
    try decoy("app/two", open)
    for blocked in try [[alertsFile], [moreFile], [alertsFile, moreFile]] {
      try allow(read("app/two"))
      for file in blocked {
        try? Disk.remove(file)
        try Disk.system.makeFolder(file)
        try Data("kept".utf8).save(to: file.appendingPathComponent("inside"))
      }
      let failed = try ["app/one", "app/two"].map { try send(.request(read($0))) }
      guard case .failed = failed[0] else { return XCTFail("Not blocked") }
      XCTAssertEqual(failed[0], failed[1])
      XCTAssertFalse(try prompt(.clearAlerts).isEmpty)
      XCTAssertEqual(try aside(), [], "Refused")
      XCTAssertEqual(try allow(.clearAlerts).reply, .done)
      XCTAssertEqual(try aside().count, blocked.count)
      for folder in try aside() {
        XCTAssertEqual(try Disk.read(folder.appendingPathComponent("inside")), Data("kept".utf8))
        try Disk.remove(folder)
      }
      XCTAssertEqual(try alerts(), [])
      for name in ["app/one", "app/two"] {
        guard case .values = try allow(read(name)).reply else { return XCTFail("Not released") }
      }
      XCTAssertEqual(try alerts().map(\.count), [1])
      try clear()
    }
  }

  // MARK: Prompts

  func testThePromptSaysItIsADecoy() throws {
    try add("app/real")
    try decoy("app/a")
    try decoy("app/b", open)
    XCTAssertEqual(try prompt(read("app/a")), sentence + "show app/a in the terminal")
    XCTAssertEqual(
      try prompt(.rename(name: "app/a", to: "app/c")), sentence + "rename app/a to app/c")
    try clear()
    XCTAssertEqual(
      try prompt(read("app/a", "app/real")),
      "1 of these 2 is a decoy, the other is real. show app/a, app/real in the terminal")
    try clear()
    // Also about one that is open, so that the user would not be asked about it.
    XCTAssertEqual(
      try prompt(read("app/b", "app/real")),
      "1 of these 2 is a decoy, the other is real. show app/real in the terminal")
    try clear()
    XCTAssertEqual(
      try prompt(read("app/a", "app/b")),
      "These are decoys. A program is looking for credentials. show app/a in the terminal")
    try clear()
    XCTAssertEqual(
      try prompt(read("app/a", "app/b", "app/real")),
      "2 of these 3 are decoys, the other is real. show app/a, app/real in the terminal")
    try clear()
    try add("app/more")
    XCTAssertEqual(
      try prompt(read("app/a", "app/real", "app/more")),
      "1 of these 3 is a decoy, the others are real. show app/a, app/real, app/more in the terminal")
    try clear()
    XCTAssertEqual(
      try prompt(.export(login: 0, production: false, path: fullPath("/tmp/x"))),
      "Export all 4 credentials (4 isolated) to \(fullPath("/tmp/x")). 2 of them are decoys")
  }

  /// Otherwise a program could hide a real one behind a decoy with such a name.
  func testNoNameCanLookLikeTheStartOfThePrompt() throws {
    try add("app/real")
    for name in ["This", "These"] {
      try decoy(name)
      XCTAssertEqual(
        try prompt(read(name, "app/real")),
        "1 of these 2 is a decoy, the other is real. show \(name), app/real in the terminal")
      try clear()
    }
  }

  /// Only the request's own text counts, or a refusal or a missing session would tell which ones are decoys.
  func testADecoyChangesNothingAboutTheLimit() throws {
    let long = ["x", "y"].map { String(repeating: $0, count: 60) }
    for name in long { try add(name) }
    let opening = Decoy.opening(1, of: 3)
    let ending = ", and allow any use in this terminal for 15 minutes"
    /// The answers about a real one and a decoy, if the text of the request has this many bytes.
    func replies(_ size: Int, _ limits: Limits? = nil) throws -> [ServiceMessage] {
      let rest = size - "show \(long[0]), \(long[1]),  in the terminal".utf8.count
      let names = ["r", "d"].map { String(repeating: $0, count: rest) }
      try add(names[0])
      try decoy(names[1])
      for name in limits == nil ? [] : names { try allow(.limit(name: name, to: limits!)) }
      return try names.map {
        now += 61
        let peer = other(process: 101)
        defer { _ = try? send(.cancel, from: peer) }
        let reply = try send(.request(read(long[0], long[1], $0)), from: peer)
        guard case .challenge(let challenge) = reply else { return reply }
        try clear()
        // Asked again, now without the alerts of the other requests.
        now += 61
        return .names([
          try self.challenge(read(long[0], long[1], $0), from: peer).text
            .replacingOccurrences(of: $0, with: "NAME"), "\(challenge.takesPassphrase)",
        ])
      }
    }
    func texts(_ replies: [ServiceMessage]) throws -> [String] {
      try replies.map {
        guard case .names(let all) = $0 else { throw Failure("Refused: \($0)") }
        try clear()
        return all[0]
      }
    }
    let fitting = try texts(replies(200))
    XCTAssertFalse(fitting[0].contains("decoy"))
    XCTAssertEqual(fitting[1], opening + fitting[0])
    let refused = try replies(201)
    assertFailed(refused[0], "too long")
    XCTAssertEqual(refused[0], refused[1])

    try clear()
    for name in long { try allow(.limit(name: name, to: session)) }
    // The last size at which the session still fits, and the next one.
    for (size, isAdded) in [(200 - ending.utf8.count, true), (201 - ending.utf8.count, false)] {
      let both = try texts(replies(size, session))
      XCTAssertEqual(both[0].hasSuffix("in the terminal" + (isAdded ? ending : "")), true, both[0])
      XCTAssertEqual(both[1], opening + both[0])
    }
  }

  func testTheStartOfAPromptIsShort() {
    for count in 2...64 {
      for decoys in 1...count {
        XCTAssertLessThanOrEqual(Decoy.opening(decoys, of: count).utf8.count, 56)
      }
    }
  }

  func testChoosingTheModeOfANewOneIsNoAlarm() throws {
    let peer = other()
    XCTAssertEqual(try send(.request(.addDecoy(name: "app/a")), from: peer), .done)
    XCTAssertEqual(
      try allow(.limit(name: "app/a", to: open), from: peer).prompt,
      "This is a decoy. change app/a from ask to open, without any approval")
    XCTAssertEqual(try alerts(), [])
    try allow(read("app/a"), from: peer)
    XCTAssertEqual(try alerts().count, 1, "Only for its mode")
  }

  func testTheNextPromptsMentionAlerts() throws {
    try add("app/real")
    try decoy("app/a", open)
    try decoy("app/b", open)
    XCTAssertEqual(try prompt(read("app/real")), "show app/real in the terminal")
    try allow(read("app/a"))
    for _ in 0..<2 {
      XCTAssertEqual(
        try prompt(read("app/real")),
        "show app/real in the terminal. ALERT: a program asked for a decoy. Run secret list in a terminal")
    }
    try allow(read("app/b"))
    XCTAssertTrue(
      try prompt(read("app/real")).hasSuffix(
        "ALERT: a program asked for 2 decoys. Run secret list in a terminal"))
    try clear()
    XCTAssertEqual(try prompt(read("app/real")), "show app/real in the terminal")
  }

  func testASessionOfADecoyIsReportedEachTime() throws {
    try decoy("app/a", session)
    XCTAssertEqual(
      try allow(read("app/a"), from: other(process: 101)).prompt,
      sentence + "show app/a in the terminal, and allow any use in this terminal for 15 minutes")
    XCTAssertNil(try allow(read("app/a"), from: other(process: 101)).prompt)
    XCTAssertEqual(try alerts().map(\.count), [2])
  }

  // MARK: Agents

  func testAgentsLearnNothing() throws {
    try add("app/one", rule: "https://a.example/me")
    try decoy("app/two")
    try allow(.protect(name: "app/two", rule: "https://a.example/me"))
    try clear()
    var replies: [[String]] = []
    for name in ["app/one", "app/two"] {
      let start = Date()
      let rule = AccessRule(
        id: UUID(), agent: .codex, workspace: Samples().project, name: name, url: "https://a.example/me",
        minutes: 5, kind: .check, created: start, expires: start.addingTimeInterval(3600))
      let use = ServiceRequest.use(
        GrantUse(grant: rule.id, agent: rule.agent, workspace: rule.workspace, how: .check))
      var seen = ["\(try send(.request(use), from: other()))"]
      let given = try allow(.allow(rule))
      XCTAssertEqual(given.prompt?.hasPrefix(sentence), name == "app/two")
      seen.append("\(given.reply)")
      let peer = other()
      let asked = try allow(use, from: peer)
      XCTAssertEqual(asked.prompt?.hasPrefix(sentence), name == "app/two")
      seen.append("\(asked.reply)")
      guard case .grants(let rules, _, _) = try send(.request(.grants(after: ""))) else {
        return XCTFail("No grants")
      }
      seen.append("\(rules.filter { $0.name == name }.count)")
      replies.append(seen)
    }
    XCTAssertEqual(replies[0], replies[1])
    let alert = try XCTUnwrap(alerts().first)
    XCTAssertEqual([alert.name, alert.use, alert.program], ["app/two", "agent", "codex"])
    XCTAssertEqual(alert.count, 2)
  }
}
