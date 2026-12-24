import XCTest

@testable import VaultCore
@testable import VaultMac
@testable import secret

final class MappingTests: XCTestCase {
  func testProfiles() throws {
    let config = "[dev]\nKEY = \"app/dev\" # comment\n[stage]\nKEY=\"app/stage\""
    XCTAssertEqual(try mappings(["dev"]) { config }, ["KEY": "app/dev"])
    XCTAssertThrowsError(try mappings(["prod"]) { config })
  }
  func testExplicit() throws {
    XCTAssertEqual(
      try mappings(["--env", "KEY=a/b", "--env", "ID=user"]) { "" },
      ["KEY": "a/b", "ID": "user"])
  }
  func testInvalid() {
    for args in [
      ["--env", "KEY=../test"], ["--env", "1=x"], ["--env", "KEY=x", "--env", "KEY=y"],
      ["--env", "KEY=x", "--env"],
    ] {
      XCTAssertThrowsError(try mappings(args) { "" })
    }
  }
}

final class CleanRunTests: XCTestCase {
  private let terminal = [
    "HOME": "/Users/me", "PATH": "/bin", "LANG": "", "SSH_AUTH_SOCK": "/tmp/agent", "TOKEN": "made-up",
  ]

  private func variables(_ options: [String], _ credentials: Set<String> = ["KEY"]) throws -> [String] {
    let (clean, _) = try CleanRun.split(options)
    let entries = try XCTUnwrap(clean).variables(credentials: credentials) { name in
      terminal[name].map { Array($0.utf8CString) }
    }
    return entries.map { String(cString: $0) }.sorted()
  }

  func testOptionsComeFirst() throws {
    let (none, same) = try CleanRun.split(["--env", "A=b"])
    XCTAssertNil(none)
    XCTAssertEqual(same, ["--env", "A=b"])
    let (clean, rest) = try CleanRun.split(["--clean-env", "--keep", "A", "--keep", "B", "dev"])
    XCTAssertEqual(clean?.kept, ["A", "B"])
    XCTAssertEqual(rest, ["dev"])
  }

  func testOnlyBasicsAndKeptVariablesArePassedOn() throws {
    XCTAssertEqual(try variables(["--clean-env"]), ["HOME=/Users/me", "LANG=", "PATH=/bin"])
    XCTAssertEqual(
      try variables(["--clean-env", "--keep", "SSH_AUTH_SOCK", "--keep", "HOME"]),
      ["HOME=/Users/me", "LANG=", "PATH=/bin", "SSH_AUTH_SOCK=/tmp/agent"])
    // The user asked for the credential.
    XCTAssertEqual(try variables(["--clean-env"], ["LANG"]), ["HOME=/Users/me", "PATH=/bin"])
  }

  func testMistakesAreRefused() {
    for options in [
      ["--keep", "HOME"], ["--clean-env", "--keep"], ["--clean-env", "--keep", "A=b"],
      ["--clean-env", "--keep", "1A"], ["--clean-env", "--keep", "TOKEN", "--keep", "TOKEN"],
      ["--clean-env", "--keep", "MISSING"], ["--clean-env", "--clean-env"],
    ] {
      XCTAssertThrowsError(try variables(options), "\(options)")
    }
    XCTAssertThrowsError(try variables(["--clean-env", "--keep", "TOKEN"], ["TOKEN"]))
  }

  func testLaterOptionsAreNotIgnored() {
    for options in [
      ["dev", "--clean-env"], ["--env", "A=b", "--clean-env"], ["--env", "A=b", "--keep", "B"],
    ] {
      XCTAssertThrowsError(try mappings(options) { "[dev]\nA = \"b\"" })
    }
  }
}

final class PolicyTests: XCTestCase {
  func testEnv() throws {
    let rows = try parseEnv(
      "# ignored\nexport A='two words'\nB=x=y\nC=$(whoami)", prefix: "test/dev")
    XCTAssertEqual(rows.map { $0.0 }, ["test/dev/A", "test/dev/B", "test/dev/C"])
    XCTAssertEqual(rows.map { $0.1 }, ["two words", "x=y", "$(whoami)"])
  }
  func testInvalidEnv() {
    for input in ["A=x\na=y", "EMPTY=", "not a key", "A='oops", "A=x\0y"] {
      XCTAssertThrowsError(try parseEnv(input, prefix: "app"))
    }
    XCTAssertThrowsError(try parseEnv("A=x", prefix: "../dev"))
  }
  func testControlCEndsTheClipboardWait() {
    let finished = expectation(description: "stopped waiting")
    Thread.detachNewThread {
      // Commands run on a thread that does not receive signals itself.
      var all = sigset_t()
      sigfillset(&all)
      pthread_sigmask(SIG_SETMASK, &all, nil)
      waitForClear(seconds: 20)
      finished.fulfill()
    }
    usleep(300_000)
    kill(getpid(), SIGINT)
    wait(for: [finished], timeout: 3)
  }

  func testCompletions() throws {
    for shell in ["fish", "bash", "zsh"] {
      XCTAssertTrue(try completions(shell).contains("secret __complete"))
    }
    XCTAssertThrowsError(try completions("unknown"))
  }
}

final class GenerationTests: XCTestCase {
  func testLimits() {
    for size in [Int.min, 0, 15, 513, Int.max] {
      XCTAssertThrowsError(try password(length: size))
    }
  }
  func testAlphabetAndLength() throws {
    for size in [16, 32, 512] {
      let value = try password(length: size)
      XCTAssertEqual(value.utf8.count, size)
      XCTAssertNotNil(value.wholeMatch(of: #/[a-zA-Z0-9_-]+/#))
    }
  }
}
