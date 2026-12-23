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

final class PolicyTests: XCTestCase {
  func testProduction() {
    XCTAssertTrue(production("Prod/token"))
    XCTAssertTrue(production("app/PRODUCTION/key"))
    XCTAssertFalse(production("products/dev"))
  }
  func testBrokerEndpoint() throws {
    XCTAssertEqual(try endpoint("https://example.org/api").host, "example.org")
    for value in [
      "http://example.org", "https://user@example.org", "https://example.org/?token=1",
      "https://example.org/#x", "touch",
    ] {
      XCTAssertThrowsError(try endpoint(value))
    }
  }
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

final class RotationTests: XCTestCase {
  func testBearerValidationBeforeUpdatingBroker() {
    XCTAssertNoThrow(try validateBearer("test-value.1=="))
    for input in ["", "invalid value", "value\nheader"] {
      XCTAssertThrowsError(try validateBearer(input))
    }
  }
}
