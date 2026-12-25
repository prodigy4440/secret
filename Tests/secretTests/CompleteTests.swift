import XCTest

@testable import VaultCore
@testable import VaultMac
@testable import secret

final class CompleteTests: XCTestCase {
  let id = "548FAA3E-2D18-4913-AE20-87B01D65A339"

  func complete(_ line: String) -> [String] {
    Completion(
      names: { ["app/dev/key", "app/prod/key", "bad;name", "$(touch x)", "github/token"] },
      codes: { ["github/otp", "bad;otp"] }, logins: { ["github", "bad;login"] },
      profiles: { parseProfiles("[dev]\nA = \"app/dev/key\"\n[ci-1]\n[bad;x]\n# [note]\n") },
      grants: { [self.id] }
    ).candidates(for: line.split(separator: " ", omittingEmptySubsequences: false).map(String.init))
  }

  func testCommands() {
    XCTAssertEqual(complete("bro"), ["broker", "browser"])
    XCTAssertEqual(complete("ac"), ["access"])
    XCTAssertTrue(Set(complete("")).isSuperset(of: ["get", "run", "access", "--native"]))
    XCTAssertFalse(complete("").contains("__complete"))
    XCTAssertEqual(complete("--native ge"), ["generate", "get"])
  }

  func testBrowsers() {
    XCTAssertEqual(complete("browser "), ["check", "install", "list", "pair", "remove"])
    XCTAssertEqual(complete("browser install "), ["--user-data-dir"])
    XCTAssertEqual(complete("browser install --user-data-dir "), [])
    XCTAssertEqual(complete("browser pair "), ["--name"])
    XCTAssertEqual(complete("browser remove "), ["--all"])
    XCTAssertEqual(complete("browser check "), ["github"])
    XCTAssertEqual(complete("browser check github "), ["--browser"])
    XCTAssertEqual(complete("browser check github --browser "), [])
  }

  func testVault() {
    XCTAssertTrue(Set(complete("")).isSuperset(of: ["vault", "lock", "notices", "decoy"]))
    XCTAssertEqual(complete("decoy "), ["add", "clear", "list"])
    XCTAssertEqual(complete("decoy add "), [])
    XCTAssertEqual(complete("vault "), ["default", "forget-old", "import"])
    XCTAssertEqual(complete("vault import "), ["--apply"])
    XCTAssertEqual(complete("vault default "), ["ask", "open", "session"])
    XCTAssertEqual(complete("vault default session "), ["--minutes"])
    XCTAssertEqual(complete("vault default ask "), [])
    XCTAssertEqual(complete("notices "), ["--clear"])
    XCTAssertEqual(complete("lock "), [])
    XCTAssertEqual(complete("rev"), ["review"])
    XCTAssertEqual(complete("review "), ["--json"])
    XCTAssertEqual(complete("review --json "), [])
    XCTAssertEqual(complete("set app/dev/key "), ["--description"])
    XCTAssertEqual(complete("edit app/dev/key --"), ["--description", "--expires", "--mode", "--program"])
    XCTAssertEqual(complete("edit app/dev/key --mode "), ["ask", "open", "session"])
    XCTAssertEqual(complete("edit app/dev/key --mode session "), ["--minutes"])
    XCTAssertEqual(complete("edit app/dev/key --mode open "), [])
    XCTAssertEqual(complete("edit app/dev/key --expires "), ["none"])
    XCTAssertEqual(complete("edit app/dev/key --program "), ["any"])
    XCTAssertEqual(complete("edit app/dev/key --program any "), [])
    XCTAssertEqual(complete("edit app/dev/key --program /bin/ls "), ["--only", "--program"])
    XCTAssertEqual(complete("edit app/dev/key --program /bin/ls --program "), [])
    XCTAssertEqual(complete("edit app/dev/key --program /bin/ls --only "), [])
  }

  func testNamesSkipShellSyntax() {
    XCTAssertEqual(complete("get "), ["app/dev/key", "app/prod/key", "github/token"])
    for command in [
      "copy", "info", "rotate", "set", "delete", "protect", "unprotect", "broker",
      "exists", "edit", "rename", "list", "pick",
    ] {
      XCTAssertEqual(complete("\(command) git"), ["github/token"], command)
    }
    for command in ["add", "generate", "search", "mcp", "setup"] {
      XCTAssertEqual(complete("\(command) git"), [], command)
    }
    XCTAssertEqual(complete("get github/token "), [])
  }

  func testCodes() {
    XCTAssertEqual(complete("otp "), ["add", "github/otp"])
    XCTAssertEqual(complete("otp github/otp "), ["--copy"])
    XCTAssertEqual(complete("otp add "), [])
    XCTAssertEqual(complete("otp add new "), ["--description"])
  }

  func testLogins() {
    XCTAssertEqual(complete("login "), ["add", "delete", "edit", "github", "list", "rename"])
    XCTAssertEqual(complete("login github "), ["--otp", "--password"])
    XCTAssertEqual(complete("login github --otp "), [])
    XCTAssertEqual(complete("login list "), [])
    XCTAssertEqual(complete("login add "), [])
    XCTAssertEqual(complete("login add new "), ["--generate"])
    XCTAssertEqual(complete("login edit "), ["github"])
    XCTAssertEqual(complete("login edit github "), ["--start", "--username"])
    XCTAssertEqual(complete("login edit github --start "), [])
    XCTAssertEqual(complete("login edit github --start https://a.example/ "), ["--sign-in"])
    XCTAssertEqual(complete("login edit github --username me "), [])
    XCTAssertEqual(complete("login rename g"), ["github"])
    XCTAssertEqual(complete("login rename github "), [])
    XCTAssertEqual(complete("login delete github "), ["--yes"])
  }

  func testRunArguments() {
    XCTAssertEqual(complete("run "), ["--clean-env", "--env", "ci-1", "dev"])
    XCTAssertEqual(complete("run --clean-env "), ["--env", "--keep", "ci-1", "dev"])
    XCTAssertTrue(complete("run --clean-env --keep HOM").contains("HOME"))
    XCTAssertFalse(complete("run --clean-env --keep HOME --keep HOM").contains("HOME"))
    // Not offered where it would be refused.
    XCTAssertEqual(complete("run --keep "), [])
    XCTAssertEqual(complete("run dev --keep "), [])
    XCTAssertEqual(complete("run --clean-env --env A=app/dev/key --keep "), [])
    XCTAssertEqual(complete("run --clean-env --keep HOME "), ["--env", "--keep", "ci-1", "dev"])
    XCTAssertEqual(complete("run --clean-env --env A=app/dev/key "), ["--", "--env"])
    XCTAssertEqual(complete("run --clean-env dev "), ["--"])
    XCTAssertEqual(complete("run --env "), [])
    XCTAssertEqual(complete("run --env KEY=app/d"), ["KEY=app/dev/key"])
    XCTAssertEqual(
      complete("run --env KEY="),
      ["KEY=app/dev/key", "KEY=app/prod/key", "KEY=github/token"])
    XCTAssertEqual(complete("run --env A=app/dev/key "), ["--", "--env"])
    XCTAssertEqual(complete("run dev "), ["--"])
    XCTAssertEqual(complete("run dev -- g"), [])
    XCTAssertEqual(complete("init dev --env K=git"), ["K=github/token"])
  }

  func testAccess() {
    // Elsewhere, no approval covers a later use.
    let minutes = hasLoginKeychain ? ["--minutes"] : []
    XCTAssertEqual(complete("access "), ["allow", "list", "revoke"])
    XCTAssertEqual(complete("access revoke 5"), [id])
    XCTAssertEqual(complete("access revoke --agent c"), ["claude", "codex"])
    XCTAssertEqual(complete("access revoke --all "), [])
    XCTAssertEqual(complete("access allow c"), ["claude", "codex"])
    XCTAssertEqual(complete("access allow codex git"), ["github", "github/token"])
    XCTAssertEqual(complete("access allow codex github --sign-in "), ["--browser", "--expires"])
    XCTAssertEqual(complete("access allow codex github --sign-in --browser "), [])
    XCTAssertEqual(complete("access allow codex github --sign-in --browser work "), ["--expires"])
    XCTAssertEqual(
      complete("access allow codex a "),
      ["--action", "--broker", "--expires", "--fetch"] + minutes + ["--otp"]
        + (hasLoginKeychain ? ["--sign-in"] : []))
    XCTAssertEqual(complete("access allow codex a --otp "), ["--expires"])
    XCTAssertEqual(complete("access allow codex a --action "), [])
    XCTAssertEqual(complete("access allow codex a --action f "), ["--expires"])
    XCTAssertEqual(complete("access allow codex a --broker "), ["--expires"] + minutes)
    XCTAssertEqual(complete("access allow codex a --minutes 5 "), ["--broker", "--expires", "--fetch"])
  }

  func testOtherArguments() {
    XCTAssertEqual(complete("delete app/dev/key "), ["--yes"])
    XCTAssertEqual(complete("set app/dev/key "), ["--description"])
    XCTAssertEqual(complete("edit app/dev/key --description "), [])
    XCTAssertEqual(complete("validate "), ["ci-1", "dev"])
    XCTAssertEqual(complete("validate dev "), ["--json"])
    XCTAssertEqual(complete("doctor "), ["--json"])
    XCTAssertEqual(complete("completions "), ["bash", "fish", "powershell", "zsh"])
    XCTAssertEqual(complete("history --agent c"), ["claude", "codex"])
    XCTAssertEqual(complete("agents "), ["install", "list", "verify"])
    XCTAssertEqual(complete("agents install o"), ["omp"])
    XCTAssertEqual(complete("import f.env app/dev "), ["--apply"])
    XCTAssertEqual(complete("import "), [])
    XCTAssertEqual(complete("ba"), ["backup"])
    XCTAssertEqual(complete("backup "), [])
    XCTAssertEqual(complete("backup f "), ["--keychain"])
    XCTAssertEqual(complete("backup f --login "), [])
    XCTAssertEqual(complete("restore "), [])
    XCTAssertEqual(complete("restore f "), ["--apply", "--keychain"])
    XCTAssertEqual(complete("restore f --login "), ["--apply"])
    XCTAssertEqual(complete("restore f --keychain "), ["--apply"])
    XCTAssertEqual(
      complete("service "),
      ["check", "downgrade", "enroll"] + (hasLoginKeychain ? [] : ["export"])
        + ["install", "status", "uninstall", "update"])
    XCTAssertEqual(complete("service downgrade "), ["--cancel"])
    XCTAssertEqual(
      complete("service enroll --remove"), ["--remove-passphrase", "--remove-touch-id"])
    XCTAssertEqual(complete("service install "), [])
    XCTAssertEqual(complete("mo"), ["move"])
    XCTAssertEqual(complete("move "), complete("get "))
    XCTAssertTrue(complete("move app/dev/key ").contains("--to"))
    XCTAssertEqual(complete("move app/dev/key --to "), ["keychain", "service"])
    XCTAssertEqual(complete("move app/dev/key --to login "), [])
  }

  func testErrorsGiveNothing() {
    struct Broken: Error {}
    let failing = Completion(
      names: { throw Broken() }, profiles: { throw Broken() }, grants: { throw Broken() })
    XCTAssertEqual(failing.candidates(for: ["get", ""]), [])
    // Emergency revocation must stay easy to find when a grant is damaged.
    XCTAssertEqual(
      failing.candidates(for: ["access", "revoke", ""]), ["--agent", "--all", "--workspace"])
    XCTAssertEqual(failing.candidates(for: []), [])
  }
}
