import XCTest

@testable import VaultCore

final class LimitsTests: XCTestCase {
  private let one = Program(path: "/bin/one", identity: "one")
  private let two = Program(path: "/bin/two", identity: "two")

  func testTheStricterModeAndMinutesApply() {
    let open = Limits(mode: .open)
    let long = Limits(mode: .session, minutes: 60)
    let short = Limits(mode: .session, minutes: 5)
    let ask = Limits(mode: .ask)
    for (left, right, expected) in [
      (open, open, open), (open, long, long), (long, short, short), (open, ask, ask),
      (short, ask, ask), (long, long, long),
    ] {
      XCTAssertEqual(left.stricter(right), expected)
      XCTAssertEqual(right.stricter(left), expected)
    }
  }

  func testOnlyProgramsInBothListsAreAllowed() {
    func limits(_ programs: [Program]?) -> Limits { Limits(mode: .ask, programs: programs) }
    XCTAssertNil(limits(nil).stricter(limits(nil)).programs)
    XCTAssertEqual(limits(nil).stricter(limits([one])).programs, [one])
    XCTAssertEqual(limits([one]).stricter(limits(nil)).programs, [one])
    XCTAssertEqual(limits([one, two]).stricter(limits([two])).programs, [two])
    // None at all, which must not turn into "every program".
    XCTAssertEqual(limits([one]).stricter(limits([two])).programs, [])
  }

  func testImpossibleLimitsAreRefused() throws {
    for bad in [
      Limits(mode: .session), Limits(mode: .session, minutes: 4), Limits(mode: .session, minutes: 481),
      Limits(mode: .ask, minutes: 15), Limits(mode: .open, minutes: 15), Limits(mode: .ask, programs: []),
      Limits(mode: .ask, programs: Array(repeating: one, count: 21)),
    ] { XCTAssertThrowsError(try bad.check(), "\(bad)") }
    for good in [
      Limits(mode: .session, minutes: 5), Limits(mode: .session, minutes: 480), Limits(mode: .open),
      Limits(mode: .ask, programs: [one]),
    ] { XCTAssertNoThrow(try good.check(), "\(good)") }
  }
}

final class ProgramTextTests: XCTestCase {
  func testProgramsThatRunOthersAreKnown() {
    let hash = "cdhash H\"11\""
    for name in [
      "sh", "zsh", "python3", "python3.12", "Python", "node", "ruby", "perl5.34", "env", "xargs", "make",
      "arch", "su", "login", "launchctl", "open", "at", "vi", "vim", "tar",
    ] {
      XCTAssertTrue(Program(path: "/a/" + name, identity: hash).runsOthers, name)
    }
    for name in ["terraform", "gh", "shasum", "nodes", "ls"] {
      XCTAssertFalse(Program(path: "/a/" + name, identity: hash).runsOthers, name)
    }
    #if os(Windows)
      for name in ["cmd.exe", "PowerShell.EXE", "python3.12.exe", "node.exe", "wsl.exe"] {
        XCTAssertTrue(Program(path: "C:\\a\\" + name, identity: "a").runsOthers, name)
      }
      XCTAssertFalse(Program(path: #"C:\cmd\gh.exe"#, identity: "a").runsOthers)
      let real = "sha256 " + String(repeating: "0", count: 64) + #" tool.exe C:\a b\cmd.exe"#
      XCTAssertTrue(Program(path: #"C:\a\tool.exe"#, identity: real).runsOthers)
      XCTAssertNoThrow(try Program(path: #"C:\a\tool.exe"#, identity: real).check())
    #endif
    for path in ["/a/tool", #"C:\a\tool.exe"#, #"\\server\a\tool.exe"#] {
      XCTAssertNoThrow(try Program(path: path, identity: hash).check(), path)
    }
    for path in ["tool", #"a\tool.exe"#, "C:tool.exe", ""] {
      XCTAssertThrowsError(try Program(path: path, identity: hash).check(), path)
    }
    // Under another name.
    XCTAssertTrue(
      Program(path: "/a/tool", identity: "identifier \"com.apple.sh\" and anchor apple").runsOthers)
  }

  func testLabelsAreHarmless() {
    XCTAssertEqual(programLabel("/a/odd nameé"), "odd+20name+E9")
    XCTAssertEqual(programLabel(String(repeating: "a", count: 100)).count, 64)
    // Elsewhere, a file can have such a name.
    #if os(Windows)
      XCTAssertEqual(programLabel(#"C:\Program Files\Made Up\tool.exe"#), "tool.exe")
      XCTAssertEqual(programLabel(#".\folder/tool.exe"#), "tool.exe")
    #else
      XCTAssertEqual(programLabel(#"/a/b\c"#), "b+5Cc")
    #endif
  }
}
