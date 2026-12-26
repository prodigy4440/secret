import Foundation
import VaultCore
import WinSDK
import WindowsCalls
import XCTest

@testable import VaultWindows

/// Keys as Windows reports them. Real ones come from a console that the tests write into.
final class ConsoleTests: XCTestCase {
  private var console: TestConsole!
  override func setUpWithError() throws { console = try TestConsole() }
  override func tearDown() { console.close() }

  private func press(_ text: UInt16, _ key: UInt16 = 0) -> win_press { win_press(key: key, text: text) }

  func testMeaning() throws {
    let expected: [(win_press, Console.Key)] = [
      (press(0, 0x26), .up), (press(0, 0x28), .down), (press(13), .enter), (press(16), .up),
      (press(14), .down),
      (press(8), .delete), (press(65), .text("A")), (press(0, 0x10), .other), (press(0xE9), .other),
    ]
    for (press, key) in expected { XCTAssertEqual(try Console.meaning(of: press), key) }
    for text in [UInt16(3), 4, 27] { XCTAssertThrowsError(try Console.meaning(of: press(text))) }
  }

  func testKeys() throws {
    let answer = console.type("ab\r") { try Console.withKeys { next in try (0..<3).map { _ in try next() } } }
    XCTAssertEqual(try answer.get(), [.text("a"), .text("b"), .enter])
    XCTAssertTrue(console.showsWhatIsTyped)
  }

  func testAHiddenValue() throws {
    for (typed, value) in [
      ("made-up\r", "made-up"), ("aé€😀\r", "aé€😀"), ("a😀\u{8}b\r", "ab"), ("\u{8}x\r", "x"),
    ] {
      let answer = console.type(typed) { try hiddenValue("") }
      XCTAssertEqual(try answer.get(), value)
      XCTAssertTrue(console.showsWhatIsTyped)
    }
    XCTAssertEqual(try console.type("\r") { try hiddenValue("", optional: true) }.get(), "")
  }

  func testWhatIsNoHiddenValue() throws {
    for (typed, reason) in [
      ("\r", "1–8192"), ("a\u{1B}", "Cancelled"), ("a\u{3}", "Cancelled"), ("a\u{16}", "right mouse button"),
      (String(repeating: "€", count: 3000) + "\r", "1–8192"),
      (String(repeating: "a", count: 8193), "too long"),
    ] {
      XCTAssertThrowsError(try console.type(typed) { try hiddenValue("") }.get()) {
        XCTAssertTrue("\($0)".contains(reason), "\($0)")
      }
      XCTAssertTrue(console.showsWhatIsTyped)
    }
  }

  func testMoreThanOneLine() throws {
    XCTAssertThrowsError(try console.type("one\rtwo\r") { try hiddenValue("", oneLine: true) }.get()) {
      XCTAssertTrue("\($0)".contains("more than one line"), "\($0)")
    }
    XCTAssertEqual(try console.type("one\r\r \r") { try hiddenValue("", oneLine: true) }.get(), "one")
    XCTAssertFalse(moreTextFollows(), "what followed is gone")
  }

  func testALineThatEverybodySees() throws {
    XCTAssertEqual(try console.type("Grüße 😀\r", hidden: false) { readLine() }.get(), "Grüße 😀")
  }

  func testWithoutAConsole() throws {
    console.close()
    XCTAssertFalse(Console.takesInput)
    XCTAssertThrowsError(try hiddenValue("")) { XCTAssertTrue("\($0)".contains("Git Bash"), "\($0)") }
  }

  func testWaitingEndsWithReturn() throws {
    let begun = Date()
    _ = console.type("x\r", hidden: false) { waitForClear(seconds: 20) }
    XCTAssertLessThan(Date().timeIntervalSince(begun), 10)
  }
}

final class ClipboardTests: XCTestCase {
  func testItIsKeptOutOfTheHistoryAndClearedAgain() throws {
    let value = Clipboard("made-up é 😀")
    try value.copy()
    XCTAssertEqual(clipboardText(), "made-up é 😀")
    for name in [
      "ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory",
      "CanUploadToCloudClipboard",
    ] { XCTAssertEqual(clipboardNumber(name), 0, name) }
    XCTAssertTrue(value.clear())
    XCTAssertNil(clipboardText())
    XCTAssertTrue(value.clear(), "nothing is there")
  }

  func testWhatWasCopiedSinceStays() throws {
    let first = Clipboard("made-up")
    for later in ["made-up2", "made-u", "Made-up"] {
      try first.copy()
      try Clipboard(later).copy()
      XCTAssertTrue(first.clear())
      XCTAssertEqual(clipboardText(), later)
    }
    XCTAssertTrue(Clipboard("Made-up").clear())
  }
}

final class LaunchTests: XCTestCase {
  private var folder: URL!
  override func setUpWithError() throws {
    folder = temporaryFolder()
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
  }
  override func tearDown() { try? FileManager.default.removeItem(at: folder) }

  private func place(_ name: String, _ text: String = "") throws -> String {
    let file = folder.appendingPathComponent(name)
    try FileManager.default.createDirectory(
      at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
    try Data(text.utf8).write(to: file)
    return native(file)
  }
  /// The program of Integration/windows.
  private func check() throws -> String {
    let build = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
      .deletingLastPathComponent().appendingPathComponent(".build")
    let all = ["release", "x86_64-unknown-windows-msvc/release", "x86_64-unknown-windows-msvc/debug"].map {
      native(build.appendingPathComponent($0).appendingPathComponent("windows-check.exe"))
    }
    return try XCTUnwrap(
      all.first { FileManager.default.fileExists(atPath: $0) }, "build windows-check first")
  }
  private func lines(_ path: String) throws -> [String] {
    try String(decoding: Data(contentsOf: URL(fileURLWithPath: path)), as: UTF8.self)
      .split(separator: "\n", omittingEmptySubsequences: false).dropLast().map(String.init)
  }

  private let odd = [
    "", " ", "a b", "\"", "a\"b", "a\\", "a b\\", "a\\\\\"b", "\\\\server\\x y\\", "%PATH%", "^&|<>()!", "é😀",
    "'",
    "a\tb", "--x=1 2", "*", "~",
  ]

  func testEveryArgumentArrivesAsItIs() throws {
    let output = native(folder.appendingPathComponent("arguments"))
    XCTAssertEqual(try Launch.run([check(), "arguments", output] + odd), 0)
    XCTAssertEqual(try lines(output), odd)
  }

  func testABatchFile() throws {
    let output = native(folder.appendingPathComponent("arguments"))
    let marker = native(folder.appendingPathComponent("marker"))
    let batch = try place("a b/run it.cmd", "@\"\(check())\" arguments \"\(output)\" %*\r\n@exit /b 7\r\n")
    let harmless = [
      "", "a b", "a\\", "a b\\", "^&|<>()!", "& echo x > \(marker)", "é", "'", "*", "!PATH!", "a,b;c=d", "/x",
    ]
    XCTAssertEqual(try Launch.run([batch] + harmless), 7)
    XCTAssertEqual(try lines(output), harmless)
    XCTAssertTrue(UserFiles.isMissing(marker))
    for wrong in ["%PATH%", "a\"b", "a\r\nb", "\" & echo x"] {
      XCTAssertThrowsError(try Launch.run([batch, wrong]), wrong) {
        XCTAssertTrue("\($0)".contains("is a batch file"), "\($0)")
      }
    }
    XCTAssertThrowsError(try Launch.run([place("a%b.bat")]))
  }

  func testTheEndOfTheProgramIsTheEndOfThisOne() throws {
    XCTAssertEqual(try Launch.run(["cmd", "/c", "exit 41"]), 41)
    XCTAssertThrowsError(try Launch.run([])) { XCTAssertEqual("\($0)", "Missing command") }
    var last = 0
    XCTAssertThrowsError(try Launch.run(["secret-missing"]) { last += 1 })
    XCTAssertEqual(last, 0)
    XCTAssertThrowsError(try Launch.run(["cmd", "/c", "exit 0"]) { throw Failure("no") })
  }

  /// An open file that programs started by this one can inherit, unless told otherwise.
  private func open(_ name: String, _ text: String = "", inherited: Bool = true) throws -> HANDLE {
    var access = SECURITY_ATTRIBUTES()
    access.nLength = DWORD(MemoryLayout<SECURITY_ATTRIBUTES>.size)
    access.bInheritHandle = WindowsBool(inherited)
    let path = Array(try place(name, text).utf16) + [0]
    let handle = CreateFileW(path, DWORD(0xC000_0000), DWORD(3), &access, DWORD(3), 0, nil)
    guard let handle, handle != INVALID_HANDLE_VALUE else { throw Failure("Cannot open \(name)") }
    return handle
  }
  private func text(_ name: String) throws -> String {
    String(decoding: try Data(contentsOf: folder.appendingPathComponent(name)), as: UTF8.self)
      .replacingOccurrences(of: "\r\n", with: "\n")
  }
  /// Runs it with these in the place of this program's own.
  private func run(_ command: [String], input: HANDLE?, output: HANDLE?, errors: HANDLE?) throws -> Int32 {
    let all = [-10, -11, -12].map(DWORD.init(bitPattern:))
    let former = all.map { GetStdHandle($0) }
    defer { for (one, handle) in zip(all, former) { SetStdHandle(one, handle) } }
    for (one, handle) in zip(all, [input, output, errors]) { SetStdHandle(one, handle) }
    return try Launch.run(command)
  }

  func testTheCommandGetsNothingElseThatIsOpen() throws {
    let output = native(folder.appendingPathComponent("handle")), other = try open("other")
    defer { CloseHandle(other) }
    var info = win_file()
    XCTAssertEqual(win_describe(other, &info), 0)
    let number = "\(Int(bitPattern: other))"
    // Windows' own way hands it over, so the number means the same file there.
    let command = Array("\"\(try check())\" handle \"\(output)\" \(number)".utf16) + [0]
    var line = command, how = STARTUPINFOW(), made = PROCESS_INFORMATION()
    how.cb = DWORD(MemoryLayout<STARTUPINFOW>.size)
    XCTAssertTrue(CreateProcessW(nil, &line, nil, nil, true, 0, nil, nil, &how, &made))
    WaitForSingleObject(made.hProcess, DWORD.max)
    CloseHandle(made.hThread)
    CloseHandle(made.hProcess)
    XCTAssertEqual(try lines(output), ["\(info.volume) \(info.number)"])

    XCTAssertEqual(try Launch.run([check(), "handle", output, number]), 0)
    XCTAssertNotEqual(try lines(output), ["\(info.volume) \(info.number)"])
  }

  func testTheCommandGetsWhatThisProgramReadsAndWrites() throws {
    let all = ["cmd", "/d", "/c", "findstr made & echo out& echo bad>&2"]
    for inherited in [true, false] {
      let input = try open("in", "made up\r\nnot\r\n", inherited: inherited)
      let output = try open("out", inherited: inherited), errors = try open("bad", inherited: inherited)
      XCTAssertEqual(try run(all, input: input, output: output, errors: errors), 0)
      for one in [input, output, errors] { CloseHandle(one) }
      XCTAssertEqual(try text("out"), "made up\nout\n")
      XCTAssertEqual(try text("bad"), "bad\n")
    }
    // As with 2>&1.
    let input = try open("in", "made up\r\n"), both = try open("both")
    XCTAssertEqual(try run(all, input: input, output: both, errors: both), 0)
    CloseHandle(input)
    CloseHandle(both)
    XCTAssertEqual(try text("both"), "made up\nout\nbad\n")
  }

  func testTheCommandRunsWithoutSomethingToReadOrWrite() throws {
    let output = try open("out")
    defer { CloseHandle(output) }
    let echo = ["cmd", "/d", "/c", "echo out& exit 5"]
    XCTAssertEqual(try run(echo, input: nil, output: output, errors: nil), 5)
    XCTAssertEqual(try text("out"), "out\n")
    for missing in [nil, INVALID_HANDLE_VALUE] {
      XCTAssertEqual(
        try run(["cmd", "/d", "/c", "exit 6"], input: missing, output: missing, errors: missing), 6)
    }
    // One that was closed meanwhile.
    let closed = try open("closed")
    CloseHandle(closed)
    XCTAssertEqual(try run(["cmd", "/d", "/c", "exit 7"], input: closed, output: output, errors: output), 7)
  }

  func testOnlyTheGivenVariables() throws {
    let output = native(folder.appendingPathComponent("variables"))
    func line(_ text: String) -> [CChar] { Array(text.utf8CString) }
    func own(_ name: String) throws -> String {
      try name + "=" + String(cString: XCTUnwrap(Launch.value(of: name)))
    }
    let given = try [own("SystemRoot"), own("Path"), "b=2", "A=é 1", "c="]
    XCTAssertEqual(try Launch.run([check(), "variables", output], environment: given.map(line)), 0)
    var names = try lines(output).map { $0.prefix { $0 != "=" }.uppercased() }.filter { !$0.isEmpty }
    #if arch(arm64)
      // Windows adds this one there, as the check of what it is given shows below.
      names.removeAll { $0 == "PROCESSOR_ARCHITECTURE" }
    #endif
    XCTAssertTrue(try lines(output).contains("A=é 1"))
    XCTAssertEqual(Set(names), ["SYSTEMROOT", "PATH", "B", "A", "C"])
    XCTAssertEqual(Launch.block([line("b=2"), line("A=1")]), Array("A=1\0b=2\0\0".utf16))
    XCTAssertEqual(Launch.block([]), [0, 0])
  }

  func testAVariableForTheProgram() throws {
    XCTAssertNil(Launch.value(of: "SECRET_TEST_MISSING"))
    try Launch.set("SECRET_TEST", to: "made-up é")
    XCTAssertEqual(Launch.value(of: "secret_test").map { String(cString: $0) }, "made-up é")
    let output = native(folder.appendingPathComponent("variables"))
    XCTAssertEqual(try Launch.run([check(), "variables", output]), 0)
    XCTAssertTrue(try lines(output).contains("SECRET_TEST=made-up é"))
    XCTAssertThrowsError(try Launch.set("", to: "a"))
    XCTAssertThrowsError(try Launch.set("A=B", to: "a"))
  }

  func testFinding() throws {
    let program = try place("one/tool.exe"), batch = try place("two/tool.cmd"),
      dotted = try place("two/tool.1.bat")
    let script = try place("two/script.ps1")
    let one = native(folder.appendingPathComponent("one")), two = native(folder.appendingPathComponent("two"))
    func find(_ name: String, _ search: String) throws -> String {
      try Launch.find(name, search).lowercased()
    }
    XCTAssertEqual(try find("tool", "\(one);\(two)"), program.lowercased())
    XCTAssertEqual(try find("tool", "\(two);\(one)"), batch.lowercased())
    XCTAssertEqual(try find("TOOL.EXE", "\(two);\(one)"), program.lowercased())
    XCTAssertEqual(try find("tool.1", " \"\(two)\\\" ;"), dotted.lowercased())
    XCTAssertEqual(try find(String(program.dropLast(4)), ""), program.lowercased())
    XCTAssertThrowsError(try find("script", two))
    XCTAssertThrowsError(try find(script, "")) { XCTAssertTrue("\($0)".contains("powershell"), "\($0)") }
    XCTAssertThrowsError(try find("", one))
    XCTAssertThrowsError(try find(one, ""), "a folder")
  }

  /// Windows itself would look there first.
  func testNothingComesFromTheCurrentFolderByItself() throws {
    let former = FileManager.default.currentDirectoryPath
    defer { _ = FileManager.default.changeCurrentDirectoryPath(former) }
    let program = try place("planted.exe")
    _ = try place("bin/planted2.exe")
    XCTAssertTrue(FileManager.default.changeCurrentDirectoryPath(folder.path))
    for search in ["", ".", ";;", "bin", ".\\bin", "\\", "C:"] {
      XCTAssertThrowsError(try Launch.find("planted", search), search)
      XCTAssertThrowsError(try Launch.find("planted2", search), search)
    }
    XCTAssertEqual(
      Workspace(named: try Launch.find(".\\planted", "")).path, Workspace(named: program).path)
  }

  func testWhoStartedThis() { XCTAssertGreaterThan(VaultWindows.Caller.parent, 0) }
}

final class UserFileTests: XCTestCase {
  private var folder: URL!
  override func setUpWithError() throws {
    folder = temporaryFolder()
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
  }
  override func tearDown() { try? FileManager.default.removeItem(at: folder) }
  private func path(_ name: String) -> String { native(folder.appendingPathComponent(name)) }

  func testNames() {
    for (name, full) in [
      ("C:\\a\\..\\b", "C:\\b"), ("C:/a/b", "C:\\a\\b"), ("\\\\server\\share\\a", "\\\\server\\share\\a"),
    ] { XCTAssertEqual(UserPath.absolute(name), full) }
    for name in ["", "NUL", "\\\\.\\pipe\\x", "\\\\?\\C:\\a", "a\0b"] {
      XCTAssertNil(UserPath.absolute(name), name)
    }
    XCTAssertEqual(UserPath.long("C:\\a"), "\\\\?\\C:\\a")
    XCTAssertEqual(UserPath.long("\\\\server\\a"), "\\\\?\\UNC\\server\\a")
    for path in ["C:\\a", "\\\\server\\a"] { XCTAssertEqual(UserPath.short(UserPath.long(path)), path) }
    XCTAssertEqual(UserPath.split("C:\\a").folder, "C:\\")
    XCTAssertEqual(UserPath.split("C:\\a\\b").folder, "C:\\a")
  }

  func testFilesAndFolders() throws {
    let file = path("file")
    XCTAssertTrue(UserFiles.isMissing(file))
    try Data(count: 10).write(to: URL(fileURLWithPath: file))
    XCTAssertFalse(UserFiles.isMissing(file))
    XCTAssertTrue(UserFiles.isRegular(file, upTo: 10))
    XCTAssertFalse(UserFiles.isRegular(file, upTo: 9))
    XCTAssertFalse(UserFiles.isRegular("NUL", upTo: 10))
    XCTAssertFalse(UserFiles.isRegular(native(folder), upTo: 10))
    XCTAssertTrue(UserFiles.canList(native(folder)))
    XCTAssertFalse(UserFiles.canList(file))
    XCTAssertFalse(UserFiles.remove(native(folder)), "a folder is not a file")
    XCTAssertTrue(UserFiles.remove(file))
    XCTAssertTrue(UserFiles.isMissing(file))
  }

  func testAFolderIsRecognised() throws {
    let real = path("real"), link = path("link")
    try FileManager.default.createDirectory(atPath: real, withIntermediateDirectories: false)
    try windows("cmd", "/c", "mklink", "/J", link, real)
    let workspace = Workspace(named: link)
    XCTAssertTrue(workspace.path.hasSuffix("\\real"), workspace.path)
    XCTAssertEqual(Workspace(named: link.uppercased()), workspace)
    XCTAssertEqual(Workspace.State(workspace), .present)
    XCTAssertEqual(
      Workspace.State(Workspace(path: workspace.path, device: 0, inode: workspace.inode + 1)), .replaced)
    let below = Workspace(named: link + "\\gone\\deeper")
    XCTAssertEqual(below.path, workspace.path + "\\gone\\deeper")
    XCTAssertEqual(Workspace.State(below), .gone)

    let former = FileManager.default.currentDirectoryPath
    XCTAssertTrue(FileManager.default.changeCurrentDirectoryPath(link))
    XCTAssertEqual(try Workspace.current(), workspace)
    XCTAssertTrue(FileManager.default.changeCurrentDirectoryPath(former))

    try FileManager.default.removeItem(atPath: real)
    XCTAssertEqual(Workspace.State(workspace), .gone)
    try Data().write(to: URL(fileURLWithPath: real))
    XCTAssertEqual(Workspace.State(workspace), .replaced)
  }

  func testABackupNeverReplacesAFile() throws {
    let target = try Backup.target(path("backup"))
    try Backup.write(Data("new".utf8), to: target) { $0 == Data("new".utf8) }
    XCTAssertEqual(try Backup.read(target.path), Data("new".utf8))
    XCTAssertThrowsError(try Backup.write(Data("other".utf8), to: target) { _ in true })
    XCTAssertThrowsError(try Backup.write(Data("other".utf8), to: Backup.target(path("b"))) { _ in false })
    XCTAssertEqual(try Backup.read(target.path), Data("new".utf8))
    XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: native(folder)), ["backup"])
    XCTAssertEqual(Backup.fullPath(target.path)?.hasSuffix("\\backup"), true)
    XCTAssertThrowsError(try Backup.target(path("backup"))) {
      XCTAssertTrue("\($0)".contains("already exists"), "\($0)")
    }
    // Only this user, the system and administrators.
    let access = try windows("icacls", native(target))
    XCTAssertFalse(access.contains("(I)"), access)
    XCTAssertEqual(access.components(separatedBy: ":(").count, 4, access)
    XCTAssertEqual(access.components(separatedBy: ":(F)").count, 4, access)
  }

  func testWhereNoBackupGoes() throws {
    for (name, reason) in [
      ("", "plain"), ("-x", "starts with -"), (path("a:b"), "plain"), (path("NUL.txt"), "plain"),
      (path("a\u{202E}b"), "plain"), (path("no\\backup"), "does not exist"),
    ] {
      XCTAssertThrowsError(try Backup.target(name), name) {
        XCTAssertTrue("\($0)".contains(reason), "\(name): \($0)")
      }
    }
    XCTAssertThrowsError(try Backup.read("NUL"))
    XCTAssertThrowsError(try Backup.read(native(folder)))
  }
}

final class HistoryTests: XCTestCase {
  override func setUp() { Audit.folder = "secret-test-\(UUID())" }
  override func tearDown() { try? FileManager.default.removeItem(at: Audit.directory) }

  func testItKeepsWhatHappened() throws {
    XCTAssertFalse(Audit.hasHistory)
    XCTAssertEqual(try Audit.history(), Data())
    let audit = Audit()
    try audit.begin("get", "made-up/entry", native: false)
    audit.finish("approved")
    let lines = String(decoding: try Audit.history(), as: UTF8.self).split(separator: "\n")
    XCTAssertEqual(
      lines.map { $0.split(separator: " ").dropFirst().joined(separator: " ") },
      [
        "get made-up/entry attempt", "get made-up/entry approved",
      ])
    XCTAssertThrowsError(try audit.begin("get", "a\nb", native: false))
    XCTAssertTrue(Audit.hasHistory)
    try Audit.deleteHistory()
    XCTAssertFalse(Audit.hasHistory)
  }

  func testNobodyElseMayReadIt() throws {
    try Audit().begin("get", "made-up/entry", native: false)
    let file = native(Audit.path)
    try windows("icacls", file, "/grant", "*S-1-5-32-545:R")
    XCTAssertThrowsError(try Audit.history()) { XCTAssertEqual("\($0)", "Unsafe audit log") }
    XCTAssertThrowsError(try Audit().begin("get", "made-up/entry", native: false))
    try windows("icacls", file, "/remove", "*S-1-5-32-545")
    try windows("icacls", native(Audit.directory), "/grant", "*S-1-5-32-545:R")
    XCTAssertThrowsError(try Audit.history()) { XCTAssertTrue("\($0)".contains("Unsafe folder"), "\($0)") }
  }

  func testOneChangeAtATime() throws {
    let lock = try ChangeLock.take(tries: 1)
    XCTAssertThrowsError(try ChangeLock.take(tries: 2)) {
      XCTAssertTrue("\($0)".contains("Another secret command"), "\($0)")
    }
    win_close(lock)
    win_close(try ChangeLock.take(tries: 1))
  }
}
