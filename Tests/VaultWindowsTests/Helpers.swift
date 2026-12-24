import Foundation
import VaultCore
import XCTest

@testable import VaultWindows

/// Runs a program of Windows and returns what it prints.
@discardableResult
func windows(_ program: String, _ arguments: String...) throws -> String {
  let process = Process(), output = Foundation.Pipe()
  process.executableURL = URL(fileURLWithPath: "C:\\Windows\\System32\\\(program).exe")
  process.arguments = arguments
  process.standardOutput = output
  process.standardError = output
  try process.run()
  let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
  process.waitUntilExit()
  guard process.terminationStatus == 0 else { throw Failure("\(program): \(text)") }
  return text
}

func native(_ file: URL) -> String { file.withUnsafeFileSystemRepresentation { String(cString: $0!) } }

func temporaryFolder() -> URL {
  FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
}

func eventually(_ seconds: TimeInterval = 10, _ condition: () -> Bool) -> Bool {
  let end = Date().addingTimeInterval(seconds)
  while !condition() {
    if Date() > end { return false }
    Thread.sleep(forTimeInterval: 0.02)
  }
  return true
}

#if os(Windows)
  import WinSDK

  /// Another program that has a file open. `sharing` is what it still lets others do.
  func hold(_ file: URL, sharing: Int32 = 0) throws -> HANDLE {
    let path = Array(native(file).utf16) + [0]
    let handle = CreateFileW(path, DWORD(0x8000_0000), DWORD(sharing), nil, DWORD(3), 0, nil)
    guard let handle, handle != INVALID_HANDLE_VALUE else { throw Failure("Cannot hold the file") }
    return handle
  }
  func letGo(_ handle: HANDLE) { CloseHandle(handle) }

  /// A connection of a program that does not use this one's code.
  func openPipe(_ name: String) throws -> HANDLE {
    let handle = CreateFileW(Array(name.utf16) + [0], DWORD(0xC000_0000), 0, nil, DWORD(3), 0, nil)
    guard let handle, handle != INVALID_HANDLE_VALUE else { throw Failure("Cannot connect") }
    return handle
  }
  /// Also writes nothing, which is still a message to Windows.
  func write(_ bytes: [UInt8], to handle: HANDLE) -> Bool {
    var count: DWORD = 0
    return WriteFile(handle, bytes, DWORD(bytes.count), &count, nil)
  }

  /// The tests get a console of their own, whatever started them.
  final class TestConsole {
    private let console: HANDLE
    private let former = GetStdHandle(STD_INPUT_HANDLE)
    private var isOpen = true

    init() throws {
      func open() -> HANDLE? {
        CreateFileW(
          Array("CONIN$".utf16) + [0], DWORD(0xC000_0000), DWORD(FILE_SHARE_READ | FILE_SHARE_WRITE), nil,
          DWORD(3), 0, nil)
      }
      if let console = open(), console != INVALID_HANDLE_VALUE {
        self.console = console
      } else {
        // An error only means that there is one already.
        AllocConsole()
        guard let console = open(), console != INVALID_HANDLE_VALUE else { throw Failure("No console") }
        self.console = console
      }
      SetConsoleMode(console, usual)
      SetStdHandle(STD_INPUT_HANDLE, console)
    }
    /// Lines, shown while they are typed, and Ctrl-C.
    private let usual: DWORD = 0x7

    func close() {
      guard isOpen else { return }
      isOpen = false
      // Something that is certainly not a console.
      SetStdHandle(STD_INPUT_HANDLE, former)
      CloseHandle(console)
    }

    var showsWhatIsTyped: Bool {
      var mode: DWORD = 0
      return GetConsoleMode(console, &mode) && mode & 0x4 != 0
    }

    /// Runs `work` and types while it waits. If `hidden`, only once the console no longer shows it.
    func type<T>(_ text: String, hidden: Bool = true, _ work: @escaping () throws -> T) -> Result<T, Error> {
      nonisolated(unsafe) let own = self
      let done = DispatchSemaphore(value: 0)
      Thread {
        if hidden { XCTAssertTrue(eventually { !own.showsWhatIsTyped }, "it shows what is typed") }
        // What was typed before is thrown away first.
        Thread.sleep(forTimeInterval: 0.3)
        for unit in text.utf16 { for isDown in [true, false] { own.press(unit, isDown) } }
        done.signal()
      }.start()
      let result = Result { try work() }
      done.wait()
      FlushConsoleInputBuffer(console)
      return result
    }
    private func press(_ unit: UInt16, _ isDown: Bool) {
      var event = INPUT_RECORD(), count: DWORD = 0
      event.EventType = WORD(KEY_EVENT)
      event.Event.KeyEvent.bKeyDown = WindowsBool(isDown)
      event.Event.KeyEvent.wRepeatCount = 1
      event.Event.KeyEvent.wVirtualKeyCode = unit == 13 ? 13 : 0
      event.Event.KeyEvent.uChar.UnicodeChar = unit
      WriteConsoleInputW(console, &event, 1, &count)
    }
  }

  private func clipboard<T>(_ format: UINT, _ read: (UnsafeMutableRawPointer) -> T) -> T? {
    guard eventually(5, { OpenClipboard(nil) }) else { return nil }
    defer { CloseClipboard() }
    guard let memory = GetClipboardData(format), let place = GlobalLock(memory) else { return nil }
    defer { GlobalUnlock(memory) }
    return read(place)
  }
  func clipboardText() -> String? {
    clipboard(UINT(CF_UNICODETEXT)) {
      String(decodingCString: $0.assumingMemoryBound(to: UInt16.self), as: UTF16.self)
    }
  }
  func clipboardNumber(_ format: String) -> UInt32? {
    clipboard(RegisterClipboardFormatW(Array(format.utf16) + [0])) { $0.load(as: UInt32.self) }
  }
#else
  func hold(_ file: URL, sharing: Int32 = 0) throws -> Int { 0 }
  func letGo(_ handle: Int) {}
  func openPipe(_ name: String) throws -> Int { 0 }
  func write(_ bytes: [UInt8], to handle: Int) -> Bool { false }
  final class TestConsole {
    init() throws {}
    func close() {}
    var showsWhatIsTyped: Bool { true }
    func type<T>(_ text: String, hidden: Bool = true, _ work: @escaping () throws -> T) -> Result<T, Error> {
      Result { try work() }
    }
  }
  func clipboardText() -> String? { nil }
  func clipboardNumber(_ format: String) -> UInt32? { nil }
#endif
