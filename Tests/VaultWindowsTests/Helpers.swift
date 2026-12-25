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
  import WindowsCalls

  /// Another program that has a file open. `sharing` is what it still lets others do.
  func hold(_ file: URL, sharing: Int32 = 0) throws -> HANDLE {
    let path = Array(native(file).utf16) + [0]
    let handle = CreateFileW(path, DWORD(0x8000_0000), DWORD(sharing), nil, DWORD(3), 0, nil)
    guard let handle, handle != INVALID_HANDLE_VALUE else { throw Failure("Cannot hold the file") }
    return handle
  }
  func letGo(_ handle: HANDLE) { CloseHandle(handle) }

  /// Windows' question whether a provider can use RSA, answered as the provider of real security chips does
  /// (seen on Windows 11 for ARM): it refuses NCRYPT_SILENT_FLAG there with NTE_BAD_FLAGS. The software
  /// provider, which the tests use in place of a chip, accepts it and would hide such a mistake.
  enum StrictProvider {
    private typealias Ask = @convention(c) (UInt, UnsafePointer<UInt16>?, UInt32) -> Int32
    private static var windows: Ask?
    private static var asked = 0

    /// Returns how often `work` asked.
    static func run(_ work: () throws -> Void) throws -> Int {
      let place = try imported("NCryptIsAlgSupported", from: "ncrypt.dll", by: win_key_available)
      let former = place.pointee
      windows = unsafeBitCast(former, to: Ask.self)
      asked = 0
      let strict: Ask = { provider, algorithm, flags in
        StrictProvider.asked += 1
        let silent: UInt32 = 0x40
        return flags & silent != 0
          ? Int32(bitPattern: 0x8009_0009) : StrictProvider.windows!(provider, algorithm, flags)
      }
      try write(unsafeBitCast(strict, to: UInt.self), to: place)
      defer { try? write(former, to: place) }
      try work()
      return asked
    }

    private static func write(_ value: UInt, to place: UnsafeMutablePointer<UInt>) throws {
      var old: DWORD = 0
      guard VirtualProtect(place, 8, DWORD(PAGE_READWRITE), &old) else { throw Failure("Cannot change it") }
      place.pointee = value
      VirtualProtect(place, 8, old, &old)
    }

    /// Where the program that contains `code` keeps the address of a function from another library.
    private static func imported(
      _ name: String, from library: String, by code: @convention(c) (UnsafePointer<UInt16>?) -> UInt32
    ) throws -> UnsafeMutablePointer<UInt> {
      var module: HMODULE?
      let fromAddress: DWORD = 4, unchanged: DWORD = 2
      let address = unsafeBitCast(code, to: UnsafePointer<UInt16>.self)
      guard GetModuleHandleExW(fromAddress | unchanged, address, &module), let module else {
        throw Failure("No program has this code")
      }
      let base = UnsafeMutableRawPointer(module)
      func number(_ offset: Int) -> Int { Int(base.load(fromByteOffset: offset, as: UInt32.self)) }
      func text(_ offset: Int) -> String {
        String(cString: (base + offset).assumingMemoryBound(to: CChar.self))
      }
      // The list of libraries, as documented for the PE format of 64-bit programs.
      var entry = number(number(0x3c) + 24 + 120)
      while number(entry + 12) != 0 {
        defer { entry += 20 }
        guard text(number(entry + 12)).lowercased() == library else { continue }
        let names = number(entry), addresses = number(entry + 16)
        var index = 0
        while case let one = base.load(fromByteOffset: names + index * 8, as: UInt64.self), one != 0 {
          // The highest bit means that it has a number and no name.
          if one >> 63 == 0, text(Int(one) + 2) == name {
            return (base + addresses + index * 8).assumingMemoryBound(to: UInt.self)
          }
          index += 1
        }
      }
      throw Failure("\(name) is not used")
    }
  }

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
