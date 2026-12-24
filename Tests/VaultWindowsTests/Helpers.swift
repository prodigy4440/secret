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
#else
  func hold(_ file: URL, sharing: Int32 = 0) throws -> Int { 0 }
  func letGo(_ handle: Int) {}
  func openPipe(_ name: String) throws -> Int { 0 }
  func write(_ bytes: [UInt8], to handle: Int) -> Bool { false }
#endif
