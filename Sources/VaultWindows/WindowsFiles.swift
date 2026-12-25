import Foundation
import VaultCore
import WindowsCalls

/// A vault's files on Windows. Everything is checked on the open file, so nothing can be swapped between
/// the check and the use.
package struct WindowsFiles: Files {
  /// Whose files are accepted, beside those of Windows itself and of administrators.
  let owner: String
  /// How often something is tried again while another program, such as an antivirus program, has the file
  /// open. 50 milliseconds lie between two tries.
  var tries = 40

  package init() throws { owner = try ServiceAccount.current() }
  /// For an administrator, who may read the files of the service.
  init(owner: String) { self.owner = owner }

  /// Nobody else gets any access, whatever the folder above allows. Files inherit it from a folder.
  private var folderAccess: String {
    "O:\(owner)D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;\(owner))"
  }
  private var fileAccess: String { "O:\(owner)D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;\(owner))" }

  // MARK: Names

  /// Windows gives some names a meaning of their own, also with an extension.
  static func isAllowed(_ name: String) -> Bool {
    guard !name.isEmpty, name.utf16.count <= 200, name.last != ".", name.last != " ",
      // A colon would lead to a hidden second content of a file.
      !name.unicodeScalars.contains(where: { $0.value < 32 || "<>:\"/\\|?*".unicodeScalars.contains($0) })
    else { return false }
    var base = name.prefix { $0 != "." }.uppercased()
    while base.last == " " { base.removeLast() }
    if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(base) { return false }
    guard base.count == 4, base.hasPrefix("COM") || base.hasPrefix("LPT") else { return true }
    return !"0123456789¹²³".contains(base.last!)
  }

  /// The full path in the form that Windows uses exactly as it is, without its rules for short paths.
  static func path(_ file: URL) throws -> String {
    var path = file.path.replacingOccurrences(of: "/", with: "\\")
    if path.hasPrefix("\\"), path.dropFirst(2).first == ":" { path.removeFirst() }
    while path.hasSuffix("\\") { path.removeLast() }
    let parts = path.split(separator: "\\", omittingEmptySubsequences: false)
    guard parts.count > 1, parts[0].count == 2, parts[0].last == ":", parts[0].first!.isLetter,
      parts.dropFirst().allSatisfy({ isAllowed(String($0)) })
    else { throw Failure("Unsafe file name") }
    return "\\\\?\\" + path
  }

  // MARK: Open files

  private final class Handle {
    private let handle: win_handle
    init(_ handle: win_handle) { self.handle = handle }
    deinit { win_close(handle) }
    /// Otherwise Swift could close it while Windows still works with it.
    func use(_ work: (win_handle) -> UInt32) -> UInt32 { withExtendedLifetime(self) { work(handle) } }
  }

  /// Another program has the file open, and will probably close it soon.
  private static func isInUse(_ error: UInt32) -> Bool {
    [win_in_use, win_locked_part].contains(Int(error))
  }
  private static func isMissing(_ error: UInt32) -> Bool {
    [win_missing, win_no_folder].contains(Int(error))
  }
  private static func exists(_ error: UInt32) -> Bool {
    [win_file_exists, win_already_exists].contains(Int(error))
  }

  /// `changing` for renaming and deleting, where Windows calls an open file "access denied".
  private func again(changing: Bool = false, _ work: () -> UInt32) -> UInt32 {
    var error = work()
    for _ in 1..<max(tries, 2) {
      guard Self.isInUse(error) || changing && error == UInt32(win_denied) else { break }
      Thread.sleep(forTimeInterval: 0.05)
      error = work()
    }
    return error
  }

  private func open(_ file: URL, _ purpose: win_purpose) throws -> Handle? {
    try tryOpen(file, purpose).handle
  }

  private func tryOpen(_ file: URL, _ purpose: win_purpose) throws -> (error: UInt32, handle: Handle?) {
    let path = wide(try Self.path(file)), access = wide(fileAccess)
    var handle: win_handle?
    let error = again { win_open(path, purpose, access, &handle) }
    return (error, error == 0 ? handle.map(Handle.init) : nil)
  }

  /// A question that Windows cannot answer now says nothing about the file, so it is not `Damaged`.
  private func ask(_ handle: Handle, _ work: (win_handle) -> UInt32) throws {
    guard handle.use(work) == 0 else { throw Failure("Cannot read a service file") }
  }

  private func describe(_ handle: Handle) throws -> win_file {
    var info = win_file()
    try ask(handle) { win_describe($0, &info) }
    return info
  }

  /// Windows finds `a.json` also as `A.JSON` or under its short name. Only the exact name counts, so that
  /// two names never lead to one file.
  private func hasName(_ handle: Handle, of file: URL) throws -> Bool {
    var path = [UInt16](repeating: 0, count: 32_768)
    try ask(handle) { win_real_path($0, &path, UInt32(path.count)) }
    let name = path.prefix { $0 != 0 }.split(separator: UInt16(UInt8(ascii: "\\"))).last ?? []
    return name.elementsEqual(file.lastPathComponent.utf16)
  }

  private func isPrivate(_ handle: Handle) throws -> Bool {
    var isPrivate: Int32 = 0
    try ask(handle) { win_is_private($0, wide(owner), &isPrivate) }
    return isPrivate != 0
  }

  @discardableResult
  private func verify(_ handle: Handle, _ file: URL) throws -> win_file {
    let info = try describe(handle)
    guard info.is_special == 0, info.is_folder == 0, info.links == 1, try isPrivate(handle),
      try hasName(handle, of: file)
    else { throw Damaged() }
    return info
  }

  private func openFolder(_ folder: URL) throws -> Handle {
    guard let handle = try open(folder, win_read), let info = try? describe(handle), info.is_folder != 0,
      info.is_special == 0, try isPrivate(handle), try hasName(handle, of: folder)
    else { throw Failure("Unsafe service folder") }
    return handle
  }

  private func read(_ handle: Handle, limit: Int) -> Data? {
    var data = Data()
    var buffer = [UInt8](repeating: 0, count: 65_536)
    while data.count < limit {
      var count: UInt32 = 0
      let wanted = UInt32(min(buffer.count, limit - data.count))
      guard handle.use({ win_read_some($0, &buffer, wanted, &count) }) == 0 else { return nil }
      if count == 0 { break }
      data.append(contentsOf: buffer.prefix(Int(count)))
    }
    return data
  }

  private func write(_ data: Data, to handle: Handle) -> Bool {
    data.isEmpty
      || data.withUnsafeBytes { bytes in
        handle.use { win_write_all($0, bytes.baseAddress, UInt32(bytes.count)) }
      } == 0
  }

  // MARK: For the vault

  package func makeFolder(_ folder: URL) throws {
    let error = win_make_folder(wide(try Self.path(folder)), wide(folderAccess))
    if error == 0 {
      // The folder above the first one belongs to Windows, which does not let the service flush it.
      let above = folder.deletingLastPathComponent()
      if (try? checkFolder(above)) != nil { try flush(above) }
    } else if !Self.exists(error) {
      throw Failure("Cannot create the service folder")
    }
    try checkFolder(folder)
  }

  package func checkFolder(_ folder: URL) throws { _ = try openFolder(folder) }

  package func list(_ folder: URL) throws -> [String] {
    final class Names { var all: [String] = [] }
    let names = Names()
    let error = try openFolder(folder).use {
      win_list($0, Unmanaged.passUnretained(names).toOpaque()) { context, name, length in
        let name = String(decoding: UnsafeBufferPointer(start: name, count: Int(length)), as: UTF16.self)
        if name == "." || name == ".." { return }
        Unmanaged<Names>.fromOpaque(context!).takeUnretainedValue().all.append(name)
      }
    }
    guard error == 0 else { throw Failure("Cannot read a service folder") }
    return names.all
  }

  package func state(_ file: URL) -> FileState? {
    guard let (error, handle) = try? tryOpen(file, win_look), !Self.isMissing(error) else { return nil }
    var info = win_file()
    if let handle, let known = try? describe(handle), let hasName = try? hasName(handle, of: file) {
      guard hasName else { return nil }
      info = known
    } else if let folder = try? openFolder(file.deletingLastPathComponent()) {
      // Nobody may open the file, but its folder still knows it.
      let error = folder.use { win_find($0, wide(file.lastPathComponent), &info) }
      if Self.isMissing(error) { return nil }
    }
    // If Windows says nothing at all, something is still there. It must not look like nothing.
    func time(_ time: Int64) -> [Int] {
      // Seconds between 1601 and 1970.
      [Int(time / 10_000_000) - 11_644_473_600, Int(time % 10_000_000) * 100]
    }
    // A new owner or new permissions change the last time, so they need no place of their own.
    return FileState(
      file: info.number, mode: info.attributes, links: UInt64(info.links), owner: 0, size: info.size,
      modified: time(info.modified), changed: time(info.changed))
  }

  package func read(_ file: URL, limit: Int) throws -> Data {
    guard let handle = try open(file, win_read) else { throw Failure("Cannot read a service file") }
    guard try verify(handle, file).size <= limit else { throw Damaged() }
    guard let data = read(handle, limit: limit) else { throw Failure("Cannot read a service file") }
    return data
  }

  package func write(
    _ data: Data, to file: URL, replacing: Bool, reached: (SaveStep) throws -> Void
  ) throws {
    let folder = file.deletingLastPathComponent()
    let temporary = folder.appendingPathComponent(".tmp-\(UUID().uuidString)")
    let from = wide(try Self.path(temporary)), to = wide(try Self.path(file))
    // Afterwards it has the other name, unless something failed.
    defer { if state(temporary) != nil { try? delete(temporary) } }
    try create(data, at: temporary)
    try reached(.written)
    // Windows would keep the old upper and lower case.
    if replacing, let old = try open(file, win_look), try !hasName(old, of: file) {
      throw Failure("Cannot write a service file")
    }
    let error = again(changing: true) { win_move(from, to, replacing ? 1 : 0) }
    guard error == 0 else {
      throw Failure(Self.exists(error) ? "That name already exists" : "Cannot write a service file")
    }
    try reached(.placed)
    do { try flush(folder) } catch {
      throw Failure("Saved, but it may not survive a power failure. Check it before continuing")
    }
  }

  /// Has closed the file when it returns, so that it can be renamed.
  private func create(_ data: Data, at file: URL) throws {
    guard let handle = try open(file, win_new), write(data, to: handle), handle.use(win_flush_now) == 0 else {
      throw Failure("Cannot write a service file")
    }
  }

  package func place(_ data: Data, to file: URL) throws {
    guard let handle = try open(file, win_place) else { throw Failure("Cannot write a service file") }
    try verify(handle, file)
    guard handle.use(win_empty) == 0, write(data, to: handle), handle.use(win_flush_now) == 0 else {
      throw Failure("Cannot write a service file")
    }
  }

  package func sync(_ folder: URL) throws {
    for name in try list(folder) {
      let item = folder.appendingPathComponent(name)
      if (try? checkFolder(item)) != nil { try sync(item) }
    }
    try flush(folder)
  }

  package func salvage(_ file: URL, limit: Int) -> Data {
    guard let handle = try? open(file, win_read), let info = try? describe(handle),
      info.is_special == 0, info.is_folder == 0
    else { return Data() }
    return read(handle, limit: limit) ?? Data()
  }

  package func append(_ data: Data, to file: URL) throws {
    guard let handle = try open(file, win_append) else { throw Failure("Cannot open the service history") }
    try verify(handle, file)
    guard write(data, to: handle) else { throw Failure("Cannot write the service history") }
  }

  package func rename(_ file: URL, to new: URL) throws {
    let from = wide(try Self.path(file)), to = wide(try Self.path(new))
    guard again(changing: true, { win_move(from, to, 1) }) == 0 else {
      throw Failure("Cannot open the service history")
    }
  }

  package func delete(_ file: URL) throws {
    let path = wide(try Self.path(file))
    // Windows would also delete a file whose name differs only in upper and lower case.
    guard state(file) != nil, again(changing: true, { win_delete(path) }) == 0 else {
      throw Failure("Cannot delete a service file")
    }
  }

  package func removeFolder(_ folder: URL) throws {
    let path = wide(try Self.path(folder))
    guard again(changing: true, { win_remove_folder(path) }) == 0 else {
      throw Failure("Cannot delete a service folder")
    }
  }

  package func flush(_ item: URL) throws {
    guard let handle = try open(item, win_flush), try describe(handle).is_special == 0,
      handle.use(win_flush_now) == 0
    else { throw Failure("Cannot save a service folder") }
  }
}
