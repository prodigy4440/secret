import Foundation
import VaultTesting

@testable import VaultCore
@testable import VaultLinux

/// Stands in for the tools of libfido2 and the keys that they find. Integration/linux-approval/test.sh uses the real
/// ones.
final class PretendTools: @unchecked Sendable {
  typealias Answer = (status: Int32, output: String, errors: String)

  let folder: URL
  private let lock = NSLock()
  private var plugged: [(device: String, key: SoftwareAuthenticator)] = []
  private var calls: [[String]] = []
  private var isDone = false
  /// Replaces the answer of a key. Nil lets it answer as usual.
  var instead: (_ arguments: [String], _ input: [String]) -> Answer? = { _, _ in nil }
  /// Devices that are certainly no security keys.
  var others: Set<String> = []
  /// False while nobody touches it.
  var isTouched = true

  init(_ keys: SoftwareAuthenticator...) throws {
    folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    let script = """
      #!/bin/sh
      cd '\(folder.path)'
      cat > $$.in
      echo "$(basename "$0") $*" > $$.new
      mv $$.new $$.arguments
      until [ -e $$.status ]; do sleep 0.01; done
      cat $$.errors >&2
      cat $$.output
      exit $(cat $$.status)

      """
    for name in ["list", "sign", "create"] {
      let file = folder.appendingPathComponent(name)
      try script.write(to: file, atomically: true, encoding: .utf8)
      chmod(file.path, 0o755)
    }
    plug(keys)
    Thread { [weak self] in while self?.serve() == true { usleep(5000) } }.start()
  }

  func remove() {
    lock.withLock { isDone = true }
    try? FileManager.default.removeItem(at: folder)
  }

  var tools: SecurityKeyTools {
    func tool(_ name: String) -> SystemTool {
      SystemTool(unchecked: folder.appendingPathComponent(name).path)
    }
    var tools = SecurityKeyTools(list: tool("list"), sign: tool("sign"), create: tool("create"))
    // The pretend devices are not real nodes, so stand in for the character-device check.
    tools.exists = { path in self.lock.withLock { self.plugged.contains { $0.device == path } } }
    // Longer than any computer needs, so that a busy one fails no test. The watchdog of the tests ends a hang.
    tools.patience = 600
    tools.isSomethingElse = { self.others.contains($0) }
    return tools
  }
  func plug(_ keys: [SoftwareAuthenticator]) {
    lock.withLock { plugged = keys.enumerated().map { ("/dev/hidraw\($0.offset + 3)", $0.element) } }
  }
  /// The arguments of every call that needed a touch.
  var touches: [[String]] { lock.withLock { calls.filter { $0[0] != "list" && !$0.contains("up=false") } } }

  private func serve() -> Bool {
    guard !lock.withLock({ isDone }) else { return false }
    let files = (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []
    for file in files where file.hasSuffix(".arguments") {
      let number = String(file.dropLast(".arguments".count))
      func read(_ kind: String) -> String {
        (try? String(contentsOf: folder.appendingPathComponent("\(number).\(kind)"), encoding: .utf8)) ?? ""
      }
      let arguments = read("arguments").split(whereSeparator: \.isWhitespace).map(String.init)
      let input = read("in").split(separator: "\n").map(String.init)
      let isSilent = arguments[0] == "list" || arguments.contains("up=false")
      guard isSilent || isTouched else { continue }
      lock.withLock { calls.append(arguments) }
      let answer = instead(arguments, input) ?? self.answer(arguments, input)
      func write(_ text: String, _ kind: String) {
        try? text.write(
          to: folder.appendingPathComponent("\(number).\(kind)"), atomically: true, encoding: .utf8)
      }
      try? FileManager.default.removeItem(at: folder.appendingPathComponent(file))
      write(answer.output, "output")
      write(answer.errors, "errors")
      write("\(answer.status)", "status")
    }
    return true
  }

  func answer(_ arguments: [String], _ input: [String]) -> Answer {
    let keys = lock.withLock { plugged }
    if arguments[0] == "list" {
      let lines = keys.map { "\($0.device): vendor=0x1050, product=0x0407 (Yubico YubiKey)\n" }
      return (0, lines.joined(), "")
    }
    guard let key = keys.first(where: { $0.device == arguments.last })?.key else {
      return (1, "", "fido2-assert: fido_dev_open \(arguments.last ?? ""): FIDO_ERR_INTERNAL\n")
    }
    func print(_ data: Data) -> String {
      let head =
        data.count < 256
        ? [0x58, UInt8(data.count)] : [0x59, UInt8(data.count >> 8), UInt8(data.count & 0xff)]
      return (Data(head) + data).base64EncodedString()
    }
    if arguments[0] == "create" {
      let lines = [
        input[0], input[1], "packed", print(key.create()), key.credential.base64EncodedString(), "AAAA",
      ]
      return (0, lines.joined(separator: "\n") + "\n", "")
    }
    guard input[2] == key.credential.base64EncodedString() else {
      return (1, "", "fido2-assert: fido_dev_get_assert: FIDO_ERR_NO_CREDENTIALS\n")
    }
    let flags = key.flags
    if arguments.contains("up=false") { key.flags = 0 }
    defer { key.flags = flags }
    let signed = try! key.sign(clientDataHash: Data(base64Encoded: input[0])!)
    let lines = [input[0], input[1], print(signed.authenticatorData), signed.signature.base64EncodedString()]
    return (0, lines.joined(separator: "\n") + "\n", "")
  }
}
