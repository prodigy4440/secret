// swift-tools-version: 5.9
import PackageDescription

// macOS uses CryptoKit and downloads nothing. Other systems use the same functions from Swift Crypto,
// and build only the shared part.
#if os(macOS)
  let dependencies: [Package.Dependency] = []
  let crypto: [Target.Dependency] = []
  let system: [Target] = [
    .target(name: "Prompt"),
    // Keychain, Touch ID, the security chip and the isolated service.
    .target(name: "VaultMac", dependencies: ["Prompt", "VaultCore"]),
    .executableTarget(name: "secret", dependencies: ["Prompt", "VaultCore", "VaultMac"]),
    .testTarget(
      name: "secretTests", dependencies: ["secret", "VaultCore", "VaultMac", "VaultTesting"]),
  ]
  let macTests: [Target.Dependency] = ["VaultMac"]
#else
  let dependencies: [Package.Dependency] = [
    // 5.4.0
    .package(
      url: "https://github.com/apple/swift-crypto.git",
      revision: "df01f95c89b1e93435419ed15ffd51c9d98293db")
  ]
  let crypto: [Target.Dependency] = [.product(name: "Crypto", package: "swift-crypto")]
  #if os(Windows)
    let system: [Target] = [
      .target(
        name: "WindowsCalls",
        linkerSettings: ["advapi32", "kernel32", "ncrypt"].map { .linkedLibrary($0) }),
      // The isolated service, its connection, files and keys.
      .target(name: "VaultWindows", dependencies: ["VaultCore", "WindowsCalls"] + crypto),
      // Stands in for the commands in Integration/windows.ps1.
      .executableTarget(
        name: "windows-check", dependencies: ["VaultCore", "VaultWindows", "WindowsCalls"],
        path: "Integration/windows"),
      .testTarget(
        name: "VaultWindowsTests", dependencies: ["VaultCore", "VaultWindows", "VaultTesting"] + crypto),
    ]
    let macTests: [Target.Dependency] = ["VaultWindows"]
  #else
    let system: [Target] = []
    let macTests: [Target.Dependency] = []
  #endif
#endif

// Spelled out one by one, because older compilers give up on one large expression.
let shared: [Target] = [
  // The authors' own code, unchanged. See its README.md.
  .target(
    name: "Argon2", exclude: ["LICENSE", "README.md", "SHA256SUMS"], sources: ["src"],
    cSettings: [.define("ARGON2_NO_THREADS"), .headerSearchPath("src")]),
  // Rules, messages and encryption. No macOS-only frameworks, so other systems can share it.
  .target(name: "VaultCore", dependencies: ["Argon2"] + crypto),
  // Stands in for a user's keys. Only tests use it.
  .target(name: "VaultTesting", dependencies: ["VaultCore"] + crypto, path: "Tests/VaultTesting"),
]
let testParts: [Target.Dependency] = ["Argon2", "VaultCore", "VaultTesting"]
let sharedTests: Target = .testTarget(
  name: "VaultCoreTests", dependencies: testParts + crypto + macTests)

let package = Package(
  name: "secret",
  platforms: [.macOS(.v13)],
  dependencies: dependencies,
  targets: shared + [sharedTests] + system
)
