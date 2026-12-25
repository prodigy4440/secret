// swift-tools-version: 5.9
import PackageDescription

// macOS uses CryptoKit and downloads nothing. Other systems use the same functions from Swift Crypto.
#if os(macOS)
  let dependencies: [Package.Dependency] = []
  let crypto: [Target.Dependency] = []
  let system: [Target] = [
    .target(name: "Prompt"),
    // What macOS and Linux do the same way.
    .target(name: "VaultUnix", dependencies: ["Prompt", "VaultCore"]),
    .testTarget(name: "VaultUnixTests", dependencies: ["VaultCore", "VaultUnix"]),
    // Keychain, Touch ID, the security chip and the isolated service.
    .target(name: "VaultMac", dependencies: ["Prompt", "VaultCore", "VaultUnix"]),
    .executableTarget(name: "secret", dependencies: ["VaultCore", "VaultMac"]),
    .testTarget(
      name: "secretTests", dependencies: ["secret", "VaultCore", "VaultMac", "VaultTesting"]),
  ]
  let systemTests: [Target.Dependency] = ["VaultMac"]
#else
  let dependencies: [Package.Dependency] = [
    // 5.4.0
    .package(
      url: "https://github.com/apple/swift-crypto.git",
      revision: "df01f95c89b1e93435419ed15ffd51c9d98293db")
  ]
  let crypto: [Target.Dependency] = [.product(name: "Crypto", package: "swift-crypto")]
  #if os(Linux)
    let system: [Target] = [
      .target(name: "VaultUnix", dependencies: ["VaultCore"]),
      .testTarget(name: "VaultUnixTests", dependencies: ["VaultCore", "VaultUnix"]),
      // A few kernel functions that Swift cannot call.
      .target(name: "LinuxCalls"),
      // The isolated service, its files and keys, and how it recognises the real program.
      .target(
        name: "VaultLinux", dependencies: ["LinuxCalls", "VaultCore", "VaultUnix"] + crypto,
        // A link to the folder Linux, whose files the installer has in itself.
        resources: [.embedInCode("Units")]),
      .executableTarget(
        name: "secret", dependencies: ["VaultCore", "VaultLinux"],
        // Only for the login Keychain. NoKeychain.swift takes their place.
        exclude: ["Move.swift", "Import.swift"]),
      // Only for Integration/linux.sh.
      .executableTarget(
        name: "linux-check", dependencies: ["LinuxCalls", "VaultLinux"], path: "Integration/linux",
        exclude: ["Dockerfile", "attack.c", "evil.c", "website.py"]),
      .testTarget(
        name: "VaultLinuxTests", dependencies: ["LinuxCalls", "VaultCore", "VaultLinux", "VaultTesting"]),
    ]
    let systemTests: [Target.Dependency] = ["VaultLinux"]
  #elseif os(Windows)
    let system: [Target] = [
      .target(
        name: "WindowsCalls",
        linkerSettings: ["advapi32", "kernel32", "ncrypt", "user32"].map { .linkedLibrary($0) }),
      // Shows questions on a screen of their own. In C, because it has the most rights and should be small.
      .executableTarget(
        name: "secret-screen", dependencies: ["WindowsCalls"], path: "Sources/SecretScreen",
        linkerSettings: ["user32", "gdi32", "comctl32", "imm32", "wtsapi32", "ole32"].map {
          .linkedLibrary($0)
        }),
      // The isolated service, its connection, files and keys.
      .target(name: "VaultWindows", dependencies: ["VaultCore", "WindowsCalls"] + crypto),
      .executableTarget(
        name: "secret", dependencies: ["VaultCore", "VaultWindows"],
        // Only for the login Keychain. NoKeychain.swift takes their place.
        exclude: ["Move.swift", "Import.swift"]),
      // The parts for Integration/windows.ps1 that no command has.
      .executableTarget(
        name: "windows-check", dependencies: ["VaultCore", "VaultWindows", "WindowsCalls"],
        path: "Integration/windows"),
      .testTarget(
        name: "VaultWindowsTests",
        dependencies: ["VaultCore", "VaultWindows", "VaultTesting", "WindowsCalls"] + crypto),
    ]
    let systemTests: [Target.Dependency] = ["VaultWindows"]
  #else
    let system: [Target] = []
    let systemTests: [Target.Dependency] = []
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
  name: "VaultCoreTests", dependencies: testParts + crypto + systemTests)

let package = Package(
  name: "secret",
  platforms: [.macOS(.v13)],
  dependencies: dependencies,
  targets: shared + [sharedTests] + system
)
