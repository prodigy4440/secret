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
    .testTarget(name: "secretTests", dependencies: ["secret", "VaultCore", "VaultMac"]),
  ]
#else
  let dependencies: [Package.Dependency] = [
    // 5.4.0
    .package(
      url: "https://github.com/apple/swift-crypto.git",
      revision: "df01f95c89b1e93435419ed15ffd51c9d98293db")
  ]
  let crypto: [Target.Dependency] = [.product(name: "Crypto", package: "swift-crypto")]
  let system: [Target] = []
#endif

let package = Package(
  name: "secret",
  platforms: [.macOS(.v13)],
  dependencies: dependencies,
  targets: [
    // Rules, messages and encryption. No macOS-only frameworks, so other systems can share it.
    .target(name: "VaultCore", dependencies: crypto),
    .testTarget(name: "VaultCoreTests", dependencies: ["VaultCore"]),
  ] + system
)
