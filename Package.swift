// swift-tools-version: 5.9
import PackageDescription

let package = Package(
  name: "secret",
  platforms: [.macOS(.v13)],
  targets: [
    .target(name: "Prompt"),
    // Rules, messages and encryption. No macOS-only frameworks, so other systems can share it.
    .target(name: "VaultCore"),
    // Keychain, Touch ID, the security chip and the isolated service.
    .target(name: "VaultMac", dependencies: ["Prompt", "VaultCore"]),
    .executableTarget(name: "secret", dependencies: ["Prompt", "VaultCore", "VaultMac"]),
    .testTarget(name: "secretTests", dependencies: ["secret", "VaultCore", "VaultMac"]),
  ]
)
