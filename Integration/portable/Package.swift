// swift-tools-version: 5.9
import PackageDescription

// Checks that every system computes the same encryption. macOS uses CryptoKit and downloads nothing.
#if os(macOS)
  let dependencies: [Package.Dependency] = []
  let crypto: [Target.Dependency] = []
#else
  let dependencies: [Package.Dependency] = [
    // 5.4.0
    .package(
      url: "https://github.com/apple/swift-crypto.git",
      revision: "df01f95c89b1e93435419ed15ffd51c9d98293db")
  ]
  let crypto: [Target.Dependency] = [.product(name: "Crypto", package: "swift-crypto")]
#endif

let package = Package(
  name: "portable",
  platforms: [.macOS(.v13)],
  dependencies: dependencies,
  targets: [
    .target(
      name: "Argon2", exclude: ["LICENSE", "README.md"],
      cSettings: [.define("ARGON2_NO_THREADS")]),
    .executableTarget(name: "portable", dependencies: ["Argon2"] + crypto),
  ]
)
