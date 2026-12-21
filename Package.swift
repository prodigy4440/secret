// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "secret",
    platforms: [.macOS(.v13)],
    targets: [
        .target(name: "Prompt"),
        .executableTarget(name: "secret", dependencies: ["Prompt"]),
        .testTarget(name: "secretTests", dependencies: ["secret"])
    ]
)
