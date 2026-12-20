// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "SecretAgentMac",
    platforms: [.macOS(.v13)],
    dependencies: [.package(path: "../ios/SecretAgentKit")],
    targets: [
        .executableTarget(name: "SecretAgentMac", dependencies: ["SecretAgentKit"], path: "Sources/SecretAgentMac"),
        .testTarget(name: "SecretAgentMacTests", dependencies: ["SecretAgentMac"])
    ]
)
