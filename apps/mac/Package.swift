// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "SecretAgentMac",
    platforms: [.macOS(.v13)],
    targets: [.executableTarget(name: "SecretAgentMac", path: "Sources/SecretAgentMac")]
)
