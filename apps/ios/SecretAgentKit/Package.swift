// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "SecretAgentKit",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "SecretAgentKit", targets: ["SecretAgentKit"])],
    targets: [
        .target(name: "SecretAgentKit"),
        .testTarget(name: "SecretAgentKitTests", dependencies: ["SecretAgentKit"]),
    ]
)
