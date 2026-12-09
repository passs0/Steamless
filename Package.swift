// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Steamless",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(name: "SteamlessKit", targets: ["SteamlessKit"]),
        .executable(name: "steamless", targets: ["steamless-cli"]),
        .executable(name: "SteamlessApp", targets: ["SteamlessApp"])
    ],
    targets: [
        .target(
            name: "SteamlessKit",
            path: "Sources/SteamlessKit"
        ),
        .executableTarget(
            name: "steamless-cli",
            dependencies: ["SteamlessKit"],
            path: "Sources/steamless-cli"
        ),
        .executableTarget(
            name: "SteamlessApp",
            dependencies: ["SteamlessKit"],
            path: "Sources/SteamlessApp"
        ),
        .executableTarget(
            name: "steamless-tests",
            dependencies: ["SteamlessKit"],
            path: "Tests/SteamlessTests"
        )
    ]
)
