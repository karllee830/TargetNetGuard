// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "TargetNetGuard",
    platforms: [.macOS(.v14)],
    targets: [
        .target(
            name: "TargetNetGuardCore",
            linkerSettings: [.linkedFramework("SystemConfiguration")]
        ),
        .executableTarget(
            name: "target-net-guard",
            dependencies: ["TargetNetGuardCore"]
        ),
        .testTarget(
            name: "TargetNetGuardCoreTests",
            dependencies: ["TargetNetGuardCore"]
        ),
    ],
    swiftLanguageModes: [.v5]
)
