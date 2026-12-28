// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "aegir",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "aegir", targets: ["aegir"]),
        .executable(name: "aegird", targets: ["aegird"]),
        .executable(name: "AegirBar", targets: ["AegirBar"]),
        .library(name: "AegirCore", targets: ["AegirCore"]),
    ],
    targets: [
        .target(name: "AegirCore", swiftSettings: [.swiftLanguageMode(.v5)]),
        .executableTarget(name: "aegird", dependencies: ["AegirCore"], swiftSettings: [.swiftLanguageMode(.v5)]),
        .executableTarget(name: "aegir", dependencies: ["AegirCore"], swiftSettings: [.swiftLanguageMode(.v5)]),
        .executableTarget(name: "AegirBar", dependencies: ["AegirCore"], swiftSettings: [.swiftLanguageMode(.v5)]),
        .testTarget(name: "AegirCoreTests", dependencies: ["AegirCore"], swiftSettings: [.swiftLanguageMode(.v5)]),
    ]
)
