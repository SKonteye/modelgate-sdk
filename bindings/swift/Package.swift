// swift-tools-version: 5.9
import Foundation
import PackageDescription

let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let coreBuildDir = packageDir
    .deletingLastPathComponent()
    .deletingLastPathComponent()
    .appendingPathComponent("build")
    .path

let coreStaticLib = coreBuildDir + "/libmodelgate.a"

let package = Package(
    name: "ModelGate",
    platforms: [
        .iOS(.v15),
        .macOS(.v13)
    ],
    products: [
        .library(name: "ModelGate", targets: ["ModelGate"])
    ],
    targets: [
        .systemLibrary(
            name: "CModelGate",
            path: "Sources/CModelGate"
        ),
        .target(
            name: "ModelGate",
            dependencies: ["CModelGate"],
            path: "Sources/ModelGate",
            linkerSettings: [
                .unsafeFlags([
                    coreStaticLib,
                    "-L/opt/homebrew/lib",
                    "-lsodium",
                    "-lc++"
                ])
            ]
        ),
        .testTarget(
            name: "ModelGateTests",
            dependencies: ["ModelGate"],
            path: "Tests/ModelGateTests",
            linkerSettings: [
                .unsafeFlags([
                    coreStaticLib,
                    "-L/opt/homebrew/lib",
                    "-lsodium",
                    "-lc++"
                ])
            ]
        )
    ]
)
