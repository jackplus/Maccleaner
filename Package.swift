// swift-tools-version:5.9
import PackageDescription
let package = Package(
    name: "MacCleaner",
    platforms: [.macOS(.v14)],
    targets: [
        .target(name: "MacCleanerShared", path: "Sources/MacCleanerShared"),
        .executableTarget(name: "MacCleaner", dependencies: ["MacCleanerShared"], path: "Sources/MacCleaner"),
        .executableTarget(name: "MacCleanerHelper", dependencies: ["MacCleanerShared"], path: "Sources/MacCleanerHelper"),
        .testTarget(name: "MacCleanerTests", dependencies: ["MacCleanerShared"], path: "Tests/MacCleanerTests"),
    ]
)
