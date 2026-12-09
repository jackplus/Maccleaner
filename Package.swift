// swift-tools-version:5.9
import PackageDescription
let package = Package(
    name: "MacCleaner",
    platforms: [.macOS(.v14)],
    targets: [
        .target(name: "MacCleanerShared", path: "Sources/MacCleanerShared"),
        .target(name: "MacCleanerCore", dependencies: ["MacCleanerShared"], path: "Sources/MacCleanerCore"),
        .executableTarget(name: "MacCleaner", dependencies: ["MacCleanerShared", "MacCleanerCore"], path: "Sources/MacCleaner"),
        .executableTarget(name: "MacCleanerHelper", dependencies: ["MacCleanerShared"], path: "Sources/MacCleanerHelper"),
        .testTarget(name: "MacCleanerTests", dependencies: ["MacCleanerShared", "MacCleanerCore"], path: "Tests/MacCleanerTests"),
    ]
)
