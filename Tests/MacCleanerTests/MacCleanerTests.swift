import XCTest
@testable import MacCleanerShared

final class MacCleanerSharedTests: XCTestCase {
    func testNameMatchBundleIDDirectoriesAndFiles() {
        // Exact bundle ID directory (no file extension) - previously broken by deletingPathExtension!
        XCTAssertTrue(NameMatch.matchesBundleID("com.google.antigravity", bundleID: "com.google.antigravity"))
        XCTAssertTrue(NameMatch.matchesBundleID("com.anthropic.claudefordesktop", bundleID: "com.anthropic.claudefordesktop"))
        XCTAssertTrue(NameMatch.matchesBundleID("md.obsidian", bundleID: "md.obsidian"))
        // With known extensions
        XCTAssertTrue(NameMatch.matchesBundleID("md.obsidian.plist", bundleID: "md.obsidian"))
        XCTAssertTrue(NameMatch.matchesBundleID("md.obsidian.savedstate", bundleID: "md.obsidian"))
        XCTAssertTrue(NameMatch.matchesBundleID("com.google.chrome.binarycookies", bundleID: "com.google.chrome"))
        // Sub-identifiers
        XCTAssertTrue(NameMatch.matchesBundleID("com.anthropic.claudefordesktop.shipit", bundleID: "com.anthropic.claudefordesktop"))
        XCTAssertTrue(NameMatch.matchesBundleID("com.vendor.app-helper", bundleID: "com.vendor.app"))
        // Boundary safety: should NOT match unrelated prefix sibling
        XCTAssertFalse(NameMatch.matchesBundleID("com.vendor.apple", bundleID: "com.vendor.app"))
        // Degenerate bundle IDs rejected
        XCTAssertFalse(NameMatch.matchesBundleID("anything", bundleID: ""))
        XCTAssertFalse(NameMatch.matchesBundleID("foo", bundleID: "foo"))
    }

    func testStripKnownExtensionPreservesDottedNames() {
        XCTAssertEqual(NameMatch.stripKnownExtension("com.google.chrome"), "com.google.chrome")
        XCTAssertEqual(NameMatch.stripKnownExtension("com.google.chrome.plist"), "com.google.chrome")
        XCTAssertEqual(NameMatch.stripKnownExtension("dr.cleaner.plist"), "dr.cleaner")
        XCTAssertEqual(NameMatch.stripKnownExtension("dr.cleaner"), "dr.cleaner")
    }

    func testSystemPolicyAndQuarantineLifecycle() throws {
        let root = NSTemporaryDirectory() + "mc-unit-\(UUID().uuidString)"
        let fm = FileManager.default
        defer { try? fm.removeItem(atPath: root) }

        let policy = SystemPolicy(root: root)
        for d in SystemPolicy.allowedDirs {
            try fm.createDirectory(atPath: root + d, withIntermediateDirectories: true)
        }

        let appSupportItem = root + "/Library/Application Support/com.example.demo"
        try fm.createDirectory(atPath: appSupportItem, withIntermediateDirectories: true)
        try "payload".write(toFile: appSupportItem + "/file.txt", atomically: true, encoding: .utf8)

        let appleItem = root + "/Library/Caches/com.apple.fake"
        try "x".write(toFile: appleItem, atomically: true, encoding: .utf8)

        let ownItem = root + "/Library/Caches/com.tedji.MacCleaner"
        try "x".write(toFile: ownItem, atomically: true, encoding: .utf8)

        // Policy checks
        XCTAssertNil(policy.check(appSupportItem))
        XCTAssertNotNil(policy.check(appleItem))
        XCTAssertNotNil(policy.check(ownItem))
        XCTAssertNotNil(policy.check(root + "/Library/Application Support"))
        XCTAssertNotNil(policy.check(appSupportItem + "/file.txt"))
        XCTAssertNotNil(policy.check(root + "/Library/Application Support/../Caches/com.example.demo"))
        XCTAssertNotNil(policy.check(root + "/Library/Application Support//com.example.demo"))
        XCTAssertNotNil(policy.check(root + "/Library/Application Support/./com.example.demo"))
        XCTAssertNotNil(policy.check(appSupportItem + "/"))

        // Scanner finds bundle-ID directory
        let found = SystemLeftoverScanner.scan(AppQuery(bundleID: "com.example.demo", name: "Demo", teamID: nil), policy: policy)
        XCTAssertTrue(found.contains { $0.path == appSupportItem && $0.confidence == "high" })

        // Quarantine & restore
        let store = QuarantineStore(policy: policy, runLaunchctl: false)
        let entry = try store.quarantine(appSupportItem)
        XCTAssertFalse(fm.fileExists(atPath: appSupportItem))
        XCTAssertTrue(fm.fileExists(atPath: entry.quarantinedPath + "/file.txt"))
        XCTAssertEqual(store.list().count, 1)

        // Dangling symlink at original location must block restore
        try fm.createSymbolicLink(atPath: appSupportItem, withDestinationPath: "/nonexistent/target")
        XCTAssertThrowsError(try store.restore(entry.id))
        try fm.removeItem(atPath: appSupportItem)

        // Invalid entry ID must fail
        XCTAssertThrowsError(try store.restore("../evil"))
        XCTAssertThrowsError(try store.restore("20260101-000000-ABCD----"))

        // Valid restore succeeds
        try store.restore(entry.id)
        XCTAssertEqual(try String(contentsOfFile: appSupportItem + "/file.txt", encoding: .utf8), "payload")
        XCTAssertTrue(store.list().isEmpty)
    }

    func testLaunchdPlistStructuredMatching() throws {
        let root = NSTemporaryDirectory() + "mc-plist-\(UUID().uuidString)"
        let fm = FileManager.default
        defer { try? fm.removeItem(atPath: root) }

        let policy = SystemPolicy(root: root)
        for d in SystemPolicy.allowedDirs {
            try fm.createDirectory(atPath: root + d, withIntermediateDirectories: true)
        }

        let goodPlist = root + "/Library/LaunchDaemons/com.vendor.helper.plist"
        let goodDict: NSDictionary = [
            "Label": "com.vendor.helper",
            "AssociatedBundleIdentifiers": ["com.vendor.app"],
            "ProgramArguments": ["/Applications/MyApp.app/Contents/MacOS/helper"]
        ]
        goodDict.write(toFile: goodPlist, atomically: true)

        let unrelatedPlist = root + "/Library/LaunchDaemons/com.vendor.applehelper.plist"
        let unrelatedDict: NSDictionary = [
            "Label": "com.vendor.applehelper",
            "ProgramArguments": ["/usr/local/bin/com.vendor.applehelper"]
        ]
        unrelatedDict.write(toFile: unrelatedPlist, atomically: true)

        let found = SystemLeftoverScanner.scan(AppQuery(bundleID: "com.vendor.app", name: "MyApp", teamID: nil), policy: policy)
        XCTAssertTrue(found.contains { $0.path == goodPlist && $0.confidence == "high" })
        XCTAssertFalse(found.contains { $0.path == unrelatedPlist })
    }

    func testRunLargeOutputDoesNotDeadlock() {
        // Generate > 256 KB of output (well above 64 KB POSIX pipe buffer)
        // /bin/sh + /usr/bin/head ship with macOS (python3 may be a CLT install stub).
        let (code, out) = MacCleanerShared.run("/bin/sh", ["-c", "/usr/bin/head -c 300000 /dev/zero | /usr/bin/tr '\\0' A"])
        XCTAssertEqual(code, 0)
        XCTAssertGreaterThanOrEqual(out.count, 300000)
    }

    func testSiblingBundlesAreNeverAttributed() {
        let others = ["com.google.chrome.canary", "com.jetbrains.intellij.ce", "com.anthropic.claude-code-url-handler", "com.google.chrome"]
        // Uninstalling Chrome must not touch Canary's files
        XCTAssertTrue(NameMatch.matchesOtherInstalledBundle("com.google.chrome.canary.plist", bundleID: "com.google.chrome", others: others))
        XCTAssertFalse(NameMatch.matchesOtherInstalledBundle("com.google.chrome.plist", bundleID: "com.google.chrome", others: others))
        XCTAssertFalse(NameMatch.matchesOtherInstalledBundle("com.google.chrome.helper", bundleID: "com.google.chrome", others: others))
        // Uninstalling Canary keeps its own files, never Chrome's
        XCTAssertFalse(NameMatch.matchesOtherInstalledBundle("com.google.chrome.canary.plist", bundleID: "com.google.chrome.canary", others: others))
        XCTAssertTrue(NameMatch.matchesOtherInstalledBundle("com.google.chrome.plist", bundleID: "com.google.chrome.canary", others: others))
        // IntelliJ Ultimate vs Community
        XCTAssertTrue(NameMatch.matchesOtherInstalledBundle("com.jetbrains.intellij.ce", bundleID: "com.jetbrains.intellij", others: others))
        // Name-based matches of other installed apps are excluded too
        XCTAssertTrue(NameMatch.matchesOtherInstalledBundle("com.anthropic.claude-code-url-handler", bundleID: "com.anthropic.claudefordesktop", others: others))
    }

    func testSystemScanSkipsSiblingApps() throws {
        let root = NSTemporaryDirectory() + "mc-sib-\(UUID().uuidString)"
        let fm = FileManager.default
        defer { try? fm.removeItem(atPath: root) }
        let policy = SystemPolicy(root: root)
        for d in SystemPolicy.allowedDirs { try fm.createDirectory(atPath: root + d, withIntermediateDirectories: true) }
        let mine = root + "/Library/Application Support/com.vendor.app"
        let sibling = root + "/Library/Application Support/com.vendor.app.beta"
        try fm.createDirectory(atPath: mine, withIntermediateDirectories: true)
        try fm.createDirectory(atPath: sibling, withIntermediateDirectories: true)
        let q = AppQuery(bundleID: "com.vendor.app", name: "App", teamID: nil, otherBundleIDs: ["com.vendor.app.beta"])
        let found = SystemLeftoverScanner.scan(q, policy: policy).map(\.path)
        XCTAssertTrue(found.contains(mine))
        XCTAssertFalse(found.contains(sibling))
        // Old clients that do not send otherBundleIDs still decode
        let legacy = #"{"bundleID":"com.vendor.app","name":"App"}"#.data(using: .utf8)!
        XCTAssertNotNil(JSON.dec(AppQuery.self, legacy))
    }

    func testWindowReopenPlannerAllStates() {
        // 1. Miniaturized window (isVisible == false, canBecomeMain == false) must deminiaturize
        let minimized = [
            WindowSnapshot(index: 0, isPanel: true, isMiniaturized: true, isVisible: false, canBecomeMain: false, isOnActiveSpace: false),
            WindowSnapshot(index: 1, isPanel: false, isMiniaturized: true, isVisible: false, canBecomeMain: false, isOnActiveSpace: false)
        ]
        XCTAssertEqual(WindowReopenPlanner.decide(windows: minimized, hasOpenMainWindow: true), .deminiaturize(index: 1))

        // 2. Visible window on active Space orders front directly
        let visibleActive = [
            WindowSnapshot(index: 0, isPanel: false, isMiniaturized: false, isVisible: true, canBecomeMain: true, isOnActiveSpace: true)
        ]
        XCTAssertEqual(WindowReopenPlanner.decide(windows: visibleActive, hasOpenMainWindow: true), .orderFront(index: 0))

        // 3. Visible non-fullscreen window on another Space moves to active Space and orders front
        let offSpace = [
            WindowSnapshot(index: 0, isPanel: false, isMiniaturized: false, isVisible: true, canBecomeMain: true, isOnActiveSpace: false, isFullScreen: false)
        ]
        XCTAssertEqual(WindowReopenPlanner.decide(windows: offSpace, hasOpenMainWindow: true), .moveToActiveSpaceAndOrderFront(index: 0))

        // 4. Visible fullscreen window on another Space orders front without mutating Space behavior
        let offSpaceFullScreen = [
            WindowSnapshot(index: 0, isPanel: false, isMiniaturized: false, isVisible: true, canBecomeMain: true, isOnActiveSpace: false, isFullScreen: true)
        ]
        XCTAssertEqual(WindowReopenPlanner.decide(windows: offSpaceFullScreen, hasOpenMainWindow: true), .orderFront(index: 0))

        // 5. Closed window (not visible, not miniaturized) reopens via openMainWindow when available
        let closed = [
            WindowSnapshot(index: 0, isPanel: false, isMiniaturized: false, isVisible: false, canBecomeMain: false, isOnActiveSpace: false)
        ]
        XCTAssertEqual(WindowReopenPlanner.decide(windows: closed, hasOpenMainWindow: true), .openMainWindow)

        // 6. Closed window with no openMainWindow callback falls back to AppKit
        XCTAssertEqual(WindowReopenPlanner.decide(windows: closed, hasOpenMainWindow: false), .fallbackToSystem)
    }

    func testValidators() {
        XCTAssertTrue(SystemPolicy.validReceiptID("com.vendor.pkg-1.0"))
        XCTAssertFalse(SystemPolicy.validReceiptID("com.apple.pkg.Core"))
        XCTAssertFalse(SystemPolicy.validReceiptID("bad;rm -rf /"))

        XCTAssertTrue(SystemPolicy.validLaunchdLabel("com.vendor.helper"))
        XCTAssertFalse(SystemPolicy.validLaunchdLabel("com.apple.something"))
        XCTAssertFalse(SystemPolicy.validLaunchdLabel("com.tedji.MacCleaner.Helper"))
        XCTAssertFalse(SystemPolicy.validLaunchdLabel("bad label/slash"))
    }
}
