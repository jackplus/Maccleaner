import XCTest
@testable import MacCleanerShared
@testable import MacCleanerCore

final class MacCleanerSharedTests: XCTestCase {
    func testNameMatchBundleIDDirectoriesAndFiles() {
        XCTAssertTrue(NameMatch.matchesBundleID("com.google.antigravity", bundleID: "com.google.antigravity"))
        XCTAssertTrue(NameMatch.matchesBundleID("com.anthropic.claudefordesktop", bundleID: "com.anthropic.claudefordesktop"))
        XCTAssertTrue(NameMatch.matchesBundleID("md.obsidian", bundleID: "md.obsidian"))
        XCTAssertTrue(NameMatch.matchesBundleID("md.obsidian.plist", bundleID: "md.obsidian"))
        XCTAssertTrue(NameMatch.matchesBundleID("md.obsidian.savedstate", bundleID: "md.obsidian"))
        XCTAssertTrue(NameMatch.matchesBundleID("com.google.chrome.binarycookies", bundleID: "com.google.chrome"))
        XCTAssertTrue(NameMatch.matchesBundleID("com.anthropic.claudefordesktop.shipit", bundleID: "com.anthropic.claudefordesktop"))
        XCTAssertTrue(NameMatch.matchesBundleID("com.vendor.app-helper", bundleID: "com.vendor.app"))
        XCTAssertFalse(NameMatch.matchesBundleID("com.vendor.apple", bundleID: "com.vendor.app"))
        XCTAssertFalse(NameMatch.matchesBundleID("anything", bundleID: ""))
        XCTAssertFalse(NameMatch.matchesBundleID("foo", bundleID: "foo"))
    }

    func testStripKnownExtensionPreservesDottedNames() {
        XCTAssertEqual(NameMatch.stripKnownExtension("com.google.chrome"), "com.google.chrome")
        XCTAssertEqual(NameMatch.stripKnownExtension("com.google.chrome.plist"), "com.google.chrome")
        XCTAssertEqual(NameMatch.stripKnownExtension("dr.cleaner.plist"), "dr.cleaner")
        XCTAssertEqual(NameMatch.stripKnownExtension("dr.cleaner"), "dr.cleaner")
    }

    func testSystemPolicyAndQuarantineLifecycleAndPurge() throws {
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

        // Expanded macOS system directories must be denied
        for sysDir in ["OpenDirectory", "DirectoryService", "Logging", "SystemConfiguration", "org.cups.printers"] {
            let p = root + "/Library/Preferences/" + sysDir
            try fm.createDirectory(atPath: p, withIntermediateDirectories: true)
            XCTAssertNotNil(policy.check(p), "Expected \(sysDir) to be denied")
        }
        let btServer = root + "/Library/Application Support/BTServer"
        try fm.createDirectory(atPath: btServer, withIntermediateDirectories: true)
        XCTAssertNotNil(policy.check(btServer))

        // Production policy denyPrefixes & ownBundlePath
        let prodPolicy = SystemPolicy(root: "", ownBundlePath: "/Applications/MacCleaner.app")
        XCTAssertNotNil(prodPolicy.check("/System/Library/CoreServices"))
        XCTAssertNotNil(prodPolicy.check("/Applications/MacCleaner.app"))

        XCTAssertNil(policy.check(appSupportItem))
        XCTAssertNotNil(policy.check(appleItem))
        XCTAssertNotNil(policy.check(ownItem))
        XCTAssertNotNil(policy.check(root + "/Library/Application Support"))
        XCTAssertNotNil(policy.check(appSupportItem + "/file.txt"))
        XCTAssertNotNil(policy.check(root + "/Library/Application Support/../Caches/com.example.demo"))
        XCTAssertNotNil(policy.check(root + "/Library/Application Support//com.example.demo"))
        XCTAssertNotNil(policy.check(root + "/Library/Application Support/./com.example.demo"))
        XCTAssertNotNil(policy.check(appSupportItem + "/"))

        let found = SystemLeftoverScanner.scan(AppQuery(bundleID: "com.example.demo", name: "Demo", teamID: nil), policy: policy)
        XCTAssertTrue(found.contains { $0.path == appSupportItem && $0.confidence == "high" })

        let store = QuarantineStore(policy: policy, runLaunchctl: false)
        let entry = try store.quarantine(appSupportItem)
        XCTAssertFalse(fm.fileExists(atPath: appSupportItem))
        XCTAssertTrue(fm.fileExists(atPath: entry.quarantinedPath + "/file.txt"))
        XCTAssertEqual(store.list().count, 1)

        // Dangling symlink at original location must block restore
        try fm.createSymbolicLink(atPath: appSupportItem, withDestinationPath: "/nonexistent/target")
        XCTAssertThrowsError(try store.restore(entry.id))
        try fm.removeItem(atPath: appSupportItem)

        // Invalid entry IDs must fail
        XCTAssertThrowsError(try store.restore("../evil"))
        XCTAssertThrowsError(try store.restore("20260101-000000-ABCD----"))
        XCTAssertThrowsError(try store.purge("../evil"))

        // Valid restore succeeds
        try store.restore(entry.id)
        XCTAssertEqual(try String(contentsOfFile: appSupportItem + "/file.txt", encoding: .utf8), "payload")
        XCTAssertTrue(store.list().isEmpty)

        // Quarantine again and purge permanently
        let entry2 = try store.quarantine(appSupportItem)
        XCTAssertEqual(store.list().count, 1)
        try store.purge(entry2.id)
        XCTAssertTrue(store.list().isEmpty)
        XCTAssertFalse(fm.fileExists(atPath: entry2.quarantinedPath))
    }

    func testLaunchdDomainTargetAndTamperDefenses() throws {
        let root = NSTemporaryDirectory() + "mc-ld-\(UUID().uuidString)"
        let fm = FileManager.default
        defer { try? fm.removeItem(atPath: root) }

        let policy = SystemPolicy(root: root)
        for d in SystemPolicy.allowedDirs {
            try fm.createDirectory(atPath: root + d, withIntermediateDirectories: true)
        }
        let store = QuarantineStore(policy: policy, runLaunchctl: true)

        let daemonPlist = root + "/Library/LaunchDaemons/com.vendor.daemon.plist"
        (["Label": "com.vendor.daemon"] as NSDictionary).write(toFile: daemonPlist, atomically: true)
        XCTAssertEqual(store.launchdDomainTarget(for: daemonPlist, guiUID: 501), "system/com.vendor.daemon")

        let agentPlist = root + "/Library/LaunchAgents/com.vendor.agent.plist"
        (["Label": "com.vendor.agent"] as NSDictionary).write(toFile: agentPlist, atomically: true)
        XCTAssertEqual(store.launchdDomainTarget(for: agentPlist, guiUID: 501), "gui/501/com.vendor.agent")
        XCTAssertNil(store.launchdDomainTarget(for: agentPlist, guiUID: nil))
        XCTAssertNil(store.launchdDomainTarget(for: agentPlist, guiUID: 0))

        // Symlinked plist must return nil
        let symPlist = root + "/Library/LaunchDaemons/com.vendor.sym.plist"
        try fm.createSymbolicLink(atPath: symPlist, withDestinationPath: daemonPlist)
        XCTAssertNil(store.launchdDomainTarget(for: symPlist, guiUID: 501))

        // Symlink planted at quarantineBase must cause quarantine() to throw
        let qParent = policy.quarantineParent
        try fm.createDirectory(atPath: qParent, withIntermediateDirectories: true)
        try fm.createSymbolicLink(atPath: policy.quarantineBase, withDestinationPath: root + "/Library/Caches")
        let dummy = root + "/Library/Caches/com.vendor.x"
        try "x".write(toFile: dummy, atomically: true, encoding: .utf8)
        let storeNoLaunchctl = QuarantineStore(policy: policy, runLaunchctl: false)
        XCTAssertThrowsError(try storeNoLaunchctl.quarantine(dummy))
    }

    func testLaunchdPlistStructuredMatchingAndSharedDaemonExclusion() throws {
        let root = NSTemporaryDirectory() + "mc-plist-\(UUID().uuidString)"
        let fm = FileManager.default
        defer { try? fm.removeItem(atPath: root) }

        let policy = SystemPolicy(root: root)
        for d in SystemPolicy.allowedDirs {
            try fm.createDirectory(atPath: root + d, withIntermediateDirectories: true)
        }

        let goodPlist = root + "/Library/LaunchDaemons/com.vendor.helper.plist"
        (["Label": "com.vendor.helper",
          "AssociatedBundleIdentifiers": ["com.vendor.app"],
          "ProgramArguments": ["/Applications/MyApp.app/Contents/MacOS/helper"]] as NSDictionary)
            .write(toFile: goodPlist, atomically: true)

        let sharedPlist = root + "/Library/LaunchDaemons/com.vendor.updater.plist"
        (["Label": "com.vendor.updater",
          "AssociatedBundleIdentifiers": ["com.vendor.app", "com.vendor.sibling"]] as NSDictionary)
            .write(toFile: sharedPlist, atomically: true)

        let siblingPlist = root + "/Library/LaunchDaemons/com.vendor.generic.plist"
        (["Label": "com.vendor.app.beta.helper",
          "AssociatedBundleIdentifiers": ["com.vendor.app.beta"]] as NSDictionary)
            .write(toFile: siblingPlist, atomically: true)

        let q = AppQuery(bundleID: "com.vendor.app", name: "MyApp", teamID: nil,
                         otherBundleIDs: ["com.vendor.sibling", "com.vendor.app.beta"])
        let found = SystemLeftoverScanner.scan(q, policy: policy).map(\.path)
        XCTAssertTrue(found.contains(goodPlist))
        XCTAssertFalse(found.contains(sharedPlist), "Shared suite daemon must not be attributed")
        XCTAssertFalse(found.contains(siblingPlist), "Sibling daemon with generic filename must not be attributed")
    }

    func testDiskSizeDeduplicatesHardlinks() throws {
        let dir = NSTemporaryDirectory() + "mc-hl-\(UUID().uuidString)"
        let fm = FileManager.default
        try fm.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(atPath: dir) }

        let f1 = dir + "/a.bin"
        let f2 = dir + "/b.bin"
        try Data(repeating: 0xAB, count: 65536).write(to: URL(fileURLWithPath: f1))
        try fm.linkItem(atPath: f1, toPath: f2)

        let singleSize = DiskSize.of(f1)
        let dirSize = DiskSize.of(dir)
        XCTAssertGreaterThan(singleSize, 0)
        XCTAssertEqual(dirSize, singleSize, "Hardlinked files must only be counted once")
    }

    func testRunLargeOutputAndTimeout() {
        let (code, out) = MacCleanerShared.run("/bin/sh", ["-c", "/usr/bin/head -c 300000 /dev/zero | /usr/bin/tr '\\0' A"])
        XCTAssertEqual(code, 0)
        XCTAssertGreaterThanOrEqual(out.count, 300000)

        let start = Date()
        let (tcode, _) = MacCleanerShared.run("/bin/sleep", ["10"], timeout: 1)
        XCTAssertEqual(tcode, -2)
        XCTAssertLessThan(Date().timeIntervalSince(start), 5.0)
    }

    func testSiblingBundlesAreNeverAttributed() {
        let others = ["com.google.chrome.canary", "com.jetbrains.intellij.ce", "com.anthropic.claude-code-url-handler", "com.google.chrome"]
        XCTAssertTrue(NameMatch.matchesOtherInstalledBundle("com.google.chrome.canary.plist", bundleID: "com.google.chrome", others: others))
        XCTAssertFalse(NameMatch.matchesOtherInstalledBundle("com.google.chrome.plist", bundleID: "com.google.chrome", others: others))
        XCTAssertFalse(NameMatch.matchesOtherInstalledBundle("com.google.chrome.helper", bundleID: "com.google.chrome", others: others))
        XCTAssertFalse(NameMatch.matchesOtherInstalledBundle("com.google.chrome.canary.plist", bundleID: "com.google.chrome.canary", others: others))
        XCTAssertTrue(NameMatch.matchesOtherInstalledBundle("com.google.chrome.plist", bundleID: "com.google.chrome.canary", others: others))
        XCTAssertTrue(NameMatch.matchesOtherInstalledBundle("com.jetbrains.intellij.ce", bundleID: "com.jetbrains.intellij", others: others))
        XCTAssertTrue(NameMatch.matchesOtherInstalledBundle("com.anthropic.claude-code-url-handler", bundleID: "com.anthropic.claudefordesktop", others: others))
    }

    func testWindowReopenPlannerAllStates() {
        let minimized = [
            WindowSnapshot(index: 0, isPanel: true, isMiniaturized: true, isVisible: false, canBecomeMain: false, isOnActiveSpace: false),
            WindowSnapshot(index: 1, isPanel: false, isMiniaturized: true, isVisible: false, canBecomeMain: false, isOnActiveSpace: false)
        ]
        XCTAssertEqual(WindowReopenPlanner.decide(windows: minimized, hasOpenMainWindow: true), .deminiaturize(index: 1))

        let visibleActive = [
            WindowSnapshot(index: 0, isPanel: false, isMiniaturized: false, isVisible: true, canBecomeMain: true, isOnActiveSpace: true)
        ]
        XCTAssertEqual(WindowReopenPlanner.decide(windows: visibleActive, hasOpenMainWindow: true), .orderFront(index: 0))

        let offSpace = [
            WindowSnapshot(index: 0, isPanel: false, isMiniaturized: false, isVisible: true, canBecomeMain: true, isOnActiveSpace: false, isFullScreen: false)
        ]
        XCTAssertEqual(WindowReopenPlanner.decide(windows: offSpace, hasOpenMainWindow: true), .moveToActiveSpaceAndOrderFront(index: 0))

        let offSpaceFullScreen = [
            WindowSnapshot(index: 0, isPanel: false, isMiniaturized: false, isVisible: true, canBecomeMain: true, isOnActiveSpace: false, isFullScreen: true)
        ]
        XCTAssertEqual(WindowReopenPlanner.decide(windows: offSpaceFullScreen, hasOpenMainWindow: true), .orderFront(index: 0))

        let closed = [
            WindowSnapshot(index: 0, isPanel: false, isMiniaturized: false, isVisible: false, canBecomeMain: false, isOnActiveSpace: false)
        ]
        XCTAssertEqual(WindowReopenPlanner.decide(windows: closed, hasOpenMainWindow: true), .openMainWindow)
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

final class MacCleanerCoreTests: XCTestCase {
    func testProtectionRulesIncludingAppleUserItemsAndExternalVolumeHome() {
        let h = "/Users/alice"
        XCTAssertTrue(Protection.isProtected("/", home: h, homeResolved: h))
        XCTAssertTrue(Protection.isProtected("/System/Library", home: h, homeResolved: h))
        XCTAssertTrue(Protection.isProtected(h + "/Documents/secret.pdf", home: h, homeResolved: h))
        XCTAssertTrue(Protection.isProtected(h + "/Library/Keychains/login.keychain-db", home: h, homeResolved: h))
        XCTAssertTrue(Protection.isProtected(h + "/Library/Preferences/com.apple.dock.plist", home: h, homeResolved: h))
        XCTAssertTrue(Protection.isProtected(h + "/Library/Group Containers/group.com.apple.notes", home: h, homeResolved: h))
        XCTAssertTrue(Protection.isProtected(h + "/Library/Application Support/Dock", home: h, homeResolved: h))
        XCTAssertTrue(Protection.isProtected("/Applications/MacCleaner.app", home: h, homeResolved: h))
        XCTAssertTrue(Protection.isProtected(h + "/Library/Caches/com.tedji.MacCleaner", home: h, homeResolved: h))
        XCTAssertTrue(Protection.isProtected("/Volumes/OtherDrive/file.txt", home: h, homeResolved: h))

        XCTAssertFalse(Protection.isProtected(h + "/Library/Caches/com.example.app", home: h, homeResolved: h))
        XCTAssertFalse(Protection.isProtected("/Applications/Foo.app", home: h, homeResolved: h))
        XCTAssertFalse(Protection.isProtected(h + "/Applications/Foo.app", home: h, homeResolved: h))

        // External-volume home directory must still allow user caches and ~/Applications/*.app
        let extHome = "/Volumes/Mac_Ext/Users/alice"
        XCTAssertFalse(Protection.isProtected(extHome + "/Library/Caches/com.example.app", home: extHome, homeResolved: extHome))
        XCTAssertFalse(Protection.isProtected(extHome + "/Applications/Foo.app", home: extHome, homeResolved: extHome))
        XCTAssertTrue(Protection.isProtected(extHome + "/Documents/notes.txt", home: extHome, homeResolved: extHome))
        XCTAssertTrue(Protection.isProtected("/Volumes/Mac_Ext/OtherFolder/data", home: extHome, homeResolved: extHome))
    }

    func testUninstallerConfidenceGroupContainersAppleExclusionAndLocalizedNames() {
        let chrome = AppInfo(path: "/Applications/Google Chrome.app", name: "Google Chrome",
                             bundleID: "com.google.Chrome", teamID: "EQHXZ8M8AV", size: 0)
        // Sibling Group Container must return nil (not .high!)
        XCTAssertNil(Uninstaller.confidence(
            entry: "EQHXZ8M8AV.com.google.Chrome.canary",
            app: chrome,
            location: "Group Containers",
            otherBundleIDs: ["com.google.Chrome.canary"],
            otherTeamIDs: ["eqhxz8m8av"]
        ))
        // Own Group Container still matches .high
        XCTAssertEqual(Uninstaller.confidence(
            entry: "EQHXZ8M8AV.com.google.Chrome",
            app: chrome,
            location: "Group Containers",
            otherBundleIDs: ["com.google.Chrome.canary"],
            otherTeamIDs: ["eqhxz8m8av"]
        ), .high)

        // Shared vendor Group Container (UBF8T346G9.Office) skipped while other same-team apps remain
        let onenote = AppInfo(path: "/Applications/Microsoft OneNote.app", name: "Microsoft OneNote",
                              bundleID: "com.microsoft.onenote.mac", teamID: "UBF8T346G9", size: 0)
        XCTAssertNil(Uninstaller.confidence(
            entry: "UBF8T346G9.Office",
            app: onenote,
            location: "Group Containers",
            otherBundleIDs: ["com.microsoft.Word"],
            otherTeamIDs: ["ubf8t346g9"]
        ))

        // Common-named third-party apps must NEVER match Apple system entries
        let focus = AppInfo(path: "/Applications/Focus.app", name: "Focus", bundleID: "com.heyfocus.Focus", teamID: nil, size: 0)
        XCTAssertNil(Uninstaller.confidence(entry: "com.apple.focus.plist", app: focus, location: "Preferences"))
        let dockApp = AppInfo(path: "/Applications/Dock.app", name: "Dock", bundleID: "com.thirdparty.Dock", teamID: nil, size: 0)
        XCTAssertNil(Uninstaller.confidence(entry: "Dock", app: dockApp, location: "Application Support"))

        // Localized display name ("微信") still matches via bundleFileName ("WeChat")
        let wechat = AppInfo(path: "/Applications/WeChat.app", name: "微信", bundleID: "com.tencent.xinWeChat",
                             teamID: nil, size: 0, bundleFileName: "WeChat")
        XCTAssertEqual(Uninstaller.confidence(entry: "WeChat", app: wechat, location: "Application Support"), .medium)
    }

    func testJunkScannerRunningAppDowngradeDotfilesAndRulesJSON() throws {
        // Verify bundled Resources/rules.json decodes cleanly
        let rulesURL = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Resources/rules.json")
        let bundledRules = try RulesLoader.load(from: rulesURL)
        XCTAssertFalse(bundledRules.isEmpty)

        // Dotfiles must not match "*.*"
        XCTAssertFalse(globMatch(".TemporaryItems", "*.*"))
        XCTAssertFalse(globMatch(".com.apple.foo", "*.*"))
        XCTAssertTrue(globMatch("com.vendor.cache", "*.*"))

        let tmpHome = NSTemporaryDirectory() + "mc-junk-\(UUID().uuidString)"
        let fm = FileManager.default
        defer { try? fm.removeItem(atPath: tmpHome) }

        let caches = tmpHome + "/Library/Caches"
        let dd = tmpHome + "/Library/Developer/Xcode/DerivedData"
        try fm.createDirectory(atPath: caches + "/Google", withIntermediateDirectories: true)
        try fm.createDirectory(atPath: caches + "/SomeIdleApp", withIntermediateDirectories: true)
        try fm.createDirectory(atPath: dd + "/MyApp-abc", withIntermediateDirectories: true)
        try Data(repeating: 1, count: 4096).write(to: URL(fileURLWithPath: caches + "/Google/data.bin"))
        try Data(repeating: 1, count: 4096).write(to: URL(fileURLWithPath: caches + "/SomeIdleApp/data.bin"))
        try Data(repeating: 1, count: 4096).write(to: URL(fileURLWithPath: dd + "/MyApp-abc/build.o"))
        try Data(repeating: 1, count: 4096).write(to: URL(fileURLWithPath: caches + "/.hidden.cache"))

        let rules = [
            Rule(id: "user-caches", category: "User Caches", paths: ["~/Library/Caches/*"], exclude: ["com.apple.*"], safety: .safe, description: "Caches"),
            Rule(id: "xcode-deriveddata", category: "Xcode Junk", paths: ["~/Library/Developer/Xcode/DerivedData/*"], exclude: [], safety: .safe, description: "DerivedData")
        ]
        let running = [
            RunningAppInfo(bundleID: "com.google.Chrome", name: "Google Chrome"),
            RunningAppInfo(bundleID: "com.apple.dt.Xcode", name: "Xcode")
        ]
        let items = JunkScanner(rules: rules, ignore: [], runningApps: running, home: tmpHome, darwinCacheDir: nil).scan()

        XCTAssertFalse(items.contains { $0.path.hasSuffix(".hidden.cache") }, "Dotfiles must be skipped")
        XCTAssertEqual(items.first(where: { $0.path.hasSuffix("/Google") })?.safety, .review, "Running Chrome cache must downgrade to review")
        XCTAssertEqual(items.first(where: { $0.path.hasSuffix("/MyApp-abc") })?.safety, .review, "Running Xcode DerivedData must downgrade to review")
        XCTAssertEqual(items.first(where: { $0.path.hasSuffix("/SomeIdleApp") })?.safety, .safe)
    }

    func testRemoverRejectsSymlinkedLaunchAgentAndIgnoreBoundaries() throws {
        let tmpHome = NSTemporaryDirectory() + "mc-rem-\(UUID().uuidString)"
        let fm = FileManager.default
        defer { try? fm.removeItem(atPath: tmpHome) }
        let agents = tmpHome + "/Library/LaunchAgents"
        try fm.createDirectory(atPath: agents, withIntermediateDirectories: true)

        let realPlist = agents + "/com.vendor.agent.plist"
        (["Label": "com.vendor.agent"] as NSDictionary).write(toFile: realPlist, atomically: true)
        XCTAssertEqual(Remover.userLaunchAgentLabel(realPlist, home: tmpHome, homeResolved: tmpHome), "com.vendor.agent")

        let symPlist = agents + "/com.vendor.sym.plist"
        try fm.createSymbolicLink(atPath: symPlist, withDestinationPath: realPlist)
        XCTAssertNil(Remover.userLaunchAgentLabel(symPlist, home: tmpHome, homeResolved: tmpHome))

        XCTAssertTrue(IgnoreList.isIgnored("/tmp/foo/bar", list: ["/tmp/foo"]))
        XCTAssertFalse(IgnoreList.isIgnored("/tmp/foobar", list: ["/tmp/foo"]))
    }
}
