import Foundation
import SwiftUI
import AppKit
import MacCleanerShared
import MacCleanerCore

@main
enum Entry {
    static func main() {
        let args = CommandLine.arguments
        if args.contains("--fda-probe") {
            let enc = JSONEncoder(); enc.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
            print(String(data: try! enc.encode(FullDiskAccess.probe()), encoding: .utf8)!); exit(0)
        }
        if args.contains("--helper-status") { print(HelperClient.shared.statusText, HelperClient.shared.service.status.rawValue); exit(0) }
        if let i = args.firstIndex(of: "--render-snapshots"), i + 1 < args.count { Snapshots.run(dir: args[i + 1]); exit(0) }
        if args.contains("--dry-run-report") { DryRun.run(includeApps: !args.contains("--junk-only")); exit(0) }
        MacCleanerApp.main()
    }
}

enum DryRun {
    struct Cat: Codable { let category: String; let items: Int; let bytes: Int64; let human: String }
    struct AppSummary: Codable { let name: String; let bundleID: String; let teamID: String?; let leftovers: Int; let bytes: Int64; let high: Int; let medium: Int; let low: Int; let receipts: [String] }
    struct Report: Codable {
        var dryRun = true; let generatedAt: String; let rulesFile: String?; let fullDiskAccess: Bool; let darwinUserCacheDir: String?
        let junkTotalBytes: Int64; let junkTotalHuman: String; let junkDeletableBytes: Int64; let trashBytes: Int64
        let categories: [Cat]; let topItems: [CleanItem]; let protectedChecks: [String: Bool]
        let appsScanned: Int; let apps: [AppSummary]
    }
    static func run(includeApps: Bool) {
        let rules = (try? RulesLoader.load()) ?? []
        let running = NSWorkspace.shared.runningApplications.compactMap { app -> RunningAppInfo? in
            guard let bid = app.bundleIdentifier?.lowercased(), bid != appBundleID.lowercased() else { return nil }
            return RunningAppInfo(bundleID: bid, name: app.localizedName ?? "")
        }
        let items = JunkScanner(rules: rules, ignore: IgnoreList.load(), runningApps: running).scan()
        var cats: [String: (Int, Int64)] = [:]
        for i in items { cats[i.category, default: (0, 0)].0 += 1; cats[i.category, default: (0, 0)].1 += i.size }
        let catList = cats.map { Cat(category: $0.key, items: $0.value.0, bytes: $0.value.1, human: Sizer.format($0.value.1)) }.sorted { $0.bytes > $1.bytes }
        let junk = items.filter { $0.safety != .info }
        let total = junk.reduce(0) { $0 + $1.size }
        let del = junk.filter { $0.deletable }.reduce(0) { $0 + $1.size }
        let trash = items.filter { $0.category == "Trash" }.reduce(0) { $0 + $1.size }
        let h = Paths.home
        let checks = [
            "/", "/System/Library", "/usr/bin", h, h + "/Library", h + "/Library/Caches",
            h + "/Documents/x", h + "/Desktop/x", h + "/Library/Logs/MacCleaner",
            h + "/Library/Preferences/com.apple.dock.plist", h + "/Library/Application Support/Dock",
            h + "/Library/Caches/com.example.test", "/Applications/Foo.app", "/Applications/MacCleaner.app"
        ]
        var pc: [String: Bool] = [:]
        for c in checks { pc[c] = Protection.isProtected(c) }
        var apps: [AppSummary] = []
        var appsCount = 0
        if includeApps {
            let list = Uninstaller.listApps(); appsCount = list.count
            let allIDs = list.map { $0.bundleID.lowercased() }
            for a in list {
                let others = allIDs.filter { $0 != a.bundleID.lowercased() }
                let otherTeams = Set(list.filter { $0.bundleID.lowercased() != a.bundleID.lowercased() }.compactMap { $0.teamID?.lowercased() })
                let files = Uninstaller.leftovers(for: a, ignore: [], includeReceipts: false, otherBundleIDs: others, otherTeamIDs: otherTeams)
                let recs = Uninstaller.receipts(for: a, otherBundleIDs: others)
                apps.append(AppSummary(
                    name: a.name, bundleID: a.bundleID, teamID: a.teamID, leftovers: files.count,
                    bytes: files.reduce(0) { $0 + $1.size },
                    high: files.filter { $0.confidence == .high }.count,
                    medium: files.filter { $0.confidence == .medium }.count,
                    low: files.filter { $0.confidence == .low }.count,
                    receipts: recs
                ))
            }
            apps.sort { $0.bytes > $1.bytes }
        }
        let r = Report(generatedAt: ISO8601DateFormatter().string(from: Date()), rulesFile: RulesLoader.url?.path, fullDiskAccess: FullDiskAccess.granted(),
                       darwinUserCacheDir: Paths.darwinUserCacheDir, junkTotalBytes: total, junkTotalHuman: Sizer.format(total), junkDeletableBytes: del,
                       trashBytes: trash, categories: catList, topItems: Array(junk.prefix(15)), protectedChecks: pc, appsScanned: appsCount, apps: apps)
        let enc = JSONEncoder(); enc.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        print(String(data: try! enc.encode(r), encoding: .utf8)!)
    }
}

// MARK: - Offscreen layout verification (no screen-recording permission needed)
enum Snapshots {
    @MainActor static func run(dir: String) {
        let app = NSApplication.shared; app.setActivationPolicy(.accessory)
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        let m = AppModel(probeFDAImmediately: true)
        m.apps = Uninstaller.listApps()
        if let pick = m.apps.first(where: { $0.name == "Obsidian" }) ?? m.apps.first(where: { $0.name == "CleanMyMac" }) ?? m.apps.first {
            m.selectedApp = pick
            m.selectedAppItem = CleanItem(path: pick.path, category: "Application", size: Sizer.size(pick.path), safety: .review, note: "", confidence: .high)
            m.leftovers = Uninstaller.leftovers(for: pick, ignore: [], includeReceipts: false,
                                                otherBundleIDs: m.otherBundleIDs(than: pick),
                                                otherTeamIDs: m.otherTeamIDs(than: pick))
            m.leftoverSelected = Set(m.leftovers.filter { $0.confidence == .high }.map(\.id))
            var sys = SystemLeftoverScanner.scan(AppQuery(bundleID: pick.bundleID, name: pick.name, teamID: pick.teamID), policy: SystemPolicy())
            sys += [SystemItem(path: "/Library/LaunchDaemons/\(pick.bundleID).helper.plist", location: "/Library/LaunchDaemons", size: 4096, confidence: "high", note: "demo row"),
                    SystemItem(path: "pkgutil:\(pick.bundleID).pkg", location: "Installer Receipts", size: 0, confidence: "medium", note: "demo row")]
            m.systemItems = sys
            m.systemSelected = m.helperEnabled ? Set(sys.filter { $0.confidence == "high" }.map(\.id)) : []
            if !m.helperEnabled {
                m.systemNote = "Helper not enabled – showing read-only results; register it in Settings to remove."
            }
        }
        for (name, section, w, h) in [("uninstaller-980x640", Section.uninstaller, 980, 640), ("uninstaller-1120x720", .uninstaller, 1120, 720),
                                      ("overview-980x640", .overview, 980, 640), ("settings-980x640", .settings, 980, 640), ("junk-980x640", .junk, 980, 640)] {
            m.section = section
            let host = NSHostingView(rootView: RootView().environmentObject(m).background(Color(nsColor: .windowBackgroundColor)).frame(width: CGFloat(w), height: CGFloat(h)))
            let win = NSWindow(contentRect: NSRect(x: 0, y: 0, width: w, height: h), styleMask: [.titled, .resizable, .fullSizeContentView], backing: .buffered, defer: false)
            win.contentView = host; win.setContentSize(NSSize(width: w, height: h)); win.orderBack(nil)
            win.contentView?.layoutSubtreeIfNeeded()
            RunLoop.current.run(until: Date().addingTimeInterval(1.5))
            win.contentView?.layoutSubtreeIfNeeded()
            let v = win.contentView!
            guard let rep = v.bitmapImageRepForCachingDisplay(in: v.bounds) else { continue }
            v.cacheDisplay(in: v.bounds, to: rep)
            try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: "\(dir)/\(name).png"))
            print("wrote \(name).png \(rep.pixelsWide)x\(rep.pixelsHigh)")
            win.orderOut(nil)
        }
    }
}
