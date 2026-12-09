import SwiftUI
import AppKit
import ServiceManagement
import MacCleanerShared
import MacCleanerCore

/// Simple in-memory icon cache to avoid repeated IconServices disk lookups during SwiftUI list redraws.
@MainActor
private enum IconCache {
    private static let cache: NSCache<NSString, NSImage> = {
        let c = NSCache<NSString, NSImage>()
        c.countLimit = 400
        return c
    }()

    static func icon(forPath path: String) -> NSImage {
        let key = path as NSString
        if let hit = cache.object(forKey: key) { return hit }
        let img = NSWorkspace.shared.icon(forFile: path)
        cache.setObject(img, forKey: key)
        return img
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    var openMainWindow: (() -> Void)?

    func applicationWillFinishLaunching(_ notification: Notification) {
        UserDefaults.standard.register(defaults: ["NSQuitAlwaysKeepsWindows": false])
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        sender.unhide(nil)
        sender.activate(ignoringOtherApps: true)

        let windows = sender.windows
        let snapshots = windows.enumerated().map { idx, w in
            WindowSnapshot(
                index: idx,
                isPanel: w is NSPanel,
                isMiniaturized: w.isMiniaturized,
                isVisible: w.isVisible,
                canBecomeMain: w.canBecomeMain,
                isOnActiveSpace: w.isOnActiveSpace,
                isFullScreen: w.styleMask.contains(.fullScreen)
            )
        }

        switch WindowReopenPlanner.decide(windows: snapshots, hasOpenMainWindow: openMainWindow != nil) {
        case .deminiaturize(let idx):
            let w = windows[idx]
            w.deminiaturize(nil)
            w.makeKeyAndOrderFront(nil)
            return false
        case .orderFront(let idx):
            windows[idx].makeKeyAndOrderFront(nil)
            return false
        case .moveToActiveSpaceAndOrderFront(let idx):
            let w = windows[idx]
            let prevBehavior = w.collectionBehavior
            w.collectionBehavior.insert(.moveToActiveSpace)
            w.makeKeyAndOrderFront(nil)
            w.collectionBehavior = prevBehavior
            return false
        case .openMainWindow:
            openMainWindow?()
            return false
        case .fallbackToSystem:
            return true
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }
}

struct MacCleanerApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var model = AppModel()
    var body: some Scene {
        Window("MacCleaner", id: "main") {
            MainWindowHost(appDelegate: appDelegate)
                .environmentObject(model)
                .frame(minWidth: 980, minHeight: 640)
        }
        .defaultSize(width: 1120, height: 720)
    }
}

private struct MainWindowHost: View {
    @Environment(\.openWindow) private var openWindow
    let appDelegate: AppDelegate
    var body: some View {
        RootView()
            .onAppear {
                let open = openWindow
                appDelegate.openMainWindow = { open(id: "main") }
                NSApp.activate(ignoringOtherApps: true)
            }
    }
}

enum Section: String, CaseIterable, Identifiable {
    case overview = "Overview", junk = "System Junk", uninstaller = "Uninstaller", settings = "Settings"
    var id: String { rawValue }
    var icon: String {
        switch self {
        case .overview: "gauge.with.dots.needle.67percent"
        case .junk: "trash.circle"
        case .uninstaller: "shippingbox"
        case .settings: "gearshape"
        }
    }
}

@MainActor
final class AppModel: ObservableObject {
    @Published var section: Section = .overview
    @Published var rules: [Rule] = []
    @Published var rulesError: String?
    @Published var junk: [CleanItem] = []
    @Published var junkSelected: Set<String> = []
    @Published var scanning = false
    @Published var busy = false
    @Published var progress: Double = 0
    @Published var progressLabel = ""
    @Published var lastScan: Date?
    @Published var apps: [AppInfo] = []
    @Published var selectedApp: AppInfo?
    @Published var selectedAppRunning = false
    @Published var selectedAppTrashed = false
    @Published var leftovers: [CleanItem] = []
    @Published var leftoverSelected: Set<String> = []
    @Published var loadingLeftovers = false
    @Published var loadingSystemLeftovers = false
    @Published var ignore: [String] = IgnoreList.load()
    @Published var fdaReport: FDAReport = .pending
    @Published var selectedAppItem: CleanItem?
    var fda: Bool { fdaReport.status == .granted }
    @Published var lastResult: String?
    @Published var systemItems: [SystemItem] = []
    @Published var systemSelected: Set<String> = []
    @Published var systemNote: String?
    @Published var helperServiceStatus: SMAppService.Status = HelperClient.shared.service.status
    @Published var quarantine: [QuarantineEntry] = []
    @Published var quarantineError: String?

    private var scanGeneration = 0
    private var fdaRefreshGeneration = 0
    private var selectionGeneration = 0

    var helperEnabled: Bool { helperServiceStatus == .enabled }
    var helperStatus: String { HelperClient.statusText(for: helperServiceStatus) }
    var helperShort: String {
        switch helperServiceStatus {
        case .enabled: "on"
        case .requiresApproval: "needs approval"
        case .notRegistered, .notFound: "not registered"
        @unknown default: "unavailable"
        }
    }

    init(probeFDAImmediately: Bool = false) {
        if probeFDAImmediately { fdaReport = FullDiskAccess.probe() }
        do { rules = try RulesLoader.load() }
        catch { rulesError = error.localizedDescription }
    }

    func refreshFDA() {
        fdaRefreshGeneration += 1
        let gen = fdaRefreshGeneration
        Task.detached(priority: .utility) {
            let report = FullDiskAccess.probe()
            await MainActor.run {
                guard self.fdaRefreshGeneration == gen else { return }
                self.fdaReport = report
            }
        }
    }

    func scanJunk() {
        guard !scanning, !busy else { return }
        scanGeneration += 1
        let gen = scanGeneration
        scanning = true; progress = 0; progressLabel = "Starting"; junk = []; junkSelected = []
        let rules = self.rules, ignore = self.ignore
        let running = Self.runningApps()
        Task.detached(priority: .userInitiated) {
            let items = JunkScanner(rules: rules, ignore: ignore, runningApps: running).scan { p, l in
                Task { @MainActor in
                    guard self.scanGeneration == gen, self.scanning else { return }
                    self.progress = p
                    self.progressLabel = l
                }
            }
            await MainActor.run {
                guard self.scanGeneration == gen else { return }
                self.junk = items
                self.junkSelected = Set(items.filter { $0.safety == .safe && $0.deletable }.map(\.id))
                self.progress = 1
                self.progressLabel = "Done"
                self.scanning = false
                self.lastScan = Date()
            }
        }
    }

    func loadApps() {
        Uninstaller.invalidateReceiptsCache()
        Task.detached(priority: .userInitiated) {
            let a = Uninstaller.listApps()
            await MainActor.run {
                self.apps = a
                if let sel = self.selectedApp, !a.contains(where: { $0.id == sel.id }) {
                    self.selectionGeneration += 1
                    self.selectedApp = nil
                    self.selectedAppItem = nil
                    self.selectedAppRunning = false
                    self.selectedAppTrashed = false
                    self.loadingLeftovers = false
                    self.loadingSystemLeftovers = false
                    self.leftovers = []
                    self.leftoverSelected = []
                    self.systemItems = []
                    self.systemSelected = []
                    self.systemNote = nil
                }
            }
        }
    }

    static func runningApps() -> [RunningAppInfo] {
        NSWorkspace.shared.runningApplications.compactMap { app in
            guard let bid = app.bundleIdentifier?.lowercased(), bid != appBundleID.lowercased() else { return nil }
            return RunningAppInfo(bundleID: bid, name: app.localizedName ?? "")
        }
    }

    /// Bundle IDs of every other listed app, so leftovers of siblings (e.g. a Beta/Canary build) are never matched.
    func otherBundleIDs(than app: AppInfo) -> [String] {
        apps.map { $0.bundleID.lowercased() }.filter { $0 != app.bundleID.lowercased() }
    }

    /// Team IDs of every other listed app, so shared vendor containers are not flagged while siblings remain.
    func otherTeamIDs(than app: AppInfo) -> Set<String> {
        Set(apps.filter { $0.bundleID.lowercased() != app.bundleID.lowercased() }
            .compactMap { $0.teamID?.lowercased() })
    }

    static func runningInstances(of app: AppInfo) -> [NSRunningApplication] {
        let appURL = URL(fileURLWithPath: app.path).standardizedFileURL.resolvingSymlinksInPath()
        return NSWorkspace.shared.runningApplications.filter { r in
            if let bid = r.bundleIdentifier, bid.caseInsensitiveCompare(app.bundleID) == .orderedSame { return true }
            if let url = r.bundleURL?.standardizedFileURL.resolvingSymlinksInPath(), url == appURL { return true }
            return false
        }
    }

    func refreshRunningState() {
        if let app = selectedApp {
            selectedAppRunning = !Self.runningInstances(of: app).isEmpty
        } else {
            selectedAppRunning = false
        }
    }

    func quitSelectedApp() {
        guard let app = selectedApp else { return }
        let instances = Self.runningInstances(of: app)
        for inst in instances { inst.terminate() }
        Task {
            try? await Task.sleep(for: .milliseconds(800))
            self.refreshRunningState()
        }
    }

    func select(_ app: AppInfo?) {
        selectionGeneration += 1
        let gen = selectionGeneration
        selectedApp = app
        leftovers = []
        leftoverSelected = []
        selectedAppItem = nil
        selectedAppRunning = false
        selectedAppTrashed = false
        guard let app else {
            loadingLeftovers = false
            loadingSystemLeftovers = false
            systemItems = []
            systemSelected = []
            systemNote = nil
            return
        }
        selectedAppRunning = !Self.runningInstances(of: app).isEmpty
        Task.detached(priority: .userInitiated) {
            let sz = Sizer.size(app.path)
            let item = CleanItem(path: app.path, category: "Application", size: sz, safety: .review,
                                 note: "The application bundle", confidence: .high)
            await MainActor.run {
                guard self.selectionGeneration == gen else { return }
                self.selectedAppItem = item
            }
        }
        loadSystemLeftovers(app, generation: gen)
        loadingLeftovers = true
        let ignore = self.ignore
        let others = otherBundleIDs(than: app)
        let otherTeams = otherTeamIDs(than: app)
        Task.detached(priority: .userInitiated) {
            let l = Uninstaller.leftovers(for: app, ignore: ignore, includeReceipts: false,
                                          otherBundleIDs: others, otherTeamIDs: otherTeams)
            await MainActor.run {
                guard self.selectionGeneration == gen else { return }
                self.leftovers = l
                self.leftoverSelected.formUnion(l.filter { $0.confidence == .high && $0.deletable }.map(\.id))
                self.loadingLeftovers = false
            }
        }
    }

    func refreshHelper() {
        let newStatus = HelperClient.shared.service.status
        let changed = newStatus != helperServiceStatus
        helperServiceStatus = newStatus
        if changed {
            let statusText = helperStatus
            Task.detached(priority: .utility) {
                let dir = Paths.home + "/Library/Logs/MacCleaner"
                try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
                try? "\(Date()) path=\(Bundle.main.bundlePath) status=\(newStatus.rawValue) \(statusText)\n"
                    .write(toFile: dir + "/helper-status.txt", atomically: true, encoding: .utf8)
            }
            if let app = selectedApp {
                loadSystemLeftovers(app, generation: selectionGeneration)
            }
            loadQuarantine()
        }
    }

    func registerHelper() {
        do { try HelperClient.shared.register() }
        catch { lastResult = "Register: \(error.localizedDescription)" }
        refreshHelper()
        if !helperEnabled { HelperClient.shared.openLoginItems() }
    }

    func unregisterHelper() {
        do { try HelperClient.shared.unregister() }
        catch { lastResult = "Unregister: \(error.localizedDescription)" }
        refreshHelper()
    }

    func loadSystemLeftovers(_ app: AppInfo, generation: Int? = nil) {
        let gen = generation ?? selectionGeneration
        systemItems = []; systemSelected = []; systemNote = nil
        loadingSystemLeftovers = true
        let others = otherBundleIDs(than: app)
        let otherTeams = Array(otherTeamIDs(than: app))
        let extraNames = app.candidateNames.filter { $0 != app.name }
        let q = AppQuery(bundleID: app.bundleID, name: app.name, teamID: app.teamID,
                         otherBundleIDs: others, extraNames: extraNames, otherTeamIDs: otherTeams)
        let isEnabled = helperEnabled
        Task {
            var items: [SystemItem]
            var note: String? = nil
            var helperReachable = false
            if isEnabled {
                do {
                    items = try await HelperClient.shared.systemLeftovers(q)
                    helperReachable = true
                } catch {
                    items = await Task.detached { SystemLeftoverScanner.scan(q, policy: SystemPolicy()) }.value
                    note = "Helper error: \(error.localizedDescription) – showing read-only results."
                }
            } else {
                items = await Task.detached { SystemLeftoverScanner.scan(q, policy: SystemPolicy()) }.value
                note = "Helper not enabled – showing read-only results; register it in Settings to remove."
            }
            let receipts = await Task.detached {
                Uninstaller.receipts(for: app, otherBundleIDs: others).map {
                    SystemItem(path: "pkgutil:" + $0, location: "Installer Receipts", size: 0, confidence: "medium", note: "pkgutil --forget")
                }
            }.value
            guard self.selectionGeneration == gen else { return }
            self.systemItems = items + receipts
            self.systemNote = note
            self.systemSelected = helperReachable ? Set(items.filter { $0.confidence == "high" }.map(\.id)) : []
            self.loadingSystemLeftovers = false
        }
    }

    func removeSystem(_ items: [SystemItem]) {
        guard !busy, helperEnabled, !items.isEmpty else { return }
        let paths = items.map(\.path).filter { !$0.hasPrefix("pkgutil:") }
        let ids = items.map(\.path).filter { $0.hasPrefix("pkgutil:") }.map { String($0.dropFirst(8)) }
        busy = true
        Task {
            defer { self.busy = false }
            do {
                var parts: [String] = []
                var failures: [String] = []
                if !paths.isEmpty {
                    let r = try await HelperClient.shared.quarantine(paths)
                    parts.append("Quarantined \(r.succeeded.count)" + (r.failed.isEmpty ? "" : ", \(r.failed.count) failed"))
                    let doneSet = Set(r.succeeded)
                    systemItems.removeAll { doneSet.contains($0.path) }
                    systemSelected.subtract(doneSet)
                    failures.append(contentsOf: r.failed.prefix(3).map { "\(($0.key as NSString).lastPathComponent): \($0.value)" })
                    if !r.succeeded.isEmpty { loadQuarantine() }
                }
                if !ids.isEmpty {
                    let r = try await HelperClient.shared.forget(ids)
                    parts.append("Forgot \(r.succeeded.count) receipt(s)" + (r.failed.isEmpty ? "" : ", \(r.failed.count) failed"))
                    let doneIDs = Set(r.succeeded)
                    systemItems.removeAll { $0.path.hasPrefix("pkgutil:") && doneIDs.contains(String($0.path.dropFirst(8))) }
                    systemSelected.subtract(doneIDs.map { "pkgutil:" + $0 })
                    failures.append(contentsOf: r.failed.prefix(3).map { "\($0.key): \($0.value)" })
                    if !r.succeeded.isEmpty { Uninstaller.invalidateReceiptsCache() }
                }
                var msg = parts.joined(separator: ". ") + "."
                if !failures.isEmpty { msg += "\n" + failures.joined(separator: "\n") }
                lastResult = msg
            } catch {
                lastResult = "Helper error: \(error.localizedDescription)"
            }
        }
    }

    func loadQuarantine() {
        guard helperEnabled else {
            quarantine = []
            quarantineError = nil
            return
        }
        Task {
            do {
                quarantine = try await HelperClient.shared.listQuarantine()
                quarantineError = nil
            } catch {
                quarantine = []
                quarantineError = error.localizedDescription
            }
        }
    }

    func restore(_ e: QuarantineEntry) {
        guard !busy, helperEnabled else { return }
        busy = true
        Task {
            defer { self.busy = false }
            do {
                let r = try await HelperClient.shared.restore([e.id])
                lastResult = r.failed.isEmpty ? "Restored \(e.originalPath)" : "Restore failed: \(r.failed.values.joined(separator: "; "))"
            } catch {
                lastResult = "Helper error: \(error.localizedDescription)"
            }
            loadQuarantine()
        }
    }

    func purge(_ e: QuarantineEntry) {
        guard !busy, helperEnabled else { return }
        busy = true
        Task {
            defer { self.busy = false }
            do {
                let r = try await HelperClient.shared.purgeQuarantine([e.id])
                lastResult = r.failed.isEmpty ? "Permanently deleted \(e.originalPath) (\(Sizer.format(e.size)))"
                    : "Delete failed: \(r.failed.values.joined(separator: "; "))"
            } catch {
                lastResult = "Helper error: \(error.localizedDescription)"
            }
            loadQuarantine()
        }
    }

    func trash(_ items: [CleanItem]) {
        guard !busy, !scanning, !items.isEmpty else { return }
        busy = true
        Task.detached(priority: .userInitiated) {
            let r = Remover.moveToTrash(items)
            await MainActor.run {
                self.busy = false
                var msg = "Moved \(r.trashed.count) item(s) to Trash, \(Sizer.format(r.freed))."
                if !r.failed.isEmpty {
                    let reasons = r.failed.prefix(3).map { "\(($0.0 as NSString).lastPathComponent): \($0.1)" }.joined(separator: "\n")
                    msg += " \(r.failed.count) failed.\n\(reasons)"
                }
                self.lastResult = msg
                let gone = Set(r.trashed)
                self.junk.removeAll { gone.contains($0.path) }
                self.junkSelected.subtract(gone)
                self.leftovers.removeAll { gone.contains($0.path) }
                self.leftoverSelected.subtract(gone)
                if let ai = self.selectedAppItem, gone.contains(ai.path) {
                    self.selectedAppItem = nil
                    self.selectedAppTrashed = true
                    self.apps.removeAll { $0.path == ai.path }
                    self.refreshRunningState()
                }
            }
        }
    }

    func addIgnore(_ p: String) {
        let np = IgnoreList.normalize(p)
        if !ignore.contains(np) {
            ignore.append(np)
            IgnoreList.save(ignore)
        }
        let removedJunk = Set(junk.filter { IgnoreList.isIgnored($0.path, list: ignore) }.map(\.id))
        junk.removeAll { removedJunk.contains($0.id) }
        junkSelected.subtract(removedJunk)
        let removedLeftovers = Set(leftovers.filter { IgnoreList.isIgnored($0.path, list: ignore) }.map(\.id))
        leftovers.removeAll { removedLeftovers.contains($0.id) }
        leftoverSelected.subtract(removedLeftovers)
    }

    func removeIgnore(_ p: String) {
        ignore.removeAll { $0 == p }
        IgnoreList.save(ignore)
    }

    var junkCount: Int { junk.filter { $0.safety != .info }.count }
    var junkTotal: Int64 { junk.filter { $0.safety != .info }.reduce(0) { $0 + $1.size } }
    var trashSize: Int64 { junk.filter { $0.category == "Trash" }.reduce(0) { $0 + $1.size } }
    var trashUnreadable: Bool { junk.first(where: { $0.category == "Trash" })?.unreadable == true }
}

struct RootView: View {
    @EnvironmentObject var m: AppModel
    var body: some View {
        NavigationSplitView {
            List(Section.allCases, selection: Binding(get: { m.section }, set: { if let s = $0 { m.section = s } })) { s in
                Label(s.rawValue, systemImage: s.icon).tag(s)
            }
            .navigationSplitViewColumnWidth(190)
            .safeAreaInset(edge: .bottom) {
                VStack(alignment: .leading, spacing: 4) {
                    Button { m.section = .settings } label: {
                        Label(m.fda ? "Full Disk Access: on" : "Full Disk Access: off",
                              systemImage: m.fda ? "checkmark.shield.fill" : "exclamationmark.shield")
                            .foregroundStyle(m.fda ? .green : .orange).font(.caption)
                    }.buttonStyle(.plain)
                    Button { m.section = .settings } label: {
                        Label("Helper: \(m.helperShort)", systemImage: "lock.shield")
                            .font(.caption)
                            .foregroundStyle(m.helperEnabled ? .green : .secondary)
                    }.buttonStyle(.plain)
                }.frame(maxWidth: .infinity, alignment: .leading).padding(10)
            }
        } detail: {
            switch m.section {
            case .overview: OverviewView()
            case .junk: JunkView()
            case .uninstaller: UninstallerView()
            case .settings: SettingsView()
            }
        }
        .onAppear { m.refreshFDA(); m.refreshHelper() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            m.refreshFDA()
            m.refreshHelper()
            m.refreshRunningState()
        }
        .alert("MacCleaner", isPresented: Binding(get: { m.lastResult != nil }, set: { if !$0 { m.lastResult = nil } })) {
            Button("OK") {}
        } message: {
            Text(m.lastResult ?? "")
        }
    }
}

struct Card<C: View>: View {
    let title: String, icon: String, tint: Color; @ViewBuilder var content: C
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label(title, systemImage: icon).font(.headline).foregroundStyle(tint)
            content
            Spacer(minLength: 0)
        }
        .padding(16)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(RoundedRectangle(cornerRadius: 14).fill(.background.secondary))
    }
}

struct OverviewView: View {
    @EnvironmentObject var m: AppModel
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                Text("MacCleaner").font(.largeTitle.bold())
                Text("Transparent, rule-based cleanup. Everything goes to the Trash; nothing is deleted permanently.").foregroundStyle(.secondary)
                HStack(alignment: .top, spacing: 14) {
                    Card(title: "System Junk", icon: "trash.circle", tint: .pink) {
                        Text(m.lastScan == nil ? "Not scanned" : Sizer.format(m.junkTotal))
                            .font(.system(size: 30, weight: .semibold, design: .rounded))
                        Text("\(m.junkCount) items · Trash \(m.trashUnreadable ? "needs FDA" : Sizer.format(m.trashSize))")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    Card(title: "Applications", icon: "shippingbox", tint: .blue) {
                        Text("\(m.apps.count)").font(.system(size: 30, weight: .semibold, design: .rounded))
                        Text("third-party apps found").font(.caption).foregroundStyle(.secondary)
                    }
                    Card(title: "Permissions", icon: "lock.shield", tint: m.fda ? .green : .orange) {
                        Text(m.fda ? "Full Disk Access" : "Limited access").font(.title2.weight(.semibold))
                        if !m.fda {
                            HStack {
                                Button("Grant Access…") { NSWorkspace.shared.open(FullDiskAccess.settingsURL) }
                                Button("Recheck") { m.refreshFDA() }
                            }.controlSize(.small)
                            Text("Re-add this app in the list and relaunch it — see Settings.").font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
                if m.scanning { ProgressView(value: m.progress) { Text("Scanning \(m.progressLabel)…") } }
                Button { m.scanJunk(); m.section = .junk } label: {
                    Label("Smart Scan", systemImage: "sparkles").padding(.horizontal, 24).padding(.vertical, 6)
                }
                .buttonStyle(.borderedProminent).controlSize(.large).disabled(m.scanning || m.busy)
                if let e = m.rulesError { Text("Rules error: \(e)").foregroundStyle(.red) }
            }.padding(28)
        }
        .onAppear { if m.apps.isEmpty { m.loadApps() } }
    }
}

struct SafetyBadge: View {
    let s: Safety
    var body: some View {
        Text(s.rawValue.capitalized).font(.caption2.bold()).padding(.horizontal, 6).padding(.vertical, 2)
            .background(Capsule().fill(color.opacity(0.18))).foregroundStyle(color)
    }
    var color: Color { switch s { case .safe: .green; case .review: .orange; case .caution: .red; case .info: .gray } }
}

struct ItemRow: View {
    let item: CleanItem
    @Binding var selected: Set<String>
    var allowIgnore: Bool = true
    var onIgnore: (String) -> Void
    var body: some View {
        HStack(spacing: 10) {
            Toggle("", isOn: Binding(get: { selected.contains(item.id) },
                                     set: { if $0 { selected.insert(item.id) } else { selected.remove(item.id) } }))
                .labelsHidden().disabled(!item.deletable)
            if item.path.hasPrefix("pkgutil:") {
                Image(systemName: "doc.text").foregroundStyle(.secondary).frame(width: 22, height: 22)
            } else {
                Image(nsImage: IconCache.icon(forPath: item.path)).resizable().frame(width: 22, height: 22)
            }
            VStack(alignment: .leading, spacing: 1) {
                Text((item.path as NSString).lastPathComponent).lineLimit(1)
                Text(Paths.abbreviatingHome(item.path)).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
            Spacer()
            if let c = item.confidence {
                Text(c.rawValue).font(.caption2).foregroundStyle(c == .high ? .green : c == .medium ? .orange : .secondary)
            }
            SafetyBadge(s: item.safety)
            Text(item.unreadable == true ? "Needs FDA" : Sizer.format(item.size))
                .monospacedDigit()
                .foregroundStyle(item.unreadable == true ? .orange : .primary)
                .frame(width: 80, alignment: .trailing)
        }
        .help(item.note)
        .contextMenu {
            if !item.path.hasPrefix("pkgutil:") {
                Button("Reveal in Finder") { NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: item.path)]) }
                if allowIgnore {
                    Button("Always Ignore") { onIgnore(item.path) }
                }
            }
        }
    }
}

struct ReviewBar: View {
    let items: [CleanItem]
    let busy: Bool
    let action: ([CleanItem]) -> Void
    @State private var confirm = false
    @State private var pendingItems: [CleanItem] = []
    var body: some View {
        HStack {
            Text("\(items.count) selected · \(Sizer.format(items.reduce(0) { $0 + $1.size }))").font(.headline)
            Spacer()
            if busy { ProgressView().controlSize(.small) }
            Button(role: .destructive) {
                pendingItems = items
                confirm = true
            } label: { Label("Move to Trash…", systemImage: "trash") }
                .buttonStyle(.borderedProminent).disabled(items.isEmpty || busy)
        }
        .padding(12).background(.bar)
        .confirmationDialog("Move \(pendingItems.count) item(s) to the Trash?", isPresented: $confirm) {
            Button("Move to Trash", role: .destructive) {
                let snapshot = pendingItems
                pendingItems = []
                action(snapshot)
            }
        } message: { Text("Items are moved to the Trash (not permanently deleted). You can restore them from the Trash.") }
    }
}

struct JunkView: View {
    @EnvironmentObject var m: AppModel
    var groups: [(String, [CleanItem])] {
        Dictionary(grouping: m.junk, by: \.category)
            .map { ($0.key, $0.value) }
            .sorted { $0.1.reduce(0) { $0 + $1.size } > $1.1.reduce(0) { $0 + $1.size } }
    }
    var body: some View {
        VStack(spacing: 0) {
            HStack {
                VStack(alignment: .leading) {
                    Text("System Junk").font(.title.bold())
                    Text("\(m.rules.count) rules · \(Sizer.format(m.junkTotal)) found").foregroundStyle(.secondary)
                }
                Spacer()
                if m.scanning { ProgressView(value: m.progress).frame(width: 160); Text(m.progressLabel).font(.caption) }
                Button(m.lastScan == nil ? "Scan" : "Rescan") { m.scanJunk() }.disabled(m.scanning || m.busy)
            }.padding()
            List {
                ForEach(groups, id: \.0) { g in
                    SwiftUI.Section {
                        ForEach(g.1) { ItemRow(item: $0, selected: $m.junkSelected, onIgnore: m.addIgnore) }
                    } header: {
                        HStack {
                            Text(g.0)
                            Spacer()
                            if g.1.allSatisfy({ $0.unreadable == true }) {
                                Text("Needs FDA").foregroundStyle(.orange)
                            } else {
                                Text(Sizer.format(g.1.reduce(0) { $0 + $1.size }))
                            }
                        }
                    }
                }
            }
            .overlay {
                if m.junk.isEmpty && !m.scanning {
                    ContentUnavailableView("No scan yet", systemImage: "sparkles",
                                           description: Text("Click Scan to find caches, logs and developer junk."))
                }
            }
            ReviewBar(items: m.junk.filter { m.junkSelected.contains($0.id) }, busy: m.busy || m.scanning) { snapshot in
                m.trash(snapshot)
            }
        }
    }
}

struct UninstallerView: View {
    @EnvironmentObject var m: AppModel
    @State private var search = ""
    var filtered: [AppInfo] {
        m.apps.filter { search.isEmpty || $0.name.localizedCaseInsensitiveContains(search) || $0.bundleID.localizedCaseInsensitiveContains(search) }
    }
    var body: some View {
        HStack(spacing: 0) {
            VStack(spacing: 0) {
                HStack(spacing: 6) {
                    TextField("Search apps", text: $search).textFieldStyle(.roundedBorder)
                    Button { m.loadApps() } label: { Image(systemName: "arrow.clockwise") }
                        .buttonStyle(.borderless)
                        .help("Refresh app list")
                }.padding(10)
                List(filtered, selection: Binding(get: { m.selectedApp?.id }, set: { id in m.select(m.apps.first { $0.id == id }) })) { a in
                    HStack(spacing: 8) {
                        Image(nsImage: IconCache.icon(forPath: a.path)).resizable().frame(width: 26, height: 26)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(a.name).lineLimit(1)
                            Text(a.bundleID).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                        }
                    }.tag(a.id)
                }
            }
            .frame(minWidth: 240, idealWidth: 270, maxWidth: 320)
            Divider()
            detail.frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .background(Color(nsColor: .windowBackgroundColor))
        .onAppear { if m.apps.isEmpty { m.loadApps() } }
    }

    @ViewBuilder var detail: some View {
        if let a = m.selectedApp {
            VStack(spacing: 0) {
                HStack(spacing: 12) {
                    Image(nsImage: IconCache.icon(forPath: a.path)).resizable().frame(width: 44, height: 44)
                    VStack(alignment: .leading) {
                        Text(a.name).font(.title2.bold()).lineLimit(1)
                        Text("\(a.bundleID) · Team \(a.teamID ?? "unsigned")").font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    }
                    Spacer()
                    if m.loadingLeftovers || m.loadingSystemLeftovers { ProgressView().controlSize(.small) }
                }.padding(.horizontal, 16).padding(.vertical, 12)
                if m.selectedAppRunning {
                    HStack(spacing: 10) {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                        Text("\(a.name) is currently running. Quit it before uninstalling to avoid incomplete cleanup.")
                            .font(.caption)
                        Spacer()
                        Button("Quit App") { m.quitSelectedApp() }.controlSize(.small)
                    }
                    .padding(.horizontal, 16).padding(.vertical, 8)
                    .background(Color.orange.opacity(0.12))
                }
                Divider()
                List {
                    SwiftUI.Section("Application") {
                        if let ai = m.selectedAppItem {
                            ItemRow(item: ai, selected: $m.leftoverSelected, allowIgnore: false, onIgnore: m.addIgnore)
                        } else if m.selectedAppTrashed {
                            Text("Application moved to Trash").foregroundStyle(.secondary)
                        } else {
                            HStack { ProgressView().controlSize(.small); Text("Measuring…").foregroundStyle(.secondary) }
                        }
                    }
                    SwiftUI.Section("Leftovers in ~/Library (\(m.leftovers.count))") {
                        if m.leftovers.isEmpty && !m.loadingLeftovers { Text("No leftovers found").foregroundStyle(.secondary) }
                        ForEach(m.leftovers) { ItemRow(item: $0, selected: $m.leftoverSelected, onIgnore: m.addIgnore) }
                    }
                    SwiftUI.Section {
                        if let n = m.systemNote { Text(n).font(.caption).foregroundStyle(.orange) }
                        if m.loadingSystemLeftovers {
                            HStack { ProgressView().controlSize(.small); Text("Scanning system leftovers…").foregroundStyle(.secondary) }
                        } else if m.systemItems.isEmpty {
                            Text("No system-level leftovers found").foregroundStyle(.secondary)
                        }
                        ForEach(m.systemItems) { s in SystemRow(item: s, selected: $m.systemSelected, enabled: m.helperEnabled && m.systemNote == nil) }
                    } header: { Text("System-level leftovers in /Library & receipts (\(m.systemItems.count)) · needs helper") }
                }
                .listStyle(.inset)
                Divider()
                ActionBar(
                    userItems: userSelected(a),
                    systemItems: m.systemItems.filter { m.systemSelected.contains($0.id) },
                    helperEnabled: m.helperEnabled && m.systemNote == nil,
                    busy: m.busy,
                    loadingUser: m.loadingLeftovers,
                    loadingSystem: m.loadingSystemLeftovers,
                    trash: { snapshot in m.trash(snapshot) },
                    quarantine: { snapshot in m.removeSystem(snapshot) }
                )
            }
        } else {
            ContentUnavailableView("Select an app", systemImage: "shippingbox",
                                   description: Text("Leftovers are matched by bundle ID, team ID and app name."))
        }
    }

    func userSelected(_ a: AppInfo) -> [CleanItem] {
        var l = m.leftovers.filter { m.leftoverSelected.contains($0.id) }
        if m.leftoverSelected.contains(a.path), let ai = m.selectedAppItem { l.append(ai) }
        return l
    }
}

struct SystemRow: View {
    let item: SystemItem; @Binding var selected: Set<String>; let enabled: Bool
    var body: some View {
        HStack(spacing: 10) {
            Toggle("", isOn: Binding(get: { selected.contains(item.id) },
                                     set: { if $0 { selected.insert(item.id) } else { selected.remove(item.id) } }))
                .labelsHidden().disabled(!enabled)
            Image(systemName: item.path.hasPrefix("pkgutil:") ? "doc.text" : "lock.shield").foregroundStyle(.purple).frame(width: 22)
            VStack(alignment: .leading, spacing: 1) {
                Text((item.path as NSString).lastPathComponent).lineLimit(1)
                Text(item.path).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
            Spacer(minLength: 8)
            Text(item.confidence).font(.caption2).foregroundStyle(item.confidence == "high" ? .green : .orange)
            Text(Sizer.format(item.size)).monospacedDigit().frame(width: 80, alignment: .trailing)
        }.help(item.note)
    }
}

/// One bottom bar for both kinds of deletion, freezing the exact confirmed snapshot to prevent TOCTOU.
struct ActionBar: View {
    let userItems: [CleanItem]
    let systemItems: [SystemItem]
    let helperEnabled: Bool
    let busy: Bool
    let loadingUser: Bool
    let loadingSystem: Bool
    let trash: ([CleanItem]) -> Void
    let quarantine: ([SystemItem]) -> Void
    @State private var confirmUser = false
    @State private var confirmSys = false
    @State private var pendingUserItems: [CleanItem] = []
    @State private var pendingSystemItems: [SystemItem] = []
    var body: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text("\(userItems.count) selected · \(Sizer.format(userItems.reduce(0) { $0 + $1.size }))").font(.headline)
                if !systemItems.isEmpty {
                    Text("+ \(systemItems.count) system item(s) · \(Sizer.format(systemItems.reduce(0) { $0 + $1.size }))")
                        .font(.caption).foregroundStyle(.purple)
                }
            }
            Spacer()
            if busy { ProgressView().controlSize(.small) }
            if !systemItems.isEmpty {
                Button {
                    pendingSystemItems = systemItems
                    confirmSys = true
                } label: { Label("Quarantine…", systemImage: "lock.shield") }
                    .tint(.purple).disabled(!helperEnabled || busy || loadingSystem).fixedSize()
            }
            Button(role: .destructive) {
                pendingUserItems = userItems
                confirmUser = true
            } label: { Label("Move to Trash…", systemImage: "trash") }
                .buttonStyle(.borderedProminent).disabled(userItems.isEmpty || busy || loadingUser).fixedSize()
        }
        .padding(12).background(.bar)
        .confirmationDialog("Move \(pendingUserItems.count) item(s) to the Trash?", isPresented: $confirmUser) {
            Button("Move to Trash", role: .destructive) {
                let snapshot = pendingUserItems
                pendingUserItems = []
                trash(snapshot)
            }
        } message: { Text("Items are moved to the Trash (not permanently deleted).") }
        .confirmationDialog("Quarantine \(pendingSystemItems.count) system item(s)?", isPresented: $confirmSys) {
            Button("Quarantine", role: .destructive) {
                let snapshot = pendingSystemItems
                pendingSystemItems = []
                quarantine(snapshot)
            }
        } message: { Text("The privileged helper moves them to /Library/Application Support/MacCleaner/Quarantine (restorable or deletable in Settings). Launch daemons/agents are unloaded once moved (and reloaded on restore); receipts are forgotten with pkgutil --forget (not restorable).") }
    }
}

struct SettingsView: View {
    @EnvironmentObject var m: AppModel
    @State private var pendingPurge: QuarantineEntry?
    var body: some View {
        Form {
            SwiftUI.Section("Full Disk Access") {
                HStack {
                    Image(systemName: m.fda ? "checkmark.circle.fill" : "xmark.circle").foregroundStyle(m.fda ? .green : .orange)
                    Text(m.fdaReport.text).fontWeight(.medium)
                    Spacer()
                    Button("Open Privacy Settings") { NSWorkspace.shared.open(FullDiskAccess.settingsURL) }
                    Button("Recheck") { m.refreshFDA() }
                }
                LabeledContent("This app", value: m.fdaReport.bundlePath)
                LabeledContent("Code signature", value: m.fdaReport.signature)
                ForEach(m.fdaReport.probes, id: \.name) { p in
                    LabeledContent(p.name) {
                        Text(p.result + (p.errno != 0 ? " (errno \(p.errno))" : ""))
                            .foregroundStyle(p.result == "readable" ? .green : p.result == "denied" ? .orange : .secondary)
                    }
                }
                if !m.fda {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Already enabled but still shown as off?").font(.caption.bold())
                        Text("• macOS ties the grant to this exact build. After a rebuild or replacing the app the old entry is stale: in Full Disk Access select MacCleaner, click −, then + and add \(m.fdaReport.bundlePath), switch it on.").font(.caption)
                        Text("• Then quit MacCleaner (⌘Q) and open it again – FDA only applies to processes started after the grant.").font(.caption)
                        if !m.fdaReport.inApplications { Text("• Run the app from /Applications (current location differs).").font(.caption).foregroundStyle(.orange) }
                        if !m.fdaReport.signatureStable { Text("• This build is ad-hoc signed, so the grant breaks on every rebuild. Use a build signed with a developer certificate.").font(.caption).foregroundStyle(.orange) }
                    }
                }
            }
            SwiftUI.Section("Privileged Helper") {
                LabeledContent("Status", value: m.helperStatus)
                HStack {
                    Button("Register Helper") { m.registerHelper() }
                    Button("Unregister") { m.unregisterHelper() }
                    Button("Open Login Items Settings") { HelperClient.shared.openLoginItems() }
                    Button("Refresh") { m.refreshHelper(); m.loadQuarantine() }
                }
                Text("After registering, approve “MacCleaner” in System Settings › General › Login Items & Extensions (Allow in the Background).").font(.caption).foregroundStyle(.secondary)
            }
            SwiftUI.Section("Quarantine (\(m.quarantine.count))") {
                if let err = m.quarantineError {
                    Text("Failed to load quarantine: \(err)").font(.caption).foregroundStyle(.orange)
                } else if m.quarantine.isEmpty {
                    Text(m.helperEnabled ? "Empty" : "Helper not enabled").foregroundStyle(.secondary)
                }
                ForEach(m.quarantine) { e in
                    HStack {
                        VStack(alignment: .leading) {
                            Text(e.originalPath).font(.caption.monospaced())
                            Text("\(e.date.formatted()) · \(Sizer.format(e.size))").font(.caption2).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Restore") { m.restore(e) }.disabled(m.busy)
                        Button("Delete…", role: .destructive) { pendingPurge = e }.disabled(m.busy)
                    }
                }
            }
            SwiftUI.Section("Rules") {
                LabeledContent("Rules file", value: RulesLoader.url?.path ?? "missing")
                ForEach(m.rules) { r in
                    VStack(alignment: .leading) {
                        HStack { Text(r.category).bold(); SafetyBadge(s: r.safety) }
                        Text(r.paths.joined(separator: ", ")).font(.caption.monospaced())
                        Text(r.description).font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            SwiftUI.Section("Ignore list") {
                if m.ignore.isEmpty { Text("Right-click any item → Always Ignore").foregroundStyle(.secondary) }
                ForEach(m.ignore, id: \.self) { p in
                    HStack {
                        Text(p).font(.caption.monospaced())
                        Spacer()
                        Button("Remove") { m.removeIgnore(p) }
                    }
                }
            }
            SwiftUI.Section("Safety") {
                Text("User items go to the Trash via FileManager.trashItem; system items go to a root-owned quarantine via the helper (restorable or permanently deletable in Settings). System locations, Apple items, personal folders (Desktop, Documents, Downloads, etc.), and top-level Library folders are hard-blocked.").font(.caption)
            }
        }
        .formStyle(.grouped)
        .onAppear { m.refreshHelper(); if m.helperEnabled { m.loadQuarantine() } }
        .confirmationDialog("Permanently delete quarantined item?", isPresented: Binding(get: { pendingPurge != nil }, set: { if !$0 { pendingPurge = nil } })) {
            if let e = pendingPurge {
                Button("Delete Permanently", role: .destructive) {
                    pendingPurge = nil
                    m.purge(e)
                }
            }
        } message: {
            if let e = pendingPurge {
                Text("This permanently deletes \(e.originalPath) (\(Sizer.format(e.size))) from quarantine and cannot be undone.")
            }
        }
    }
}
