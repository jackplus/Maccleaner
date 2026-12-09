import Foundation

public let helperMachService = "com.tedji.MacCleaner.Helper"
public let helperPlistName = "com.tedji.MacCleaner.Helper.plist"
public let appBundleID = "com.tedji.MacCleaner"
public let helperVersion = "1.3.0"

/// All payloads are JSON `Data` so no NSSecureCoding class allowlists are needed.
@objc public protocol MacCleanerHelperProtocol {
    func version(reply: @escaping (String) -> Void)
    func listSystemLeftovers(_ query: Data, reply: @escaping (Data?, String?) -> Void)
    func quarantine(_ paths: [String], reply: @escaping (Data?, String?) -> Void)
    func forgetReceipts(_ ids: [String], reply: @escaping (Data?, String?) -> Void)
    func listQuarantine(reply: @escaping (Data?, String?) -> Void)
    func restore(_ entryIDs: [String], reply: @escaping (Data?, String?) -> Void)
    func purgeQuarantine(_ entryIDs: [String], reply: @escaping (Data?, String?) -> Void)
}

public struct AppQuery: Codable {
    public var bundleID: String
    public var name: String
    public var teamID: String?
    /// Bundle IDs of the OTHER installed apps, so their files are never attributed to this one. Optional for wire compatibility.
    public var otherBundleIDs: [String]?
    /// Additional candidate names (e.g., unlocalized .app filename stem) for matching localized apps.
    public var extraNames: [String]?
    /// Team IDs of OTHER installed apps, so shared vendor files are not attributed when siblings remain.
    public var otherTeamIDs: [String]?

    public init(bundleID: String, name: String, teamID: String?, otherBundleIDs: [String]? = nil,
                extraNames: [String]? = nil, otherTeamIDs: [String]? = nil) {
        self.bundleID = bundleID
        self.name = name
        self.teamID = teamID
        self.otherBundleIDs = otherBundleIDs
        self.extraNames = extraNames
        self.otherTeamIDs = otherTeamIDs
    }
}

public struct SystemItem: Codable, Hashable, Identifiable {
    public var id: String { path }
    public let path: String, location: String, size: Int64, confidence: String, note: String
    public init(path: String, location: String, size: Int64, confidence: String, note: String) {
        self.path = path; self.location = location; self.size = size; self.confidence = confidence; self.note = note
    }
}

public struct OpResult: Codable {
    public var succeeded: [String] = []
    public var failed: [String: String] = [:]
    public init() {}
}

public struct QuarantineEntry: Codable, Identifiable, Hashable {
    public let id: String, originalPath: String, quarantinedPath: String, date: Date, size: Int64
    public init(id: String, originalPath: String, quarantinedPath: String, date: Date, size: Int64) {
        self.id = id; self.originalPath = originalPath; self.quarantinedPath = quarantinedPath; self.date = date; self.size = size
    }
}

public enum JSON {
    public static func enc<T: Encodable>(_ v: T) -> Data {
        (try? encThrowing(v)) ?? Data()
    }
    public static func encThrowing<T: Encodable>(_ v: T) throws -> Data {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .iso8601
        return try e.encode(v)
    }
    public static func dec<T: Decodable>(_ t: T.Type, _ d: Data) -> T? {
        let x = JSONDecoder()
        x.dateDecodingStrategy = .iso8601
        return try? x.decode(t, from: d)
    }
}

/// Shared name-matching helpers that avoid corrupting reverse-DNS identifiers with `deletingPathExtension`.
public enum NameMatch {
    private static let knownExtensions = [
        ".savedstate", ".binarycookies", ".plist", ".lockfile", ".app",
        ".log", ".cache", ".sqlite", ".db", ".sfl2", ".sfl3", ".sfl4", ".bom", ".pkg"
    ]

    public static func stripKnownExtension(_ lowercasedName: String) -> String {
        for ext in knownExtensions where lowercasedName.hasSuffix(ext) {
            return String(lowercasedName.dropLast(ext.count))
        }
        return lowercasedName
    }

    public static func normalize(_ s: String) -> String {
        s.lowercased().filter { $0.isLetter || $0.isNumber }
    }

    public static func matchesBundleID(_ lowercasedCandidate: String, bundleID lowercasedBID: String) -> Bool {
        guard lowercasedBID.count >= 3, lowercasedBID.contains(".") else { return false }
        let base = stripKnownExtension(lowercasedCandidate)
        return lowercasedCandidate == lowercasedBID
            || base == lowercasedBID
            || lowercasedCandidate.hasPrefix(lowercasedBID + ".")
            || lowercasedCandidate.hasPrefix(lowercasedBID + "-")
            || base.hasPrefix(lowercasedBID + ".")
            || base.hasPrefix(lowercasedBID + "-")
    }

    /// True when the candidate belongs to a DIFFERENT installed app, e.g. `com.google.chrome.canary` while uninstalling
    /// `com.google.chrome`, or `com.anthropic.claude-code-url-handler` while uninstalling Claude.
    /// When the other app's ID is a parent of ours (we are `x.app.beta`, it is `x.app`) only candidates that do not match us count.
    public static func matchesOtherInstalledBundle(_ lowercasedCandidate: String, bundleID lowercasedBID: String, others: [String]) -> Bool {
        for raw in others {
            let o = raw.lowercased()
            guard o != lowercasedBID, matchesBundleID(lowercasedCandidate, bundleID: o) else { continue }
            if (lowercasedBID.hasPrefix(o + ".") || lowercasedBID.hasPrefix(o + "-")),
               matchesBundleID(lowercasedCandidate, bundleID: lowercasedBID) {
                continue
            }
            return true
        }
        return false
    }
}

/// Path policy enforced inside the root helper. `root` is "" in production; a temp dir in self-test.
public struct SystemPolicy {
    public static let allowedDirs = [
        "/Library/Application Support", "/Library/Caches", "/Library/Preferences", "/Library/LaunchAgents",
        "/Library/LaunchDaemons", "/Library/PrivilegedHelperTools", "/Library/Logs"
    ]
    static let denyPrefixes = [
        "/System", "/usr", "/bin", "/sbin", "/etc", "/private/etc", "/private/var/db",
        "/dev", "/Applications", "/Users", "/Volumes"
    ]
    static let appleNames: Set<String> = [
        "apple", "app store", "crashreporter", "mobilesync", "mobile sync", "applepushservice",
        "ilifemediabrowser", "script editor", "systemmigration", "dirservices", "directoryservice",
        "opendirectory", "systemconfiguration", "logging", "btserver", "livefsd", "windowserver", "xsan",
        "replayd", "diagnosticreports", "audio", "colorsync", "keychains", "displaybundles",
        "coreanalytics", "trial", "networkserviceproxy", "aonsensed", "retaildemo", "installer", "dmg", "ipp"
    ]
    public let root: String
    public let ownBundlePath: String?
    public init(root: String = "", ownBundlePath: String? = nil) {
        self.root = root
        self.ownBundlePath = ownBundlePath
    }

    public func realpathOf(_ p: String) -> String? {
        guard let r = realpath(p, nil) else { return nil }
        defer { free(r) }
        return String(cString: r)
    }

    public func isSymlink(_ p: String) -> Bool {
        var st = stat()
        guard lstat(p, &st) == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFLNK
    }

    public func isRealDirectory(_ p: String) -> Bool {
        var st = stat()
        guard lstat(p, &st) == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFDIR
    }

    public var quarantineParent: String { root + "/Library/Application Support/MacCleaner" }
    public var quarantineBase: String { quarantineParent + "/Quarantine" }
    public func allowedDir(_ d: String) -> String { root + d }

    /// Common structural & policy checks independent of whether `path` currently exists.
    private func checkCommon(_ path: String) -> String? {
        guard path.hasPrefix("/"), !path.contains("\0") else {
            return "not a clean absolute path"
        }
        // Component-based normalization check (avoid NSString.standardizingPath which strips leading "/private").
        let comps = path.split(separator: "/", omittingEmptySubsequences: false)
        if comps.count < 2 || path.hasSuffix("/") || comps.dropFirst().contains(where: { $0.isEmpty || $0 == "." || $0 == ".." }) {
            return "path not normalized"
        }
        let name = (path as NSString).lastPathComponent
        let lname = name.lowercased()
        if name.isEmpty || name == "." || name.hasPrefix(".") { return "hidden or empty name" }
        if lname.hasPrefix("com.apple.") || lname.hasPrefix("org.cups.") || Self.appleNames.contains(lname) { return "Apple item" }
        if lname == "maccleaner" || lname.hasPrefix("com.tedji.maccleaner") { return "MacCleaner's own item" }
        if root.isEmpty {
            for d in Self.denyPrefixes where path == d || path.hasPrefix(d + "/") { return "denied system location" }
        }
        if let own = ownBundlePath, path == own || path.hasPrefix(own + "/") { return "helper's own bundle" }
        let parent = (path as NSString).deletingLastPathComponent
        guard let rp = realpathOf(parent) else { return "parent unresolvable" }
        let ok = Self.allowedDirs.contains { realpathOf(allowedDir($0)) == rp }
        return ok ? nil : "parent folder is not in the allowlist"
    }

    /// nil = allowed for quarantine/scan; otherwise the refusal reason.
    public func check(_ path: String) -> String? {
        if let why = checkCommon(path) { return why }
        var st = stat()
        guard lstat(path, &st) == 0 else { return "does not exist" }
        return nil
    }

    /// nil = allowed as a restore destination (must NOT exist, including as a dangling symlink).
    public func checkRestoreDestination(_ path: String) -> String? {
        if let why = checkCommon(path) { return why }
        var st = stat()
        if lstat(path, &st) == 0 { return "original location is occupied" }
        return nil
    }

    public static func validReceiptID(_ id: String) -> Bool {
        id.range(of: "^[A-Za-z0-9._-]{3,200}$", options: .regularExpression) != nil
            && !id.lowercased().hasPrefix("com.apple.")
    }

    public static func validLaunchdLabel(_ label: String) -> Bool {
        let l = label.lowercased()
        return label.range(of: "^[A-Za-z0-9._-]{3,200}$", options: .regularExpression) != nil
            && !l.hasPrefix("com.apple.")
            && !l.hasPrefix("com.tedji.maccleaner")
    }
}

public enum DiskSize {
    public static func of(_ path: String) -> Int64 {
        let url = URL(fileURLWithPath: path)
        let keys: [URLResourceKey] = [
            .totalFileAllocatedSizeKey, .fileAllocatedSizeKey, .isDirectoryKey,
            .isSymbolicLinkKey, .linkCountKey, .fileResourceIdentifierKey
        ]
        let keySet = Set(keys)
        guard let v = try? url.resourceValues(forKeys: keySet), v.isSymbolicLink != true else { return 0 }
        if v.isDirectory != true { return Int64(v.totalFileAllocatedSize ?? v.fileAllocatedSize ?? 0) }
        var total: Int64 = 0
        var seenHardlinks = Set<AnyHashable>()
        FileManager.default.enumerator(at: url, includingPropertiesForKeys: keys, options: [], errorHandler: { _, _ in true })?
            .forEach {
                guard let u = $0 as? URL,
                      let r = try? u.resourceValues(forKeys: keySet),
                      r.isSymbolicLink != true,
                      r.isDirectory != true else { return }
                if (r.linkCount ?? 1) > 1, let fid = r.fileResourceIdentifier as? AnyHashable {
                    guard seenHardlinks.insert(fid).inserted else { return }
                }
                total += Int64(r.totalFileAllocatedSize ?? r.fileAllocatedSize ?? 0)
            }
        return total
    }
}

public enum SystemLeftoverScanner {
    static func plistMatchesApp(_ plist: NSDictionary, bid: String, appNames: [String], otherBundleIDs: [String]) -> Bool {
        var strings: [String] = []
        if let label = plist["Label"] as? String { strings.append(label) }
        if let prog = plist["Program"] as? String { strings.append(prog) }
        if let args = plist["ProgramArguments"] as? [String] { strings.append(contentsOf: args) }
        if let assoc = plist["AssociatedBundleIdentifiers"] as? [String] { strings.append(contentsOf: assoc) }
        else if let assoc = plist["AssociatedBundleIdentifiers"] as? String { strings.append(assoc) }
        if let mach = plist["MachServices"] as? [String: Any] { strings.append(contentsOf: mach.keys) }

        // If the plist references or is shared with another installed app, never auto-attribute it.
        for raw in strings {
            let s = raw.lowercased()
            if NameMatch.matchesOtherInstalledBundle(s, bundleID: bid, others: otherBundleIDs) {
                return false
            }
        }

        let needles = appNames.map { $0.lowercased() }.filter { $0.count >= 3 }.map { "/\($0).app/" }
        for raw in strings {
            let s = raw.lowercased()
            if NameMatch.matchesBundleID(s, bundleID: bid) { return true }
            if needles.contains(where: { s.contains($0) }) { return true }
        }
        return false
    }

    public static func scan(_ q: AppQuery, policy: SystemPolicy) -> [SystemItem] {
        let bid = q.bundleID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard bid.count >= 3, bid.contains("."), !bid.hasPrefix("com.apple.") else { return [] }
        let rawNames = Array(Set(([q.name] + (q.extraNames ?? [])).filter { !$0.isEmpty }))
        let normNames = Array(Set(rawNames.map(NameMatch.normalize).filter { $0.count >= 3 }))
        let team = q.teamID.flatMap { $0.count >= 4 ? $0.lowercased() : nil }
        let others = (q.otherBundleIDs ?? []).map { $0.lowercased() }
        let otherTeams = Set((q.otherTeamIDs ?? []).map { $0.lowercased() })
        var out: [SystemItem] = []
        for d in SystemPolicy.allowedDirs {
            let dir = policy.allowedDir(d)
            for e in (try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? [] {
                let p = dir + "/" + e
                guard policy.check(p) == nil else { continue }
                let l = e.lowercased()
                let base = NameMatch.stripKnownExtension(l)
                if NameMatch.matchesOtherInstalledBundle(l, bundleID: bid, others: others) { continue }
                if let t = team, l.hasPrefix(t + ".") {
                    let suffix = String(l.dropFirst(t.count + 1))
                    if NameMatch.matchesOtherInstalledBundle(suffix, bundleID: bid, others: others) { continue }
                }
                var conf: String?
                var note = ""
                if NameMatch.matchesBundleID(l, bundleID: bid) {
                    conf = "high"; note = "bundle ID"
                } else if (d.hasSuffix("LaunchDaemons") || d.hasSuffix("LaunchAgents")),
                          !policy.isSymlink(p),
                          let pl = NSDictionary(contentsOfFile: p),
                          plistMatchesApp(pl, bid: bid, appNames: rawNames, otherBundleIDs: others) {
                    conf = "high"; note = "launchd plist references app"
                } else if let t = team, !otherTeams.contains(t),
                          (l.hasPrefix(t + ".") || l.contains("." + t + ".") || base.hasSuffix("." + t)) {
                    conf = "medium"; note = "team ID"
                } else if normNames.contains(where: { NameMatch.normalize(base) == $0 }) {
                    conf = "medium"; note = "app name"
                } else if normNames.contains(where: { $0.count >= 5 && NameMatch.normalize(base).contains($0) }) {
                    conf = "low"; note = "app name (partial)"
                }
                if let c = conf {
                    out.append(SystemItem(path: p, location: d, size: DiskSize.of(p), confidence: c, note: "Matched by \(note)"))
                }
            }
        }
        return out
    }
}

/// Moves items into a root-owned, recoverable quarantine folder.
public struct QuarantineStore {
    public let policy: SystemPolicy
    public var runLaunchctl = true
    public init(policy: SystemPolicy, runLaunchctl: Bool = true) {
        self.policy = policy
        self.runLaunchctl = runLaunchctl
    }

    private static let lock = NSLock()
    private static let entryIDPattern = "^[0-9]{8}-[0-9]{6}-[A-F0-9]{8}$"

    private static func makeTimestamp() -> String {
        let f = DateFormatter()
        f.dateFormat = "yyyyMMdd-HHmmss"
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone.current
        return f.string(from: Date())
    }

    private func ensureQuarantineDirs() throws {
        let fm = FileManager.default
        for d in [policy.quarantineParent, policy.quarantineBase] {
            var st = stat()
            if lstat(d, &st) == 0 {
                guard (st.st_mode & S_IFMT) == S_IFDIR else { throw err("quarantine path is not a real directory") }
            } else {
                try fm.createDirectory(atPath: d, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            }
            try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: d)
        }
    }

    /// Returns e.g. `system/<label>` for /Library/LaunchDaemons or `gui/<uid>/<label>` for /Library/LaunchAgents.
    func launchdDomainTarget(for path: String, guiUID: uid_t?) -> String? {
        guard runLaunchctl, !policy.isSymlink(path) else { return nil }
        let parent = policy.realpathOf((path as NSString).deletingLastPathComponent)
        guard let label = NSDictionary(contentsOfFile: path)?["Label"] as? String, SystemPolicy.validLaunchdLabel(label) else { return nil }
        if parent == policy.realpathOf(policy.allowedDir("/Library/LaunchDaemons")) { return "system/\(label)" }
        if parent == policy.realpathOf(policy.allowedDir("/Library/LaunchAgents")), let uid = guiUID, uid != 0 { return "gui/\(uid)/\(label)" }
        return nil
    }

    public func quarantine(_ path: String, guiUID: uid_t? = nil) throws -> QuarantineEntry {
        var launchdTarget: String?
        let entry: QuarantineEntry = try {
            Self.lock.lock()
            defer { Self.lock.unlock() }

            if let why = policy.check(path) { throw err(why) }
            let fm = FileManager.default
            // Resolve the launchd target BEFORE moving (needs the plist), but only unload AFTER releasing the lock.
            launchdTarget = launchdDomainTarget(for: path, guiUID: guiUID)

            try ensureQuarantineDirs()
            let id = Self.makeTimestamp() + "-" + UUID().uuidString.prefix(8)
            let dir = policy.quarantineBase + "/" + id
            try fm.createDirectory(atPath: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])

            let dest = dir + "/" + (path as NSString).lastPathComponent
            let size = DiskSize.of(path)
            let created = QuarantineEntry(id: id, originalPath: path, quarantinedPath: dest, date: Date(), size: size)
            let entryData = try JSON.encThrowing(created)

            try fm.moveItem(atPath: path, toPath: dest)
            do {
                try entryData.write(to: URL(fileURLWithPath: dir + "/entry.json"), options: .atomic)
            } catch {
                // Roll back move so the item is never left orphaned without metadata
                try? fm.moveItem(atPath: dest, toPath: path)
                try? fm.removeItem(atPath: dir)
                throw error
            }
            return created
        }()

        // Run launchctl outside Self.lock with a bounded timeout so a stuck daemon never deadlocks QuarantineStore.
        if let t = launchdTarget {
            let (code, out) = run("/bin/launchctl", ["bootout", t], timeout: 15)
            if code != 0 {
                NSLog("MacCleanerHelper launchctl bootout %@ exited %d: %@", t, code, out)
            }
        }
        return entry
    }

    public func list() -> [QuarantineEntry] {
        Self.lock.lock()
        defer { Self.lock.unlock() }
        return listUnlocked()
    }

    private func listUnlocked() -> [QuarantineEntry] {
        let fm = FileManager.default
        guard policy.isRealDirectory(policy.quarantineBase) else { return [] }
        return ((try? fm.contentsOfDirectory(atPath: policy.quarantineBase)) ?? []).compactMap { dirName in
            let meta = policy.quarantineBase + "/" + dirName + "/entry.json"
            guard !policy.isSymlink(meta), let d = fm.contents(atPath: meta) else { return nil }
            return JSON.dec(QuarantineEntry.self, d)
        }.sorted { $0.date > $1.date }
    }

    public func restore(_ id: String, guiUID: uid_t? = nil) throws {
        var restoredPath: String?
        try {
            Self.lock.lock()
            defer { Self.lock.unlock() }

            guard id.range(of: Self.entryIDPattern, options: .regularExpression) != nil else {
                throw err("bad entry id")
            }
            guard let e = listUnlocked().first(where: { $0.id == id }) else {
                throw err("entry not found")
            }
            if let why = policy.checkRestoreDestination(e.originalPath) {
                throw err(why)
            }
            let expectedQuarantinedPath = policy.quarantineBase + "/" + id + "/" + (e.originalPath as NSString).lastPathComponent
            guard e.quarantinedPath == expectedQuarantinedPath else {
                throw err("quarantined path mismatch")
            }
            var st = stat()
            guard lstat(e.quarantinedPath, &st) == 0 else {
                throw err("quarantined item missing")
            }
            let fm = FileManager.default
            try fm.moveItem(atPath: e.quarantinedPath, toPath: e.originalPath)
            try? fm.removeItem(atPath: policy.quarantineBase + "/" + id)
            restoredPath = e.originalPath
        }()

        // Re-load a restored launchd job outside Self.lock with a bounded timeout.
        if let orig = restoredPath, let t = launchdDomainTarget(for: orig, guiUID: guiUID) {
            let domain = (t as NSString).deletingLastPathComponent
            let (code, out) = run("/bin/launchctl", ["bootstrap", domain, orig], timeout: 15)
            if code != 0 {
                NSLog("MacCleanerHelper launchctl bootstrap %@ %@ exited %d: %@", domain, orig, code, out)
            }
        }
    }

    /// Permanently deletes a quarantined entry from the quarantine store after strict containment checks.
    public func purge(_ id: String) throws {
        Self.lock.lock()
        defer { Self.lock.unlock() }

        guard id.range(of: Self.entryIDPattern, options: .regularExpression) != nil else {
            throw err("bad entry id")
        }
        guard policy.isRealDirectory(policy.quarantineBase) else {
            throw err("quarantine directory missing")
        }
        let dir = policy.quarantineBase + "/" + id
        guard policy.isRealDirectory(dir) else {
            throw err("entry not found")
        }
        guard let baseReal = policy.realpathOf(policy.quarantineBase),
              let dirReal = policy.realpathOf(dir),
              dirReal == baseReal + "/" + id else {
            throw err("entry path outside quarantine base")
        }
        try FileManager.default.removeItem(atPath: dir)
    }

    func err(_ s: String) -> NSError {
        NSError(domain: "MacCleanerHelper", code: 1, userInfo: [NSLocalizedDescriptionKey: s])
    }
}

/// Pure decision model for macOS Dock-reopen window handling (kept in MacCleanerShared so `swift test` exercises it).
public struct WindowSnapshot: Equatable {
    public let index: Int
    public let isPanel: Bool
    public let isMiniaturized: Bool
    public let isVisible: Bool
    public let canBecomeMain: Bool
    public let isOnActiveSpace: Bool
    public let isFullScreen: Bool

    public init(index: Int, isPanel: Bool, isMiniaturized: Bool, isVisible: Bool,
                canBecomeMain: Bool, isOnActiveSpace: Bool, isFullScreen: Bool = false) {
        self.index = index
        self.isPanel = isPanel
        self.isMiniaturized = isMiniaturized
        self.isVisible = isVisible
        self.canBecomeMain = canBecomeMain
        self.isOnActiveSpace = isOnActiveSpace
        self.isFullScreen = isFullScreen
    }
}

public enum WindowReopenAction: Equatable {
    case deminiaturize(index: Int)
    case orderFront(index: Int)
    case moveToActiveSpaceAndOrderFront(index: Int)
    case openMainWindow
    case fallbackToSystem
}

public enum WindowReopenPlanner {
    public static func decide(windows: [WindowSnapshot], hasOpenMainWindow: Bool) -> WindowReopenAction {
        let nonPanels = windows.filter { !$0.isPanel }
        // Miniaturized windows report isVisible == false and canBecomeMain == false in AppKit,
        // so check isMiniaturized BEFORE requiring canBecomeMain.
        if let minimized = nonPanels.first(where: { $0.isMiniaturized }) {
            return .deminiaturize(index: minimized.index)
        }
        let visibleMain = nonPanels.filter { $0.isVisible && $0.canBecomeMain }
        if let onSpace = visibleMain.first(where: { $0.isOnActiveSpace }) {
            return .orderFront(index: onSpace.index)
        }
        if let offSpace = visibleMain.first {
            return offSpace.isFullScreen
                ? .orderFront(index: offSpace.index)
                : .moveToActiveSpaceAndOrderFront(index: offSpace.index)
        }
        return hasOpenMainWindow ? .openMainWindow : .fallbackToSystem
    }
}

/// Runs an external executable and captures combined output without risking a pipe-buffer deadlock or indefinite hang.
@discardableResult
public func run(_ exe: String, _ args: [String], timeout: TimeInterval = 30) -> (Int32, String) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: exe)
    p.arguments = args
    let pipe = Pipe()
    p.standardOutput = pipe
    p.standardError = pipe
    do {
        try p.run()
    } catch {
        return (-1, error.localizedDescription)
    }
    try? pipe.fileHandleForWriting.close()

    var timedOut = false
    let timeoutLock = NSLock()
    let watchdog = DispatchWorkItem {
        timeoutLock.lock()
        timedOut = true
        timeoutLock.unlock()
        if p.isRunning {
            p.terminate()
            let pid = p.processIdentifier
            DispatchQueue.global().asyncAfter(deadline: .now() + 2) {
                if p.isRunning, pid > 0 { kill(pid, SIGKILL) }
            }
        }
    }
    if timeout > 0 {
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: watchdog)
    }

    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    watchdog.cancel()

    timeoutLock.lock()
    let didTimeout = timedOut
    timeoutLock.unlock()
    if didTimeout {
        return (-2, "timed out after \(Int(timeout))s")
    }
    return (p.terminationStatus, String(data: data, encoding: .utf8) ?? "")
}
