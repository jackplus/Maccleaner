import Foundation
import Security
import MacCleanerShared

// MARK: - Models
enum Safety: String, Codable, CaseIterable { case safe, review, caution, info }
enum Confidence: String, Codable, Comparable {
    case high, medium, low
    var rank: Int { self == .high ? 3 : self == .medium ? 2 : 1 }
    static func < (a: Confidence, b: Confidence) -> Bool { a.rank < b.rank }
}

struct Rule: Codable, Identifiable {
    let id: String, category: String, paths: [String], exclude: [String], safety: Safety, description: String
    /// Optional allow-list of entry name globs (applied before `exclude`). nil = every entry.
    var include: [String]? = nil
}
struct RuleSet: Codable { let version: Int; let rules: [Rule] }

struct CleanItem: Identifiable, Hashable, Codable {
    var id: String { path }
    let path: String
    let category: String
    let size: Int64
    let safety: Safety
    let note: String
    var confidence: Confidence? = nil
    var unreadable: Bool? = nil
    var deletable: Bool { safety != .info && !Protection.isProtected(path) }
}

// MARK: - Paths & protection
enum Paths {
    static let home = FileManager.default.homeDirectoryForCurrentUser.standardizedFileURL.path
    static let homeResolved = FileManager.default.homeDirectoryForCurrentUser.standardizedFileURL.resolvingSymlinksInPath().path

    static let darwinUserCacheDir: String? = {
        let (code, out) = run("/usr/bin/getconf", ["DARWIN_USER_CACHE_DIR"])
        guard code == 0 else { return nil }
        let s = out.trimmingCharacters(in: .whitespacesAndNewlines)
        return s.isEmpty ? nil : (s.hasSuffix("/") ? String(s.dropLast()) : s)
    }()

    static let darwinUserCacheDirResolved: String? = {
        guard let d = darwinUserCacheDir else { return nil }
        return URL(fileURLWithPath: d).standardizedFileURL.resolvingSymlinksInPath().path
    }()

    static func expand(_ t: String) -> String? {
        var s = t
        if s.hasPrefix("~") { s = home + s.dropFirst() }
        if s.contains("$DARWIN_USER_CACHE_DIR") {
            guard let d = darwinUserCacheDir else { return nil }
            s = s.replacingOccurrences(of: "$DARWIN_USER_CACHE_DIR", with: d)
        }
        return s
    }

    static func abbreviatingHome(_ path: String) -> String {
        if path == home { return "~" }
        if path.hasPrefix(home + "/") { return "~" + path.dropFirst(home.count) }
        return path
    }
}

enum Protection {
    /// Exact paths that must never be removed.
    static let exact: Set<String> = {
        let homes = Set([Paths.home, Paths.homeResolved])
        var s: Set<String> = [
            "/", "/Applications", "/Library", "/Users", "/private", "/var", "/private/var", "/private/var/folders",
            Bundle.main.bundlePath,
            URL(fileURLWithPath: Bundle.main.bundlePath).standardizedFileURL.resolvingSymlinksInPath().path
        ]
        for h in homes {
            s.formUnion([
                h, h + "/Library", h + "/Desktop", h + "/Documents", h + "/Downloads",
                h + "/Pictures", h + "/Movies", h + "/Music", h + "/.Trash", h + "/Applications"
            ])
            for sub in [
                "Caches", "Logs", "Preferences", "Application Support", "Application Scripts", "Containers",
                "Group Containers", "Saved Application State", "HTTPStorages", "WebKit", "Cookies", "LaunchAgents",
                "Developer", "Developer/Xcode", "Developer/Xcode/DerivedData", "Developer/Xcode/Archives",
                "Developer/Xcode/iOS DeviceSupport", "Developer/Xcode/macOS DeviceSupport",
                "Developer/CoreSimulator", "Developer/CoreSimulator/Caches",
                "Keychains", "Mail", "Messages", "Mobile Documents", "CloudStorage", "Safari"
            ] {
                s.insert(h + "/Library/" + sub)
            }
        }
        for d in [Paths.darwinUserCacheDir, Paths.darwinUserCacheDirResolved].compactMap({ $0 }) {
            s.insert(d)
            s.insert((d as NSString).deletingLastPathComponent)
        }
        return s
    }()

    /// Prefixes whose contents are always off-limits.
    static let prefixes = [
        "/System", "/usr", "/bin", "/sbin", "/etc", "/private/etc", "/dev", "/cores",
        "/opt", "/Library", "/private/var/db", "/Volumes"
    ]

    static let keepUnder: [String] = {
        var list: [String] = [
            Bundle.main.bundlePath,
            URL(fileURLWithPath: Bundle.main.bundlePath).standardizedFileURL.resolvingSymlinksInPath().path
        ]
        for h in Set([Paths.home, Paths.homeResolved]) {
            list.append(contentsOf: [
                h + "/Desktop", h + "/Documents", h + "/Downloads", h + "/Pictures", h + "/Movies", h + "/Music",
                h + "/.Trash", h + "/.ssh", h + "/.gnupg", h + "/.aws",
                h + "/Library/Keychains", h + "/Library/Mobile Documents", h + "/Library/CloudStorage",
                h + "/Library/Mail", h + "/Library/Messages", h + "/Library/Safari",
                h + "/Library/Calendars", h + "/Library/Contacts", h + "/Library/HomeKit",
                h + "/Library/IdentityServices", h + "/Library/Accounts", h + "/Library/Photos",
                // Protect MacCleaner's own files
                h + "/Library/Caches/" + appBundleID,
                h + "/Library/Logs/MacCleaner",
                h + "/Library/Preferences/" + appBundleID + ".plist",
                h + "/Library/Application Support/MacCleaner"
            ])
        }
        return list
    }()

    static func isProtected(_ raw: String) -> Bool {
        guard !raw.isEmpty, raw.hasPrefix("/"), !raw.contains("\0"), !raw.hasSuffix("/") else { return true }
        let p = URL(fileURLWithPath: raw).standardizedFileURL.resolvingSymlinksInPath().path
        if p.isEmpty || p.hasSuffix("/") || exact.contains(p) || exact.contains(raw) { return true }
        for pre in prefixes + keepUnder where p == pre || p.hasPrefix(pre + "/") || raw == pre || raw.hasPrefix(pre + "/") {
            return true
        }
        // Explicitly reject MacCleaner's own app bundle anywhere
        let lastLower = (p as NSString).lastPathComponent.lowercased()
        if lastLower == "maccleaner.app" || lastLower.hasPrefix(appBundleID.lowercased()) { return true }

        // Allow ONLY:
        // 1. Inside ~/Library/ (excluding protected subdirs above)
        let inUserLibrary = p.hasPrefix(Paths.homeResolved + "/Library/") || p.hasPrefix(Paths.home + "/Library/")
        // 2. Direct .app bundle inside /Applications or ~/Applications
        let isSystemApp = p.hasPrefix("/Applications/") && p.hasSuffix(".app") && p.split(separator: "/").count == 2
        let userAppsDir = Paths.homeResolved + "/Applications/"
        let isUserApp = p.hasPrefix(userAppsDir) && p.hasSuffix(".app")
            && !p.dropFirst(userAppsDir.count).contains("/")
        // 3. Strictly inside the current user's DARWIN_USER_CACHE_DIR
        let inUserDarwinCache: Bool = {
            guard let d = Paths.darwinUserCacheDirResolved else { return false }
            return p.hasPrefix(d + "/")
        }()
        return !(inUserLibrary || isSystemApp || isUserApp || inUserDarwinCache)
    }
}

// MARK: - Sizing
enum Sizer {
    static func size(_ path: String) -> Int64 {
        let url = URL(fileURLWithPath: path)
        let keys: Set<URLResourceKey> = [.totalFileAllocatedSizeKey, .fileAllocatedSizeKey, .isDirectoryKey, .isSymbolicLinkKey]
        guard let v = try? url.resourceValues(forKeys: keys) else { return 0 }
        if v.isSymbolicLink == true { return 0 }
        if v.isDirectory != true { return Int64(v.totalFileAllocatedSize ?? v.fileAllocatedSize ?? 0) }
        var total: Int64 = 0
        if let e = FileManager.default.enumerator(at: url, includingPropertiesForKeys: Array(keys), options: [], errorHandler: { _, _ in true }) {
            for case let f as URL in e {
                if let r = try? f.resourceValues(forKeys: keys),
                   r.isSymbolicLink != true,
                   r.isDirectory != true {
                    total += Int64(r.totalFileAllocatedSize ?? r.fileAllocatedSize ?? 0)
                }
            }
        }
        return total
    }
    static func format(_ b: Int64) -> String { ByteCountFormatter.string(fromByteCount: b, countStyle: .file) }
}

// MARK: - Ignore list
enum IgnoreList {
    static let key = "ignoredPaths"
    static func normalize(_ p: String) -> String { (p as NSString).standardizingPath }
    static func load() -> [String] { (UserDefaults.standard.stringArray(forKey: key) ?? []).map(normalize) }
    static func save(_ l: [String]) { UserDefaults.standard.set(l.map(normalize), forKey: key) }
    static func isIgnored(_ p: String, list: [String]) -> Bool {
        let np = normalize(p)
        return list.contains {
            let nl = normalize($0)
            return np == nl || np.hasPrefix(nl + "/")
        }
    }
}

// MARK: - Rules loading
enum RulesLoader {
    static var url: URL? {
        if let u = Bundle.main.url(forResource: "rules", withExtension: "json") { return u }
        #if DEBUG
        // Dev convenience only: release builds must use the code-signed rules inside the bundle, never a user-writable file.
        let dev = URL(fileURLWithPath: Paths.home + "/Projects/MacCleaner/Resources/rules.json")
        return FileManager.default.fileExists(atPath: dev.path) ? dev : nil
        #else
        return nil
        #endif
    }
    static func load() throws -> [Rule] {
        guard let u = url else { throw NSError(domain: "MacCleaner", code: 1, userInfo: [NSLocalizedDescriptionKey: "rules.json not found"]) }
        return try JSONDecoder().decode(RuleSet.self, from: Data(contentsOf: u)).rules
    }
}

func globMatch(_ name: String, _ pattern: String) -> Bool { fnmatch(pattern, name, FNM_CASEFOLD) == 0 }

// MARK: - Junk scanner
struct JunkScanner {
    let rules: [Rule]
    let ignore: [String]
    /// Lower-cased bundle IDs of running apps; their caches are downgraded to "review" (never pre-selected).
    var runningBundleIDs: Set<String> = []

    func runningOwner(of name: String) -> String? {
        let l = name.lowercased()
        return runningBundleIDs.first { NameMatch.matchesBundleID(l, bundleID: $0) }
    }

    func scan(progress: (Double, String) -> Void = { _, _ in }) -> [CleanItem] {
        var out: [CleanItem] = []
        var seen = Set<String>()
        let fm = FileManager.default
        for (i, r) in rules.enumerated() {
            progress(Double(i) / Double(max(rules.count, 1)), r.category)
            for t in r.paths {
                guard let exp = Paths.expand(t) else { continue }
                var targets: [String] = []
                if exp.hasSuffix("/*") {
                    let dir = String(exp.dropLast(2))
                    for n in (try? fm.contentsOfDirectory(atPath: dir)) ?? []
                    where (r.include?.contains(where: { globMatch(n, $0) }) ?? true)
                        && !r.exclude.contains(where: { globMatch(n, $0) }) && n != ".DS_Store" {
                        targets.append(dir + "/" + n)
                    }
                } else if fm.fileExists(atPath: exp) {
                    targets.append(exp)
                }
                for p in targets where !IgnoreList.isIgnored(p, list: ignore) {
                    guard seen.insert(p).inserted else { continue }
                    if r.safety == .info && !FullDiskAccess.canReadDirectory(p) {
                        out.append(CleanItem(path: p, category: r.category, size: 0, safety: r.safety,
                                             note: r.description + " (Requires Full Disk Access to measure)", unreadable: true))
                        continue
                    }
                    let s = Sizer.size(p)
                    if s == 0 && r.safety != .info { continue }
                    if r.safety == .safe, let owner = runningOwner(of: (p as NSString).lastPathComponent) {
                        out.append(CleanItem(path: p, category: r.category, size: s, safety: .review,
                                             note: r.description + " In use by a running app (\(owner)) – quit it first."))
                        continue
                    }
                    out.append(CleanItem(path: p, category: r.category, size: s, safety: r.safety, note: r.description))
                }
            }
        }
        progress(1, "Done")
        return out.sorted { $0.size > $1.size }
    }
}

// MARK: - Apps & leftovers
struct AppInfo: Identifiable, Hashable {
    var id: String { path }
    let path: String, name: String, bundleID: String, teamID: String?, size: Int64
}

enum Uninstaller {
    static func listApps() -> [AppInfo] {
        let dirs = ["/Applications", Paths.home + "/Applications"]
        let selfBundleID = Bundle.main.bundleIdentifier?.lowercased()
        var apps: [AppInfo] = []
        for d in dirs {
            for n in (try? FileManager.default.contentsOfDirectory(atPath: d)) ?? [] where n.hasSuffix(".app") {
                let p = d + "/" + n
                guard let b = Bundle(path: p), let bid = b.bundleIdentifier else { continue }
                let lbid = bid.lowercased()
                if lbid.hasPrefix("com.apple.") || lbid == appBundleID.lowercased() || lbid == selfBundleID { continue }
                let displayName = (b.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
                let bundleName = (b.object(forInfoDictionaryKey: "CFBundleName") as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
                let name = [displayName, bundleName].compactMap { $0 }.first { !$0.isEmpty } ?? (n as NSString).deletingPathExtension
                apps.append(AppInfo(path: p, name: name, bundleID: bid, teamID: teamID(p), size: 0))
            }
        }
        return apps.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    static func teamID(_ path: String) -> String? {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let c = code else { return nil }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(c, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let d = info as? [String: Any] else { return nil }
        return d[kSecCodeInfoTeamIdentifier as String] as? String
    }

    static let locations = [
        "Application Support", "Caches", "Preferences", "Logs", "Saved Application State", "HTTPStorages", "WebKit",
        "Containers", "Group Containers", "Application Scripts", "Cookies", "LaunchAgents"
    ]

    static func normalize(_ s: String) -> String { NameMatch.normalize(s) }

    static func confidence(entry: String, app: AppInfo, location: String, otherBundleIDs: [String] = []) -> Confidence? {
        let e = entry.lowercased()
        let bid = app.bundleID.lowercased()
        // Never attribute another installed app's files to this one (Chrome vs Chrome Canary, IntelliJ vs IntelliJ CE, …).
        if NameMatch.matchesOtherInstalledBundle(e, bundleID: bid, others: otherBundleIDs) { return nil }
        if NameMatch.matchesBundleID(e, bundleID: bid) { return .high }

        let base = NameMatch.stripKnownExtension(e)
        let n = normalize(app.name)

        if location == "Group Containers", let t = app.teamID?.lowercased(), t.count >= 4, e.hasPrefix(t + ".") {
            let suffix = String(e.dropFirst(t.count + 1))
            if NameMatch.matchesBundleID(suffix, bundleID: bid) || (n.count >= 3 && normalize(suffix).contains(n)) {
                return .high
            }
            return .medium
        }
        guard n.count >= 3 else { return nil }
        if normalize(base) == n { return .medium }
        if n.count >= 5 && normalize(base).contains(n) { return .low }
        return nil
    }

    static func leftovers(for app: AppInfo, ignore: [String], includeReceipts: Bool = false, otherBundleIDs: [String] = []) -> [CleanItem] {
        let fm = FileManager.default
        var out: [CleanItem] = []
        let lib = Paths.home + "/Library/"
        for loc in locations {
            let dir = lib + loc
            for n in (try? fm.contentsOfDirectory(atPath: dir)) ?? [] {
                guard let c = confidence(entry: n, app: app, location: loc, otherBundleIDs: otherBundleIDs) else { continue }
                let p = dir + "/" + n
                if IgnoreList.isIgnored(p, list: ignore) { continue }
                if Protection.isProtected(p) { continue }
                out.append(CleanItem(path: p, category: loc, size: Sizer.size(p), safety: c == .high ? .safe : .review,
                                     note: "Matched by " + (c == .high ? "bundle ID / team ID" : "app name"), confidence: c))
            }
        }
        if includeReceipts {
            for r in receipts(for: app, otherBundleIDs: otherBundleIDs) {
                out.append(CleanItem(path: "pkgutil:" + r, category: "Installer Receipts", size: 0, safety: .info,
                                     note: "Package receipt (info only; remove with `sudo pkgutil --forget \(r)`)", confidence: .medium))
            }
        }
        return out.sorted { ($0.confidence ?? .low) > ($1.confidence ?? .low) || (($0.confidence == $1.confidence) && $0.size > $1.size) }
    }

    private static let pkgLock = NSLock()
    private static var cachedPkgs: [String]?

    static func invalidateReceiptsCache() {
        pkgLock.lock()
        cachedPkgs = nil
        pkgLock.unlock()
    }

    static func receipts(for app: AppInfo, otherBundleIDs: [String] = []) -> [String] {
        let pkgs: [String] = {
            pkgLock.lock()
            if let existing = cachedPkgs {
                pkgLock.unlock()
                return existing
            }
            pkgLock.unlock()

            let (code, out) = run("/usr/sbin/pkgutil", ["--pkgs"])
            let fetched = code == 0 ? out.split(separator: "\n").map(String.init) : []
            pkgLock.lock()
            cachedPkgs = fetched
            pkgLock.unlock()
            return fetched
        }()

        let bid = app.bundleID.lowercased()
        let n = normalize(app.name)
        let parts = bid.split(separator: ".")
        let vendor = parts.count >= 2 ? parts.prefix(2).joined(separator: ".") : bid
        return pkgs.filter {
            let l = $0.lowercased()
            if l.hasPrefix("com.apple.") { return false }
            if NameMatch.matchesOtherInstalledBundle(l, bundleID: bid, others: otherBundleIDs) { return false }
            if l == bid || l.hasPrefix(bid + ".") || l.hasPrefix(bid + "-") { return true }
            return n.count >= 4 && parts.count >= 2 && l.hasPrefix(vendor + ".") && normalize(l).contains(n)
        }
    }
}

// MARK: - FDA
enum FDAStatus: String, Codable, Equatable { case granted, denied, unknown }
struct FDAProbe: Codable, Equatable { let name: String; let path: String; let result: String; let errno: Int32 }
struct FDAReport: Codable, Equatable {
    let status: FDAStatus; let probes: [FDAProbe]; let bundlePath: String; let signature: String; let signatureStable: Bool; let inApplications: Bool
    var text: String {
        switch status {
        case .granted: return "Full Disk Access granted"
        case .denied: return "Full Disk Access not granted to this build"
        case .unknown: return "Could not determine Full Disk Access (probe files missing)"
        }
    }
}

enum FullDiskAccess {
    static let settingsURL = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")!
    private static let logLock = NSLock()
    private static var lastLoggedReport: FDAReport?

    /// Checks whether a directory can actually be listed (opendir + readdir), properly detecting TCC EPERM.
    static func canReadDirectory(_ path: String) -> Bool {
        guard let dir = opendir(path) else { return false }
        defer { closedir(dir) }
        errno = 0
        _ = readdir(dir)
        let e = errno
        return e != EPERM && e != EACCES
    }

    /// Probes protected locations with raw POSIX calls so EPERM (TCC denial) can be told apart from ENOENT (file absent).
    static func probe() -> FDAReport {
        let h = Paths.home
        var probes: [FDAProbe] = []

        func probeFile(_ name: String, _ path: String) {
            let fd = open(path, O_RDONLY)
            if fd >= 0 {
                var b = [UInt8](repeating: 0, count: 16)
                let n = read(fd, &b, 16)
                let e2 = errno
                close(fd)
                if n < 0 {
                    probes.append(FDAProbe(name: name, path: path, result: (e2 == EPERM || e2 == EACCES) ? "denied" : "error", errno: e2))
                } else {
                    probes.append(FDAProbe(name: name, path: path, result: "readable", errno: 0))
                }
            } else {
                let e = errno
                probes.append(FDAProbe(name: name, path: path, result: e == ENOENT ? "missing" : (e == EPERM || e == EACCES) ? "denied" : "error", errno: e))
            }
        }

        func probeDir(_ name: String, _ path: String) {
            if let dir = opendir(path) {
                errno = 0
                _ = readdir(dir)
                let e2 = errno
                closedir(dir)
                if e2 == EPERM || e2 == EACCES {
                    probes.append(FDAProbe(name: name, path: path, result: "denied", errno: e2))
                } else {
                    probes.append(FDAProbe(name: name, path: path, result: "readable", errno: 0))
                }
            } else {
                let e = errno
                probes.append(FDAProbe(name: name, path: path, result: e == ENOENT ? "missing" : (e == EPERM || e == EACCES) ? "denied" : "error", errno: e))
            }
        }

        probeFile("TCC.db", h + "/Library/Application Support/com.apple.TCC/TCC.db")
        for (n, rel) in [("Safari", "/Library/Safari"), ("Mail", "/Library/Mail"), ("Messages", "/Library/Messages"), ("Cookies", "/Library/Cookies")] {
            probeDir(n, h + rel)
        }
        let status: FDAStatus = probes.contains { $0.result == "readable" } ? .granted : probes.contains { $0.result == "denied" } ? .denied : .unknown
        let sig = SelfSignature.describe()
        let rep = FDAReport(status: status, probes: probes, bundlePath: Bundle.main.bundlePath, signature: sig.text, signatureStable: sig.stable,
                            inApplications: Bundle.main.bundlePath.hasPrefix("/Applications/"))
        logIfChanged(rep)
        return rep
    }
    static func granted() -> Bool { probe().status == .granted }

    /// Writes the last probe result only when it changes, avoiding repetitive disk writes.
    static func logIfChanged(_ r: FDAReport) {
        logLock.lock()
        let changed = lastLoggedReport != r
        if changed { lastLoggedReport = r }
        logLock.unlock()
        guard changed else { return }
        let dir = Paths.home + "/Library/Logs/MacCleaner"
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        let enc = JSONEncoder(); enc.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        if let d = try? enc.encode(r) { try? d.write(to: URL(fileURLWithPath: dir + "/fda-last-probe.json"), options: .atomic) }
    }
}

enum SelfSignature {
    static func describe() -> (text: String, stable: Bool) {
        var me: SecCode?
        guard SecCodeCopySelf([], &me) == errSecSuccess, let me else { return ("unknown", false) }
        var st: SecStaticCode?
        guard SecCodeCopyStaticCode(me, [], &st) == errSecSuccess, let st else { return ("unknown", false) }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(st, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let d = info as? [String: Any] else { return ("unknown", false) }
        if let team = d[kSecCodeInfoTeamIdentifier as String] as? String, !team.isEmpty { return ("signed, Team \(team)", true) }
        let hash = (d[kSecCodeInfoUnique as String] as? Data)?.prefix(4).map { String(format: "%02x", $0) }.joined() ?? "?"
        return ("ad-hoc, cdhash \(hash)… (changes on every rebuild)", false)
    }
}

// MARK: - Deletion (Trash only)
struct DeleteResult { var trashed: [String] = []; var failed: [(String, String)] = []; var freed: Int64 = 0 }
enum Remover {
    /// Label of a per-user LaunchAgent plist (direct child of ~/Library/LaunchAgents), if any.
    static func userLaunchAgentLabel(_ path: String) -> String? {
        let parent = (path as NSString).deletingLastPathComponent
        guard parent == Paths.home + "/Library/LaunchAgents" || parent == Paths.homeResolved + "/Library/LaunchAgents",
              path.lowercased().hasSuffix(".plist"),
              let label = NSDictionary(contentsOfFile: path)?["Label"] as? String,
              SystemPolicy.validLaunchdLabel(label) else { return nil }
        return label
    }

    static func moveToTrash(_ items: [CleanItem]) -> DeleteResult {
        var r = DeleteResult()
        for it in items {
            guard it.deletable, !it.path.hasPrefix("pkgutil:") else {
                r.failed.append((it.path, "protected or info-only"))
                continue
            }
            let agentLabel = userLaunchAgentLabel(it.path)
            do {
                try FileManager.default.trashItem(at: URL(fileURLWithPath: it.path), resultingItemURL: nil)
                r.trashed.append(it.path)
                r.freed += it.size
                // A trashed agent plist does not stop the job; unload it so it stops running now.
                if let label = agentLabel { run("/bin/launchctl", ["bootout", "gui/\(getuid())/\(label)"]) }
            } catch {
                r.failed.append((it.path, error.localizedDescription))
            }
        }
        return r
    }
}
