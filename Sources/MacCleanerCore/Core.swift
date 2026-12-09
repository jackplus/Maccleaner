import Foundation
import Security
import MacCleanerShared

// MARK: - Models
public enum Safety: String, Codable, CaseIterable { case safe, review, caution, info }
public enum Confidence: String, Codable, Comparable {
    case high, medium, low
    public var rank: Int { self == .high ? 3 : self == .medium ? 2 : 1 }
    public static func < (a: Confidence, b: Confidence) -> Bool { a.rank < b.rank }
}

public struct Rule: Codable, Identifiable {
    public let id: String, category: String, paths: [String], exclude: [String], safety: Safety, description: String
    /// Optional allow-list of entry name globs (applied before `exclude`). nil = every entry.
    public var include: [String]? = nil

    public init(id: String, category: String, paths: [String], exclude: [String], safety: Safety,
                description: String, include: [String]? = nil) {
        self.id = id; self.category = category; self.paths = paths; self.exclude = exclude
        self.safety = safety; self.description = description; self.include = include
    }
}
public struct RuleSet: Codable { public let version: Int; public let rules: [Rule] }

public struct CleanItem: Identifiable, Hashable, Codable {
    public var id: String { path }
    public let path: String
    public let category: String
    public let size: Int64
    public let safety: Safety
    public let note: String
    public var confidence: Confidence? = nil
    public var unreadable: Bool? = nil
    /// Precomputed off the main thread so SwiftUI view rendering never calls `resolvingSymlinksInPath()`.
    public let deletable: Bool

    public init(path: String, category: String, size: Int64, safety: Safety, note: String,
                confidence: Confidence? = nil, unreadable: Bool? = nil, deletable: Bool? = nil) {
        self.path = path
        self.category = category
        self.size = size
        self.safety = safety
        self.note = note
        self.confidence = confidence
        self.unreadable = unreadable
        self.deletable = deletable ?? (safety != .info && !Protection.isProtected(path))
    }
}

public struct RunningAppInfo: Hashable {
    public let bundleID: String
    public let name: String
    public init(bundleID: String, name: String) {
        self.bundleID = bundleID.lowercased()
        self.name = name
    }
}

// MARK: - Paths & protection
public enum Paths {
    public static let home = FileManager.default.homeDirectoryForCurrentUser.standardizedFileURL.path
    public static let homeResolved = FileManager.default.homeDirectoryForCurrentUser.standardizedFileURL.resolvingSymlinksInPath().path

    public static let darwinUserCacheDir: String? = {
        let (code, out) = run("/usr/bin/getconf", ["DARWIN_USER_CACHE_DIR"], timeout: 10)
        guard code == 0 else { return nil }
        let s = out.trimmingCharacters(in: .whitespacesAndNewlines)
        return s.isEmpty ? nil : (s.hasSuffix("/") ? String(s.dropLast()) : s)
    }()

    public static let darwinUserCacheDirResolved: String? = {
        guard let d = darwinUserCacheDir else { return nil }
        return URL(fileURLWithPath: d).standardizedFileURL.resolvingSymlinksInPath().path
    }()

    public static func expand(_ t: String, home: String = Paths.home, darwinCacheDir: String? = Paths.darwinUserCacheDir) -> String? {
        var s = t
        if s.hasPrefix("~") { s = home + s.dropFirst() }
        if s.contains("$DARWIN_USER_CACHE_DIR") {
            guard let d = darwinCacheDir else { return nil }
            s = s.replacingOccurrences(of: "$DARWIN_USER_CACHE_DIR", with: d)
        }
        return s
    }

    public static func abbreviatingHome(_ path: String) -> String {
        if path == home { return "~" }
        if path.hasPrefix(home + "/") { return "~" + path.dropFirst(home.count) }
        return path
    }
}

public enum Protection {
    /// Apple system directories / files under `~/Library/<subdir>/` that must never be matched or trashed.
    public static let appleUserLibraryNames: Set<String> = [
        "dock", "clouddocs", "addressbook", "com.apple.tcc", "assistant", "passkit",
        "geoservices", "cloudkit", "familycircle", "familycircled", "metadata", "siritts",
        "keychains", "mail", "messages", "safari", "calendars", "contacts", "homekit",
        "identityservices", "accounts", "photos", "knowledge", "suggestions", "biome"
    ]

    private static let libraryTopSubdirs = [
        "Caches", "Logs", "Preferences", "Application Support", "Application Scripts", "Containers",
        "Group Containers", "Saved Application State", "HTTPStorages", "WebKit", "Cookies", "LaunchAgents",
        "Developer", "Developer/Xcode", "Developer/Xcode/DerivedData", "Developer/Xcode/Archives",
        "Developer/Xcode/iOS DeviceSupport", "Developer/Xcode/macOS DeviceSupport",
        "Developer/CoreSimulator", "Developer/CoreSimulator/Caches",
        "Keychains", "Mail", "Messages", "Mobile Documents", "CloudStorage", "Safari"
    ]

    private static let personalHomeSubdirs = [
        "Desktop", "Documents", "Downloads", "Pictures", "Movies", "Music",
        ".Trash", ".ssh", ".gnupg", ".aws",
        "Library/Keychains", "Library/Mobile Documents", "Library/CloudStorage",
        "Library/Mail", "Library/Messages", "Library/Safari",
        "Library/Calendars", "Library/Contacts", "Library/HomeKit",
        "Library/IdentityServices", "Library/Accounts", "Library/Photos",
        "Library/Caches/" + appBundleID,
        "Library/Logs/MacCleaner",
        "Library/Preferences/" + appBundleID + ".plist",
        "Library/Application Support/MacCleaner"
    ]

    /// System prefixes whose contents are always off-limits (except `/Volumes` when the user's home resides on an external volume).
    static let systemPrefixes = [
        "/System", "/usr", "/bin", "/sbin", "/etc", "/private/etc", "/dev", "/cores",
        "/opt", "/Library", "/private/var/db"
    ]

    private static let defaultExact: Set<String> = buildExact(
        home: Paths.home, homeResolved: Paths.homeResolved,
        darwinCache: Paths.darwinUserCacheDir, darwinCacheResolved: Paths.darwinUserCacheDirResolved
    )
    private static let defaultKeepUnder: [String] = buildKeepUnder(home: Paths.home, homeResolved: Paths.homeResolved)

    private static func buildExact(home: String, homeResolved: String, darwinCache: String?, darwinCacheResolved: String?) -> Set<String> {
        let homes = Set([home, homeResolved])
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
            for sub in libraryTopSubdirs { s.insert(h + "/Library/" + sub) }
        }
        for d in [darwinCache, darwinCacheResolved].compactMap({ $0 }) {
            s.insert(d)
            s.insert((d as NSString).deletingLastPathComponent)
        }
        return s
    }

    private static func buildKeepUnder(home: String, homeResolved: String) -> [String] {
        var list: [String] = [
            Bundle.main.bundlePath,
            URL(fileURLWithPath: Bundle.main.bundlePath).standardizedFileURL.resolvingSymlinksInPath().path
        ]
        for h in Set([home, homeResolved]) {
            for sub in personalHomeSubdirs { list.append(h + "/" + sub) }
        }
        return list
    }

    public static func isAppleUserLibraryEntry(_ entryName: String) -> Bool {
        let l = entryName.lowercased()
        return l.hasPrefix("com.apple.") || l.hasPrefix("group.com.apple.") || appleUserLibraryNames.contains(l)
    }

    public static func isProtected(_ raw: String) -> Bool {
        isProtected(raw, home: Paths.home, homeResolved: Paths.homeResolved,
                    darwinCache: Paths.darwinUserCacheDir, darwinCacheResolved: Paths.darwinUserCacheDirResolved)
    }

    public static func isProtected(_ raw: String, home: String, homeResolved: String,
                                   darwinCache: String? = nil, darwinCacheResolved: String? = nil) -> Bool {
        guard !raw.isEmpty, raw.hasPrefix("/"), !raw.contains("\0"), !raw.hasSuffix("/") else { return true }
        let p = URL(fileURLWithPath: raw).standardizedFileURL.resolvingSymlinksInPath().path
        if p.isEmpty || p.hasSuffix("/") { return true }

        let useDefault = (home == Paths.home && homeResolved == Paths.homeResolved
                          && darwinCache == Paths.darwinUserCacheDir && darwinCacheResolved == Paths.darwinUserCacheDirResolved)
        let exact = useDefault ? defaultExact : buildExact(home: home, homeResolved: homeResolved, darwinCache: darwinCache, darwinCacheResolved: darwinCacheResolved)
        let keepUnder = useDefault ? defaultKeepUnder : buildKeepUnder(home: home, homeResolved: homeResolved)

        if exact.contains(p) || exact.contains(raw) { return true }
        for pre in systemPrefixes + keepUnder where p == pre || p.hasPrefix(pre + "/") || raw == pre || raw.hasPrefix(pre + "/") {
            return true
        }
        // Reject /Volumes unless the path is inside the current user's home (supports external-volume home directories).
        let insideHome = p.hasPrefix(homeResolved + "/") || p.hasPrefix(home + "/")
        if !insideHome && (p == "/Volumes" || p.hasPrefix("/Volumes/")) { return true }

        // Explicitly reject MacCleaner's own app bundle or data anywhere.
        let lastLower = (p as NSString).lastPathComponent.lowercased()
        if lastLower == "maccleaner.app" || lastLower.hasPrefix(appBundleID.lowercased()) { return true }

        // Protect Apple items directly under ~/Library/<subdir>/ (e.g., com.apple.*, group.com.apple.*, Dock, CloudDocs).
        for libPrefix in [homeResolved + "/Library/", home + "/Library/"] where p.hasPrefix(libPrefix) {
            let rel = p.dropFirst(libPrefix.count)
            let parts = rel.split(separator: "/", maxSplits: 2)
            if parts.count >= 2 && isAppleUserLibraryEntry(String(parts[1])) {
                return true
            }
        }

        // Allow ONLY:
        // 1. Inside ~/Library/ (excluding all protected subdirs & Apple items above)
        let inUserLibrary = p.hasPrefix(homeResolved + "/Library/") || p.hasPrefix(home + "/Library/")
        // 2. Direct .app bundle inside /Applications or ~/Applications
        let isSystemApp = p.hasPrefix("/Applications/") && p.hasSuffix(".app") && p.split(separator: "/").count == 2
        let userAppsDir = homeResolved + "/Applications/"
        let isUserApp = p.hasPrefix(userAppsDir) && p.hasSuffix(".app")
            && !p.dropFirst(userAppsDir.count).contains("/")
        // 3. Strictly inside the current user's DARWIN_USER_CACHE_DIR
        let inUserDarwinCache: Bool = {
            guard let d = darwinCacheResolved else { return false }
            return p.hasPrefix(d + "/")
        }()
        return !(inUserLibrary || isSystemApp || isUserApp || inUserDarwinCache)
    }
}

// MARK: - Sizing
public enum Sizer {
    public static func size(_ path: String) -> Int64 {
        DiskSize.of(path)
    }
    public static func format(_ b: Int64) -> String { ByteCountFormatter.string(fromByteCount: b, countStyle: .file) }
}

// MARK: - Ignore list
public enum IgnoreList {
    public static let key = "ignoredPaths"
    public static func normalize(_ p: String) -> String { (p as NSString).standardizingPath }
    public static func load() -> [String] { (UserDefaults.standard.stringArray(forKey: key) ?? []).map(normalize) }
    public static func save(_ l: [String]) { UserDefaults.standard.set(l.map(normalize), forKey: key) }
    public static func isIgnored(_ p: String, list: [String]) -> Bool {
        let np = normalize(p)
        return list.contains {
            let nl = normalize($0)
            return np == nl || np.hasPrefix(nl + "/")
        }
    }
}

// MARK: - Rules loading
public enum RulesLoader {
    public static var url: URL? {
        if let u = Bundle.main.url(forResource: "rules", withExtension: "json") { return u }
        #if DEBUG
        let dev = URL(fileURLWithPath: Paths.home + "/Projects/MacCleaner/Resources/rules.json")
        return FileManager.default.fileExists(atPath: dev.path) ? dev : nil
        #else
        return nil
        #endif
    }
    public static func load() throws -> [Rule] {
        guard let u = url else { throw NSError(domain: "MacCleaner", code: 1, userInfo: [NSLocalizedDescriptionKey: "rules.json not found"]) }
        return try load(from: u)
    }
    public static func load(from url: URL) throws -> [Rule] {
        try JSONDecoder().decode(RuleSet.self, from: Data(contentsOf: url)).rules
    }
}

public func globMatch(_ name: String, _ pattern: String) -> Bool {
    fnmatch(pattern, name, FNM_CASEFOLD | FNM_PERIOD) == 0
}

// MARK: - Junk scanner
public struct JunkScanner {
    public let rules: [Rule]
    public let ignore: [String]
    /// Running apps whose active caches/logs/DerivedData are downgraded to `.review` (never pre-selected).
    public var runningApps: [RunningAppInfo] = []
    public var home: String = Paths.home
    public var darwinCacheDir: String? = Paths.darwinUserCacheDir

    public init(rules: [Rule], ignore: [String], runningApps: [RunningAppInfo] = [],
                home: String = Paths.home, darwinCacheDir: String? = Paths.darwinUserCacheDir) {
        self.rules = rules
        self.ignore = ignore
        self.runningApps = runningApps
        self.home = home
        self.darwinCacheDir = darwinCacheDir
    }

    private static let vendorDirAliases: [String: [String]] = [
        "google": ["com.google."],
        "firefox": ["org.mozilla.firefox"],
        "mozilla": ["org.mozilla."],
        "bravesoftware": ["com.brave."],
        "jetbrains": ["com.jetbrains."],
        "microsoft": ["com.microsoft."],
        "adobe": ["com.adobe."],
        "slack": ["com.tinyspeck.slackmacgap"],
        "spotify": ["com.spotify."]
    ]

    public func runningOwner(of name: String, ruleID: String) -> String? {
        if ruleID == "xcode-deriveddata" {
            if runningApps.contains(where: { $0.bundleID == "com.apple.dt.xcode" }) { return "Xcode" }
            return nil
        }
        if ruleID == "simulator-caches" {
            if runningApps.contains(where: { $0.bundleID == "com.apple.iphonesimulator" || $0.bundleID == "com.apple.dt.xcode" }) {
                return "Xcode / Simulator"
            }
            return nil
        }

        let l = name.lowercased()
        let normEntry = NameMatch.normalize(NameMatch.stripKnownExtension(l))
        for app in runningApps {
            if NameMatch.matchesBundleID(l, bundleID: app.bundleID) {
                return app.name.isEmpty ? app.bundleID : app.name
            }
        }
        if ruleID == "user-caches" || ruleID == "user-logs" {
            if let prefixes = Self.vendorDirAliases[normEntry],
               let hit = runningApps.first(where: { app in prefixes.contains(where: { app.bundleID.hasPrefix($0) }) }) {
                return hit.name.isEmpty ? hit.bundleID : hit.name
            }
            if normEntry.count >= 4 {
                for app in runningApps where !app.bundleID.hasPrefix("com.apple.") {
                    let normName = NameMatch.normalize(app.name)
                    if normName.count >= 4 && (normEntry == normName || normEntry.hasPrefix(normName)) {
                        return app.name
                    }
                }
            }
        }
        return nil
    }

    public func scan(progress: (Double, String) -> Void = { _, _ in }) -> [CleanItem] {
        var out: [CleanItem] = []
        var seen = Set<String>()
        let fm = FileManager.default
        let homeResolved = URL(fileURLWithPath: home).standardizedFileURL.resolvingSymlinksInPath().path
        let darwinResolved = darwinCacheDir.map { URL(fileURLWithPath: $0).standardizedFileURL.resolvingSymlinksInPath().path }

        for (i, r) in rules.enumerated() {
            progress(Double(i) / Double(max(rules.count, 1)), r.category)
            for t in r.paths {
                guard let exp = Paths.expand(t, home: home, darwinCacheDir: darwinCacheDir) else { continue }
                var targets: [String] = []
                if exp.hasSuffix("/*") {
                    let dir = String(exp.dropLast(2))
                    for n in (try? fm.contentsOfDirectory(atPath: dir)) ?? []
                    where !n.hasPrefix(".")
                        && (r.include?.contains(where: { globMatch(n, $0) }) ?? true)
                        && !r.exclude.contains(where: { globMatch(n, $0) }) {
                        targets.append(dir + "/" + n)
                    }
                } else if fm.fileExists(atPath: exp) {
                    targets.append(exp)
                }
                for p in targets where !IgnoreList.isIgnored(p, list: ignore) {
                    guard seen.insert(p).inserted else { continue }
                    let isDeletable = r.safety != .info && !Protection.isProtected(
                        p, home: home, homeResolved: homeResolved,
                        darwinCache: darwinCacheDir, darwinCacheResolved: darwinResolved
                    )
                    if r.safety == .info && !FullDiskAccess.canReadDirectory(p) {
                        out.append(CleanItem(path: p, category: r.category, size: 0, safety: r.safety,
                                             note: r.description + " (Requires Full Disk Access to measure)",
                                             unreadable: true, deletable: false))
                        continue
                    }
                    let s = Sizer.size(p)
                    if s == 0 && r.safety != .info { continue }
                    if r.safety == .safe, let owner = runningOwner(of: (p as NSString).lastPathComponent, ruleID: r.id) {
                        out.append(CleanItem(path: p, category: r.category, size: s, safety: .review,
                                             note: r.description + " In use by a running app (\(owner)) – quit it first.",
                                             deletable: isDeletable))
                        continue
                    }
                    out.append(CleanItem(path: p, category: r.category, size: s, safety: r.safety,
                                         note: r.description, deletable: isDeletable))
                }
            }
        }
        progress(1, "Done")
        return out.sorted { $0.size > $1.size }
    }
}

// MARK: - Apps & leftovers
public struct AppInfo: Identifiable, Hashable {
    public var id: String { path }
    public let path: String, name: String, bundleFileName: String, bundleID: String, teamID: String?, size: Int64

    public init(path: String, name: String, bundleID: String, teamID: String?, size: Int64, bundleFileName: String? = nil) {
        self.path = path
        self.name = name
        self.bundleFileName = bundleFileName ?? ((path as NSString).lastPathComponent as NSString).deletingPathExtension
        self.bundleID = bundleID
        self.teamID = teamID
        self.size = size
    }

    public var candidateNames: [String] {
        var res = [name]
        if !bundleFileName.isEmpty && bundleFileName.caseInsensitiveCompare(name) != .orderedSame {
            res.append(bundleFileName)
        }
        return res
    }
}

public enum Uninstaller {
    public static func listApps() -> [AppInfo] {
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
                let fileStem = (n as NSString).deletingPathExtension
                let name = [displayName, bundleName].compactMap { $0 }.first { !$0.isEmpty } ?? fileStem
                apps.append(AppInfo(path: p, name: name, bundleID: bid, teamID: teamID(p), size: 0, bundleFileName: fileStem))
            }
        }
        return apps.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    public static func teamID(_ path: String) -> String? {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let c = code else { return nil }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(c, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let d = info as? [String: Any] else { return nil }
        return d[kSecCodeInfoTeamIdentifier as String] as? String
    }

    public static let locations = [
        "Application Support", "Caches", "Preferences", "Logs", "Saved Application State", "HTTPStorages", "WebKit",
        "Containers", "Group Containers", "Application Scripts", "Cookies", "LaunchAgents"
    ]

    public static func normalize(_ s: String) -> String { NameMatch.normalize(s) }

    public static func confidence(entry: String, app: AppInfo, location: String,
                                  otherBundleIDs: [String] = [], otherTeamIDs: Set<String> = []) -> Confidence? {
        let e = entry.lowercased()
        let bid = app.bundleID.lowercased()

        // Never match Apple system entries or MacCleaner itself under ~/Library.
        if Protection.isAppleUserLibraryEntry(e) || e == "maccleaner" || e.hasPrefix(appBundleID.lowercased()) {
            return nil
        }
        // Never attribute another installed app's files to this one (Chrome vs Chrome Canary, IntelliJ vs IntelliJ CE, …).
        if NameMatch.matchesOtherInstalledBundle(e, bundleID: bid, others: otherBundleIDs) { return nil }
        if NameMatch.matchesBundleID(e, bundleID: bid) { return .high }

        let base = NameMatch.stripKnownExtension(e)
        let normNames = Array(Set(app.candidateNames.map(normalize).filter { $0.count >= 3 }))

        if location == "Group Containers", let t = app.teamID?.lowercased(), t.count >= 4, e.hasPrefix(t + ".") {
            let suffix = String(e.dropFirst(t.count + 1))
            // Re-check sibling exclusion AFTER stripping the `<teamID>.` prefix!
            if NameMatch.matchesOtherInstalledBundle(suffix, bundleID: bid, others: otherBundleIDs) { return nil }
            if Protection.isAppleUserLibraryEntry(suffix) { return nil }
            let normSuffix = normalize(suffix)
            if NameMatch.matchesBundleID(suffix, bundleID: bid) || normNames.contains(where: { normSuffix.contains($0) }) {
                return .high
            }
            // Do not flag shared vendor Group Containers (e.g., UBF8T346G9.Office) while other same-team apps remain installed.
            return otherTeamIDs.contains(t) ? nil : .medium
        }

        let normBase = normalize(base)
        if normNames.contains(where: { normBase == $0 }) { return .medium }
        if normNames.contains(where: { $0.count >= 5 && normBase.contains($0) }) { return .low }
        return nil
    }

    public static func leftovers(for app: AppInfo, ignore: [String], includeReceipts: Bool = false,
                                 otherBundleIDs: [String] = [], otherTeamIDs: Set<String> = [],
                                 home: String = Paths.home) -> [CleanItem] {
        let fm = FileManager.default
        var out: [CleanItem] = []
        let lib = home + "/Library/"
        let homeResolved = URL(fileURLWithPath: home).standardizedFileURL.resolvingSymlinksInPath().path
        for loc in locations {
            let dir = lib + loc
            for n in (try? fm.contentsOfDirectory(atPath: dir)) ?? [] {
                guard let c = confidence(entry: n, app: app, location: loc,
                                         otherBundleIDs: otherBundleIDs, otherTeamIDs: otherTeamIDs) else { continue }
                let p = dir + "/" + n
                if IgnoreList.isIgnored(p, list: ignore) { continue }
                if Protection.isProtected(p, home: home, homeResolved: homeResolved) { continue }
                out.append(CleanItem(path: p, category: loc, size: Sizer.size(p), safety: c == .high ? .safe : .review,
                                     note: "Matched by " + (c == .high ? "bundle ID / team ID" : "app name"),
                                     confidence: c, deletable: true))
            }
        }
        if includeReceipts {
            for r in receipts(for: app, otherBundleIDs: otherBundleIDs) {
                out.append(CleanItem(path: "pkgutil:" + r, category: "Installer Receipts", size: 0, safety: .info,
                                     note: "Package receipt (info only; remove with `sudo pkgutil --forget \(r)`)",
                                     confidence: .medium, deletable: false))
            }
        }
        return out.sorted { ($0.confidence ?? .low) > ($1.confidence ?? .low) || (($0.confidence == $1.confidence) && $0.size > $1.size) }
    }

    private static let pkgLock = NSLock()
    private static var cachedPkgs: [String]?

    public static func invalidateReceiptsCache() {
        pkgLock.lock()
        cachedPkgs = nil
        pkgLock.unlock()
    }

    public static func receipts(for app: AppInfo, otherBundleIDs: [String] = [],
                                pkgListProvider: (() -> [String]?)? = nil) -> [String] {
        let pkgs: [String] = {
            if let provider = pkgListProvider { return provider() ?? [] }
            pkgLock.lock()
            if let existing = cachedPkgs {
                pkgLock.unlock()
                return existing
            }
            pkgLock.unlock()

            let (code, out) = run("/usr/sbin/pkgutil", ["--pkgs"], timeout: 20)
            guard code == 0 else { return [] }   // Do NOT cache transient failures as empty []
            let fetched = out.split(separator: "\n").map(String.init)
            pkgLock.lock()
            cachedPkgs = fetched
            pkgLock.unlock()
            return fetched
        }()

        let bid = app.bundleID.lowercased()
        let normNames = Array(Set(app.candidateNames.map(normalize).filter { $0.count >= 4 }))
        let parts = bid.split(separator: ".")
        let vendor = parts.count >= 2 ? parts.prefix(2).joined(separator: ".") : bid
        return pkgs.filter {
            let l = $0.lowercased()
            if l.hasPrefix("com.apple.") { return false }
            if NameMatch.matchesOtherInstalledBundle(l, bundleID: bid, others: otherBundleIDs) { return false }
            if l == bid || l.hasPrefix(bid + ".") || l.hasPrefix(bid + "-") { return true }
            let normL = normalize(l)
            return parts.count >= 2 && l.hasPrefix(vendor + ".") && normNames.contains(where: { normL.contains($0) })
        }
    }
}

// MARK: - FDA
public enum FDAStatus: String, Codable, Equatable { case granted, denied, unknown }
public struct FDAProbe: Codable, Equatable { public let name: String; public let path: String; public let result: String; public let errno: Int32 }
public struct FDAReport: Codable, Equatable {
    public let status: FDAStatus; public let probes: [FDAProbe]; public let bundlePath: String
    public let signature: String; public let signatureStable: Bool; public let inApplications: Bool
    public init(status: FDAStatus, probes: [FDAProbe], bundlePath: String, signature: String, signatureStable: Bool, inApplications: Bool) {
        self.status = status; self.probes = probes; self.bundlePath = bundlePath
        self.signature = signature; self.signatureStable = signatureStable; self.inApplications = inApplications
    }
    public static var pending: FDAReport {
        FDAReport(status: .unknown, probes: [], bundlePath: Bundle.main.bundlePath,
                  signature: "checking…", signatureStable: true,
                  inApplications: Bundle.main.bundlePath.hasPrefix("/Applications/"))
    }
    public var text: String {
        switch status {
        case .granted: return "Full Disk Access granted"
        case .denied: return "Full Disk Access not granted to this build"
        case .unknown: return "Could not determine Full Disk Access (probe files missing)"
        }
    }
}

public enum FullDiskAccess {
    public static let settingsURL = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")!
    private static let logLock = NSLock()
    private static var lastLoggedReport: FDAReport?

    /// Checks whether a directory can actually be listed (opendir + readdir), properly detecting TCC EPERM.
    public static func canReadDirectory(_ path: String) -> Bool {
        guard let dir = opendir(path) else { return false }
        defer { closedir(dir) }
        errno = 0
        _ = readdir(dir)
        let e = errno
        return e != EPERM && e != EACCES
    }

    /// Probes protected locations with raw POSIX calls so EPERM (TCC denial) can be told apart from ENOENT (file absent).
    public static func probe() -> FDAReport {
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
    public static func granted() -> Bool { probe().status == .granted }

    /// Writes the last probe result only when it changes, avoiding repetitive disk writes.
    public static func logIfChanged(_ r: FDAReport) {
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

public enum SelfSignature {
    public static func describe() -> (text: String, stable: Bool) {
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
public struct DeleteResult {
    public var trashed: [String] = []
    public var failed: [(String, String)] = []
    public var freed: Int64 = 0
    public init() {}
}

public enum Remover {
    private static func isSymlink(_ path: String) -> Bool {
        var st = stat()
        guard lstat(path, &st) == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFLNK
    }

    /// Label of a per-user LaunchAgent plist (non-symlink direct child of ~/Library/LaunchAgents), if any.
    public static func userLaunchAgentLabel(_ path: String, home: String = Paths.home, homeResolved: String = Paths.homeResolved) -> String? {
        guard !isSymlink(path) else { return nil }
        let parent = (path as NSString).deletingLastPathComponent
        guard parent == home + "/Library/LaunchAgents" || parent == homeResolved + "/Library/LaunchAgents",
              path.lowercased().hasSuffix(".plist"),
              let label = NSDictionary(contentsOfFile: path)?["Label"] as? String,
              SystemPolicy.validLaunchdLabel(label) else { return nil }
        return label
    }

    public static func moveToTrash(_ items: [CleanItem]) -> DeleteResult {
        var r = DeleteResult()
        for it in items {
            guard it.deletable, !it.path.hasPrefix("pkgutil:"), !Protection.isProtected(it.path) else {
                r.failed.append((it.path, "protected or info-only"))
                continue
            }
            let agentLabel = userLaunchAgentLabel(it.path)
            do {
                try FileManager.default.trashItem(at: URL(fileURLWithPath: it.path), resultingItemURL: nil)
                r.trashed.append(it.path)
                r.freed += it.size
                // A trashed agent plist does not stop the job; unload it with a bounded timeout.
                if let label = agentLabel {
                    run("/bin/launchctl", ["bootout", "gui/\(getuid())/\(label)"], timeout: 15)
                }
            } catch {
                r.failed.append((it.path, error.localizedDescription))
            }
        }
        return r
    }
}
