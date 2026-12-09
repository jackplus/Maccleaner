import Foundation
import Security
import MacCleanerShared

// Bundle.main resolves to the enclosing MacCleaner.app (helper lives in Contents/MacOS).
let appBundlePath = Bundle.main.bundleURL.path
let policy = SystemPolicy(ownBundlePath: appBundlePath)

private let reqLock = NSLock()
private var cachedTeamRequirement: String?

/// Code-signing requirement a caller must satisfy.
/// Team-signed builds: same Team ID anchored to Apple. Ad-hoc builds: exact cdhash of the app on disk next to this helper.
func clientRequirement() -> String? {
    reqLock.lock()
    if let cached = cachedTeamRequirement {
        reqLock.unlock()
        return cached
    }
    reqLock.unlock()

    var sc: SecStaticCode?
    guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: appBundlePath) as CFURL, [], &sc) == errSecSuccess, let code = sc,
          SecStaticCodeCheckValidity(code, [], nil) == errSecSuccess else { return nil }
    var info: CFDictionary?
    guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
          let d = info as? [String: Any] else { return nil }
    if let team = d[kSecCodeInfoTeamIdentifier as String] as? String, !team.isEmpty {
        let req = "identifier \"\(appBundleID)\" and anchor apple generic and certificate leaf[subject.OU] = \"\(team)\""
        reqLock.lock()
        cachedTeamRequirement = req
        reqLock.unlock()
        return req
    }
    guard let cd = d[kSecCodeInfoUnique as String] as? Data else { return nil }
    return "identifier \"\(appBundleID)\" and cdhash H\"\(cd.map { String(format: "%02x", $0) }.joined())\""
}

// ---- Lifecycle: never keep serving with an outdated root binary ----
// launchd keeps an on-demand daemon alive as long as it runs; without this, replacing MacCleaner.app would leave the
// OLD helper code (old path policy) running as root until reboot.
let helperExecutablePath = appBundlePath + "/Contents/MacOS/MacCleanerHelper"

func fileIdentity(_ p: String) -> [Int]? {
    var st = stat()
    guard stat(p, &st) == 0 else { return nil }
    return [Int(st.st_dev), Int(st.st_ino), Int(st.st_size), Int(st.st_mtimespec.tv_sec), Int(st.st_mtimespec.tv_nsec)]
}

let launchIdentity = fileIdentity(helperExecutablePath)
func binaryIsStale() -> Bool { launchIdentity == nil || fileIdentity(helperExecutablePath) != launchIdentity }

final class Activity {
    private let q = DispatchQueue(label: "com.tedji.MacCleaner.Helper.activity")
    private var active = 0
    private var last = Date()
    func begin() { q.sync { active += 1; last = Date() } }
    func end() { q.sync { active = max(0, active - 1); last = Date() } }
    /// Seconds idle with no open connection, or nil while a connection is open.
    func idleSeconds() -> TimeInterval? { q.sync { active == 0 ? Date().timeIntervalSince(last) : nil } }
}
let activity = Activity()
let idleExitSeconds: TimeInterval = 90

final class Service: NSObject, MacCleanerHelperProtocol {
    let store = QuarantineStore(policy: policy)
    /// Effective UID of the connecting app, used only to unload per-user LaunchAgents (gui/<uid>/<label>).
    let callerUID: uid_t?
    init(callerUID: uid_t?) { self.callerUID = callerUID }
    func version(reply: @escaping (String) -> Void) { reply(helperVersion) }
    func listSystemLeftovers(_ query: Data, reply: @escaping (Data?, String?) -> Void) {
        guard let q = JSON.dec(AppQuery.self, query) else { return reply(nil, "bad query") }
        reply(JSON.enc(SystemLeftoverScanner.scan(q, policy: policy)), nil)
    }
    func quarantine(_ paths: [String], reply: @escaping (Data?, String?) -> Void) {
        var r = OpResult()
        for p in paths.prefix(500) {
            do {
                _ = try store.quarantine(p, guiUID: callerUID)
                r.succeeded.append(p)
                NSLog("MacCleanerHelper quarantined %@", p)
            } catch {
                r.failed[p] = error.localizedDescription
            }
        }
        reply(JSON.enc(r), nil)
    }
    func forgetReceipts(_ ids: [String], reply: @escaping (Data?, String?) -> Void) {
        var r = OpResult()
        for id in ids.prefix(100) {
            guard SystemPolicy.validReceiptID(id) else {
                r.failed[id] = "invalid or Apple receipt"
                continue
            }
            let (code, out) = run("/usr/sbin/pkgutil", ["--forget", id])
            if code == 0 {
                r.succeeded.append(id)
            } else {
                let msg = out.trimmingCharacters(in: .whitespacesAndNewlines)
                r.failed[id] = msg.isEmpty ? "pkgutil exited with code \(code)" : msg
            }
        }
        reply(JSON.enc(r), nil)
    }
    func listQuarantine(reply: @escaping (Data?, String?) -> Void) { reply(JSON.enc(store.list()), nil) }
    func restore(_ entryIDs: [String], reply: @escaping (Data?, String?) -> Void) {
        var r = OpResult()
        for id in entryIDs.prefix(500) {
            do {
                try store.restore(id, guiUID: callerUID)
                r.succeeded.append(id)
            } catch {
                r.failed[id] = error.localizedDescription
            }
        }
        reply(JSON.enc(r), nil)
    }
}

final class Delegate: NSObject, NSXPCListenerDelegate {
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
        if binaryIsStale() {
            NSLog("MacCleanerHelper: helper binary on disk changed since launch; exiting so launchd starts the new one")
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { exit(0) }
            return false
        }
        guard let req = clientRequirement() else {
            NSLog("MacCleanerHelper: cannot derive client requirement; refusing")
            return false
        }
        c.setCodeSigningRequirement(req)   // enforced by the system on every message (macOS 13+)
        c.exportedInterface = NSXPCInterface(with: MacCleanerHelperProtocol.self)
        let uid = c.effectiveUserIdentifier
        c.exportedObject = Service(callerUID: uid == 0 ? nil : uid)
        activity.begin()
        c.invalidationHandler = { activity.end() }
        c.resume()
        return true
    }
}

// ---- CLI self-test modes (run unprivileged; never touch real system files) ----
let args = CommandLine.arguments
if args.count >= 3, args[1] == "--check-path" {
    for p in args.dropFirst(2) { print("\(policy.check(p) == nil ? "ALLOW" : "DENY ") \(p)  \(policy.check(p) ?? "")") }
    exit(0)
}
if args.count >= 3, args[1] == "--selftest-sandbox" {
    let root = args[2]
    let pol = SystemPolicy(root: root)
    let fm = FileManager.default
    for d in SystemPolicy.allowedDirs { try! fm.createDirectory(atPath: root + d, withIntermediateDirectories: true) }
    let dummy = root + "/Library/Application Support/com.maccleaner.selftest"
    try! fm.createDirectory(atPath: dummy, withIntermediateDirectories: true)
    try! "hello".write(toFile: dummy + "/data.txt", atomically: true, encoding: .utf8)
    try! "x".write(toFile: root + "/Library/Caches/com.apple.fake", atomically: true, encoding: .utf8)
    let store = QuarantineStore(policy: pol, runLaunchctl: false)
    var ok = true
    func expect(_ c: Bool, _ m: String) { print((c ? "PASS " : "FAIL ") + m); if !c { ok = false } }
    let found = SystemLeftoverScanner.scan(AppQuery(bundleID: "com.maccleaner.selftest", name: "Selftest", teamID: nil), policy: pol)
    expect(found.contains { $0.path == dummy && $0.confidence == "high" }, "scanner finds dummy by bundle id")
    expect(pol.check(root + "/Library/Caches/com.apple.fake") != nil, "deny com.apple.* item")
    expect(pol.check(root + "/Library/Application Support") != nil, "deny allowlisted dir itself")
    expect(pol.check(root + "/Library/Application Support/com.maccleaner.selftest/data.txt") != nil, "deny nested (non-direct-child) path")
    expect(pol.check(root + "/Library/Application Support/MacCleaner") != nil, "deny own quarantine folder")
    do {
        let e = try store.quarantine(dummy)
        expect(!fm.fileExists(atPath: dummy) && fm.fileExists(atPath: e.quarantinedPath + "/data.txt"), "quarantine moved dummy")
        expect(store.list().count == 1, "quarantine list has 1 entry")
        // Place a dangling symlink at original location and ensure restore refuses it
        try fm.createSymbolicLink(atPath: dummy, withDestinationPath: "/nonexistent/dangling-target")
        var blockedDangling = false
        do { try store.restore(e.id) } catch { blockedDangling = true }
        expect(blockedDangling, "restore refuses dangling symlink at destination")
        try fm.removeItem(atPath: dummy)
        try store.restore(e.id)
        expect((try? String(contentsOfFile: dummy + "/data.txt")) == "hello", "restore put dummy back intact")
        expect(store.list().isEmpty, "quarantine empty after restore")
    } catch { expect(false, "quarantine/restore threw \(error)") }
    expect(SystemPolicy.validReceiptID("com.vendor.pkg") && !SystemPolicy.validReceiptID("com.apple.pkg.X") && !SystemPolicy.validReceiptID("a;rm"), "receipt id validation")
    expect(SystemPolicy.validLaunchdLabel("com.vendor.helper") && !SystemPolicy.validLaunchdLabel("com.apple.foo") && !SystemPolicy.validLaunchdLabel("com.tedji.MacCleaner.Helper"), "launchd label validation")
    print(ok ? "ALL PASSED" : "SOME FAILED"); exit(ok ? 0 : 1)
}
if args.contains("--print-requirement") { print(clientRequirement() ?? "nil"); exit(0) }

let delegate = Delegate()
let listener = NSXPCListener(machServiceName: helperMachService)
listener.delegate = delegate
listener.resume()
// Exit when idle (launchd relaunches on the next request) or when the binary was replaced by an app update.
let lifecycleTimer = Timer(timeInterval: 15, repeats: true) { _ in
    guard let idle = activity.idleSeconds() else { return }
    if binaryIsStale() || idle >= idleExitSeconds { exit(0) }
}
RunLoop.main.add(lifecycleTimer, forMode: .default)
RunLoop.main.run()
