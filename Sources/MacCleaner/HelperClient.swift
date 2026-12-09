import Foundation
import Security
import ServiceManagement
import MacCleanerShared

/// Registers / talks to the privileged helper (SMAppService.daemon + NSXPC mach service).
final class HelperClient {
    static let shared = HelperClient()
    var service: SMAppService { SMAppService.daemon(plistName: helperPlistName) }

    static func statusText(for status: SMAppService.Status) -> String {
        switch status {
        case .notRegistered: return "Not registered"
        case .enabled: return "Enabled"
        case .requiresApproval: return "Waiting for approval in System Settings › General › Login Items"
        case .notFound:
            return FileManager.default.fileExists(atPath: Bundle.main.bundlePath + "/Contents/Library/LaunchDaemons/" + helperPlistName)
                ? "Not registered yet – click Register Helper"
                : "Helper plist missing from the app bundle"
        @unknown default: return "Unknown"
        }
    }

    var statusText: String { Self.statusText(for: service.status) }
    var isEnabled: Bool { service.status == .enabled }
    func register() throws { try service.register() }
    func unregister() throws { try service.unregister() }
    func openLoginItems() { SMAppService.openSystemSettingsLoginItems() }

    /// Anchors the helper XPC requirement to our own signing Team ID (or exact embedded helper cdhash for ad-hoc builds).
    private static let helperRequirement: String = {
        var me: SecCode?
        if SecCodeCopySelf([], &me) == errSecSuccess, let me {
            var st: SecStaticCode?
            if SecCodeCopyStaticCode(me, [], &st) == errSecSuccess, let st {
                var info: CFDictionary?
                if SecCodeCopySigningInformation(st, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
                   let d = info as? [String: Any],
                   let team = d[kSecCodeInfoTeamIdentifier as String] as? String, !team.isEmpty {
                    return "identifier \"\(helperMachService)\" and anchor apple generic and certificate leaf[subject.OU] = \"\(team)\""
                }
            }
        }
        let helperPath = Bundle.main.bundlePath + "/Contents/MacOS/MacCleanerHelper"
        var hsc: SecStaticCode?
        if SecStaticCodeCreateWithPath(URL(fileURLWithPath: helperPath) as CFURL, [], &hsc) == errSecSuccess, let hsc {
            var info: CFDictionary?
            if SecCodeCopySigningInformation(hsc, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
               let d = info as? [String: Any],
               let cd = d[kSecCodeInfoUnique as String] as? Data {
                return "identifier \"\(helperMachService)\" and cdhash H\"\(cd.map { String(format: "%02x", $0) }.joined())\""
            }
        }
        return "identifier \"\(helperMachService)\""
    }()

    /// Upper bound on any helper RPC so a hung helper can never leave the UI stuck in `busy`.
    static let callTimeout: TimeInterval = 120

    private func call<T: Decodable>(_ t: T.Type, _ body: @escaping (MacCleanerHelperProtocol, @escaping (Data?, String?) -> Void) -> Void) async throws -> T {
        try await withCheckedThrowingContinuation { cont in
            let lock = NSLock()
            var done = false
            var timeoutItem: DispatchWorkItem?
            let c = NSXPCConnection(machServiceName: helperMachService, options: .privileged)
            c.remoteObjectInterface = NSXPCInterface(with: MacCleanerHelperProtocol.self)
            c.setCodeSigningRequirement(Self.helperRequirement)

            let finish: (Result<T, Error>) -> Void = { result in
                lock.lock()
                guard !done else {
                    lock.unlock()
                    return
                }
                done = true
                let item = timeoutItem
                timeoutItem = nil
                lock.unlock()
                item?.cancel()
                c.invalidationHandler = nil
                c.interruptionHandler = nil
                c.invalidate()
                cont.resume(with: result)
            }

            let work = DispatchWorkItem {
                finish(.failure(NSError(domain: "Helper", code: 7, userInfo: [NSLocalizedDescriptionKey: "Helper did not reply within \(Int(Self.callTimeout)) s"])))
            }
            lock.lock()
            timeoutItem = work
            lock.unlock()
            DispatchQueue.global().asyncAfter(deadline: .now() + Self.callTimeout, execute: work)

            c.interruptionHandler = {
                finish(.failure(NSError(domain: "Helper", code: 5, userInfo: [NSLocalizedDescriptionKey: "Helper connection interrupted"])))
            }
            c.invalidationHandler = {
                finish(.failure(NSError(domain: "Helper", code: 6, userInfo: [NSLocalizedDescriptionKey: "Helper connection invalidated (check helper approval and signature)"])))
            }
            c.resume()

            guard let p = c.remoteObjectProxyWithErrorHandler({ e in
                finish(.failure(NSError(domain: "Helper", code: 2, userInfo: [NSLocalizedDescriptionKey: e.localizedDescription])))
            }) as? MacCleanerHelperProtocol else {
                finish(.failure(NSError(domain: "Helper", code: 1, userInfo: [NSLocalizedDescriptionKey: "no proxy"])))
                return
            }

            body(p) { d, e in
                if let e {
                    finish(.failure(NSError(domain: "Helper", code: 3, userInfo: [NSLocalizedDescriptionKey: e])))
                } else if let d, let v = JSON.dec(T.self, d) {
                    finish(.success(v))
                } else {
                    finish(.failure(NSError(domain: "Helper", code: 4, userInfo: [NSLocalizedDescriptionKey: "bad reply"])))
                }
            }
        }
    }

    func systemLeftovers(_ q: AppQuery) async throws -> [SystemItem] {
        try await call([SystemItem].self) { $0.listSystemLeftovers(JSON.enc(q), reply: $1) }
    }
    func quarantine(_ paths: [String]) async throws -> OpResult {
        try await call(OpResult.self) { $0.quarantine(paths, reply: $1) }
    }
    func forget(_ ids: [String]) async throws -> OpResult {
        try await call(OpResult.self) { $0.forgetReceipts(ids, reply: $1) }
    }
    func listQuarantine() async throws -> [QuarantineEntry] {
        try await call([QuarantineEntry].self) { $0.listQuarantine(reply: $1) }
    }
    func restore(_ ids: [String]) async throws -> OpResult {
        try await call(OpResult.self) { $0.restore(ids, reply: $1) }
    }
    func purgeQuarantine(_ ids: [String]) async throws -> OpResult {
        try await call(OpResult.self) { $0.purgeQuarantine(ids, reply: $1) }
    }
}
