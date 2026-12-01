import Foundation
import ServiceManagement

enum RelaySetup {
    enum Issue: String, LocalizedError {
        case tailscale = "Install Tailscale in Applications, connect it, then try again."
        case command = "Couldn’t read the local service configuration. Check Tailscale and try again."
        case conflict = "Existing Serve or Funnel settings need manual setup. No existing route was replaced."
        case occupied = "Another service owns port 8736 or the relay login item. Use your existing relay or stop it before setup."
        case approval = "Allow the NodWarden background item in System Settings → General → Login Items, then retry."
        case registration = "Couldn’t start the bundled relay. Install NodWarden in Applications and check Login Items."
        case local = "The login relay didn’t answer on this Mac. Check Login Items and retry."
        case route = "Couldn’t enable private HTTPS. Check Serve and HTTPS permissions in Tailscale, then retry."
        case verify = "Private HTTPS verification failed. Check Tailscale DNS, certificates and connectivity, then retry."
        var errorDescription: String? { rawValue }
    }

    static let plist = "io.github.nodwarden.mobile-relay.plist"
    private static let target = "http://127.0.0.1:8736"

    // Only write an empty configuration, or reuse one unambiguous persistent private relay.
    // Discovery for manual pairing can be more permissive because it never changes the config.
    static func existingRoute(_ data: Data, host: String) throws -> URL? {
        guard var config = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { throw Issue.conflict }
        if config.isEmpty { return nil }
        if let flags = config.removeValue(forKey: "AllowFunnel") {
            guard let flags = flags as? [String: Bool], !flags.values.contains(true) else { throw Issue.conflict }
        }
        let origins = RelayDiscovery.origins(data)
        guard origins.count == 1, let url = origins.first, url.host == host else { throw Issue.conflict }
        let port = String(url.port ?? 443), site = host + ":" + port
        for proxy in [target, "http://localhost:8736", "http://[::1]:8736"] {
            for address in [proxy, proxy + "/"] {
                let expected: [String: Any] = ["TCP": [port: ["HTTPS": true]],
                                              "Web": [site: ["Handlers": ["/": ["Proxy": address]]]]]
                if NSDictionary(dictionary: config).isEqual(to: expected) { return url }
            }
        }
        throw Issue.conflict
    }

    private static func listenerMatches(_ executable: URL) async throws -> Bool {
        let result = try await RelayDiscovery.command("/usr/sbin/lsof", ["-nP", "-iTCP:8736", "-sTCP:LISTEN", "-Fpn"], allowed: [0, 1])
        let lines = String(decoding: result, as: UTF8.self).split(separator: "\n")
        if lines.isEmpty { return false }
        let pids = lines.filter { $0.first == "p" }
        var buffer = [CChar](repeating: 0, count: Int(PATH_MAX))
        guard pids.count == 1, let pid = Int32(pids[0].dropFirst()), lines.filter({ $0.first == "n" }) == ["n127.0.0.1:8736"],
              proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0,
              URL(fileURLWithPath: String(cString: buffer)).resolvingSymlinksInPath().path == executable.resolvingSymlinksInPath().path
        else { throw Issue.occupied }
        return true
    }

    static func healthy(_ origin: URL) async -> Bool {
        let probe = origin.appendingPathComponent("v2/" + String(repeating: "0", count: 64) + "/next")
        // No redirects, user curl config, credentials, proxy or disabled TLS verification.
        let code = try? await RelayDiscovery.command("/usr/bin/curl", ["-q", "--noproxy", "*", "--max-time", "5",
            "--max-filesize", "16384", "--silent", "--output", "/dev/null", "--write-out", "%{http_code}:%header{www-authenticate}", probe.absoluteString])
        return code == Data("401:Bearer".utf8)
    }

    static func configure() async throws -> URL {
        struct Status: Decodable {
            struct Node: Decodable { let DNSName: String }
            let BackendState: String
            let `Self`: Node
        }
        guard let status = try? await RelayDiscovery.tailscale(["status", "--json"]),
              let state = try? JSONDecoder().decode(Status.self, from: status), state.BackendState == "Running"
        else { throw Issue.tailscale }
        let host = state.Self.DNSName.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !host.isEmpty, host.contains("."), host.utf8.allSatisfy({ (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 46 }),
              let defaultOrigin = URL(string: "https://" + host + ":8443") else { throw Issue.tailscale }
        func current() async throws -> URL? {
            try existingRoute(await RelayDiscovery.tailscale(["serve", "status", "--json"]), host: host)
        }
        _ = try await current()
        guard let exe = Bundle.main.executableURL?.deletingLastPathComponent().appendingPathComponent("mobile-relay"),
              FileManager.default.isExecutableFile(atPath: exe.path) else { throw Issue.registration }
        let legacy = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/LaunchAgents/" + plist)
        guard !FileManager.default.fileExists(atPath: legacy.path) else { throw Issue.occupied }
        _ = try await listenerMatches(exe)
        let service = SMAppService.agent(plistName: plist)
        try Task.checkCancellation()
        if service.status == .notRegistered {
            do { try service.register() } catch {
                throw service.status == .requiresApproval ? Issue.approval : Issue.registration
            }
        }
        guard service.status == .enabled else { throw service.status == .requiresApproval ? Issue.approval : Issue.registration }
        for _ in 0..<12 {
            if try await listenerMatches(exe) { break }
            try await Task.sleep(for: .milliseconds(250))
        }
        guard try await listenerMatches(exe), await healthy(URL(string: target)!) else { throw Issue.local }
        let existing = try await current(), origin = existing ?? defaultOrigin
        if existing == nil {
            do { _ = try await RelayDiscovery.tailscale(["serve", "--bg", "--https=8443", target]) }
            catch { throw Issue.route }
        }
        guard try await current() == origin, try await listenerMatches(exe), await healthy(origin) else { throw Issue.verify }
        return origin
    }
}
