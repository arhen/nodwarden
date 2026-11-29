import Foundation
import Security

enum RelayDiscovery {
    private struct Serve: Decodable {
        struct Listener: Decodable { let HTTPS: Bool? }
        struct Site: Decodable {
            struct Handler: Decodable { let Proxy: String? }
            let Handlers: [String: Handler]?
        }
        let TCP: [String: Listener]?
        let Web: [String: Site]?
        let AllowFunnel: [String: Bool]?
        let Foreground: [String: Serve]?
    }

    static func origins(_ data: Data) -> [URL] {
        guard data.count <= 1_048_576, let root = try? JSONDecoder().decode(Serve.self, from: data) else { return [] }
        var configs = [root], found = Set<String>(), excluded = Set<String>()
        let local = ["http://127.0.0.1:8736", "http://localhost:8736", "http://[::1]:8736"]
        while let config = configs.popLast() {
            if let foreground = config.Foreground { configs.append(contentsOf: foreground.values) }
            for (key, enabled) in config.AllowFunnel ?? [:] where enabled { excluded.insert(key.lowercased()) }
            for (key, site) in config.Web ?? [:] {
                let key = key.lowercased(), parts = key.split(separator: ":", omittingEmptySubsequences: false)
                guard parts.count == 2, let port = UInt16(parts[1]), port != 0, String(port) == parts[1],
                      !parts[0].isEmpty, parts[0].utf8.allSatisfy({ (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 46 }),
                      config.TCP?[String(port)]?.HTTPS == true, let handlers = site.Handlers, handlers.count == 1,
                      let proxy = handlers["/"]?.Proxy, local.contains(where: { proxy == $0 || proxy == $0 + "/" }) else {
                    excluded.insert(key); continue
                }
                found.insert(key)
            }
        }
        return found.subtracting(excluded).sorted().compactMap { key in
            URL(string: "https://" + (key.hasSuffix(":443") ? String(key.dropLast(4)) : key))
        }
    }

    static func detect() async -> [URL] {
        await Task.detached(priority: .utility) {
            let exe = URL(fileURLWithPath: "/Applications/Tailscale.app/Contents/MacOS/Tailscale")
            var code: SecStaticCode?, requirement: SecRequirement?
            // App Store builds are signed by Apple; standalone builds use Tailscale’s Developer ID.
            let rule = #"anchor apple generic and identifier "io.tailscale.ipn.macos" and (certificate leaf[field.1.2.840.113635.100.6.1.9] exists or (certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "W5364U7YZB"))"#
            guard SecStaticCodeCreateWithPath(exe as CFURL, [], &code) == errSecSuccess, let code,
                  SecRequirementCreateWithString(rule as CFString, [], &requirement) == errSecSuccess, let requirement,
                  SecStaticCodeCheckValidity(code, [], requirement) == errSecSuccess else { return [] }
            let proc = Process(), pipe = Pipe()
            proc.executableURL = exe
            proc.arguments = ["serve", "status", "--json"]
            proc.environment = ["TAILSCALE_BE_CLI": "1", "HOME": NSHomeDirectory(), "PATH": "/usr/bin:/bin"]
            proc.standardInput = FileHandle.nullDevice
            proc.standardOutput = pipe
            proc.standardError = FileHandle.nullDevice
            guard (try? proc.run()) != nil else { return [] }
            DispatchQueue.global().asyncAfter(deadline: .now() + 3) { if proc.isRunning { proc.terminate() } }
            var data = Data()
            while let chunk = try? pipe.fileHandleForReading.read(upToCount: 16_384), !chunk.isEmpty {
                guard data.count + chunk.count <= 1_048_576 else {
                    pipe.fileHandleForReading.closeFile()
                    if proc.isRunning { proc.terminate() }
                    return []
                }
                data.append(chunk)
            }
            proc.waitUntilExit()
            return proc.terminationStatus == 0 ? origins(data) : []
        }.value
    }
}
