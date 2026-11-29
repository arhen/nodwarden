import AppKit
import Foundation
@testable import NodWardenMac

@MainActor enum MacPrivacyCheck {
    static func run() throws {
        display()
        let (cred, forwarded) = requests()
        prompts(cred, forwarded)
        lists()
        tokens()
        locks()
        clipboard()
        try logDirectory()
        print("Passed: display cleaning, request and prompt masking, list masking, token attribution, "
              + "prompt invalidation on lock, clipboard clearing, log directory permissions.")
    }

    /// Nothing that moves, hides or reorders text is left.
    private static func safe(_ s: String) -> Bool {
        !s.unicodeScalars.contains { u in
            switch u.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .privateUse, .unassigned: return true
            default: return false
            }
        }
    }

    private static func display() {
        // Override, isolate, zero-width, line break, tab, NUL, a fake separator, a line separator, a tag.
        let hostile = "pay\u{202E}roll\u{2066}\u{200B}\n\tadmin\u{0000}  ·  → trusted-laptop\u{2028}line two\u{E0041}"
        let clean = Display.field(hostile)
        precondition(clean == "payroll admin - → trusted-laptop line two", "one line, no direction or control characters")
        precondition(safe(clean) && Display.field(clean) == clean, "cleaning is stable")
        precondition(Display.parts(clean).count == 1, "a value cannot imitate the separator and split itself")
        precondition(Display.line("al\u{202E}ice  ·  → dev\nx") == "alice  ·  → dev x", "a composed line keeps its separators")

        // Long values are cut in the middle: the end of a host stays, and so does the start of a name.
        let long = String(repeating: "a", count: 300) + ".example.invalid"
        let cut = Display.field(long, limit: 48)
        precondition(cut.count == 48 && cut.hasPrefix("aaa") && cut.hasSuffix(".example.invalid") && cut.contains("…"))
        precondition(Display.field(cut, limit: 48) == cut)

        // Stacked combining marks can't spill over the lines above and below.
        let stacked = Display.field("a" + String(repeating: "\u{0301}", count: 40))
        precondition(stacked.unicodeScalars.count == 3)

        precondition(Display.field("\u{202E}\u{200F}", or: "item") == "item", "nothing left: NodWarden's own word")
        precondition(Display.hint("root@203.0.113.7") == "ro••@•••.•.•••.•")

        let named = Agent(id: "7f3a9c0011", name: "build\u{202E}\nagent", since: Date())
        precondition(named.label == "build agent")
        precondition(Agent(id: "7f3a9c0011", name: "\u{200B}", since: Date()).label == "Unnamed · 7f3a9c")
    }

    /// Requests as the core would report them, with hostile text in every field.
    private static func requests() -> (CredRequest, CredRequest) {
        let event: [String: Any] = [
            "id": 7, "name": "Example\u{202E} Vault\nItem", "domain": "login.example.invalid",
            "username": "alice\u{200B}  ·  → trusted", "device": "agent\u{2067}-one\r\n",
            "has_totp": true, "kind": "search",
        ]
        guard let cred = Core.credRequest(event) else { preconditionFailure("request not read") }
        precondition(cred.title == "Example Vault Item" && cred.device == "agent-one")
        precondition(safe(cred.title) && safe(cred.detail) && safe(cred.device))
        let parts = Display.parts(cred.detailLine)
        precondition(parts.count == 5, "username, domain, 2FA, how it was found, device: the username can't add a part")
        precondition(parts.last == Display.Part(lead: "→ ", value: "agent-one"), "the real requester is the last part")
        let masked = Display.masked(cred.detailLine)
        for hidden in ["alice", "trusted", "example", "agent-one"] {
            precondition(!masked.contains(hidden), "the second line hides \(hidden)")
        }
        precondition(masked.contains("+ 2FA code") && masked.contains("by search") && masked.hasSuffix("→ ag•••-•••"),
                     "what NodWarden says itself stays readable")

        let ssh: [String: Any] = [
            "id": 8, "purpose": "login", "host": "git.example.invalid", "user": "deploy",
            "key": "Synthetic Deploy Key", "app": "ssh", "via": ["build.example.invalid"], "can_allow": false,
        ]
        guard let forwarded = Core.sshRequest(ssh) else { preconditionFailure("ssh request not read") }
        precondition(forwarded.title == "deploy@git.example.invalid" && !forwarded.genericTitle)
        let line = Display.masked(forwarded.detailLine)
        precondition(line.hasPrefix("forwarded from bu") && line.contains(" · login · "), "the hop and the purpose are still told")
        for hidden in ["build", "example", "Deploy", "ssh"] {
            precondition(!line.contains(hidden), "the forwarded request's second line hides \(hidden)")
        }
        let spoken = Display.spoken(forwarded.detailLine)
        precondition(spoken.contains("forwarded from bu, hidden") && !spoken.contains("build") && !spoken.contains("Deploy"),
                     "VoiceOver hears what the ink shows")

        // A hop whose name is only direction characters is still a hop.
        var unnamed = ssh
        unnamed["via"] = ["\u{202E}\u{200B}"]
        precondition(Core.sshRequest(unnamed)?.ssh?.via == "unknown host", "a forwarded request never turns local")
        return (cred, forwarded)
    }

    private static func prompts(_ cred: CredRequest, _ forwarded: CredRequest) {
        let once = ", this time only"
        let shown = forwarded.approvalReason(window: false, masked: false, scope: once)
        precondition(shown == "let a program on build.example.invalid log in to deploy@git.example.invalid with Synthetic Deploy Key, this time only")
        let masked = forwarded.approvalReason(window: false, masked: true, scope: once)
        precondition(masked.hasPrefix("let a program on bu") && masked.contains(" log in to de") && masked.hasSuffix(once),
                     "who, what and for how long are still told")
        for hidden in ["build", "example", "deploy", "Synthetic", "Deploy"] {
            precondition(!masked.contains(hidden), "the Touch ID prompt hides \(hidden)")
        }

        let window = " for the next 10 minutes"
        let allow = cred.approvalReason(window: true, masked: true, scope: window)
        precondition(allow.hasPrefix("allow Ex") && allow.hasSuffix(window) && !allow.contains("Vault") && !allow.contains("agent-one"))

        // "Git commit" is NodWarden's wording and stays; the key's name doesn't.
        guard let git = Core.sshRequest(["id": 9, "purpose": "git signing", "key": "Synthetic Signing Key", "app": "git"]) else {
            preconditionFailure("git request not read")
        }
        precondition(git.title == "Git commit" && git.genericTitle)
        let sign = git.approvalReason(window: false, masked: true, scope: once)
        precondition(sign.contains(" sign a git commit with Sy") && !sign.contains("Signing Key") && sign.hasSuffix(once))
        // An item that merely calls itself "Git commit" is a name like any other.
        precondition(!CredRequest(id: 1, title: "Git commit", detail: "x", device: "y", arrived: Date(), timeout: 1).genericTitle)

        // Names of any length can't push the scope out of the prompt.
        let huge = String(repeating: "x", count: 5000)
        guard let big = Core.credRequest(["id": 10, "name": huge, "device": huge]) else { preconditionFailure("request not read") }
        let bounded = big.approvalReason(window: false, masked: false, scope: once)
        precondition(bounded.count < 200 && bounded.hasSuffix(once))
    }

    private static func lists() {
        precondition(Display.genericTitles.contains("Git signing") && !Display.genericTitles.contains("file signing"))
        precondition(Display.masked("secret · 7f3a9c0011aa") == "secret · 7f••••••••••", "a device's id is hidden like its name")
        precondition(Display.masked("alice · → 7f3a9c0011aa") == "al••• · → 7f••••••••••")
        precondition(Display.masked("something new") == "so" + String(repeating: "•", count: 7) + " " + String(repeating: "•", count: 3),
                     "a part nobody recognises is hidden, not shown")
        precondition(Display.spoken("alice · → dev") == "al, hidden. → de, hidden")

        let core = Core()
        let items: [[String: Any]] = [["id": "w1", "kind": "other", "title": "file\u{202E} signing",
                                       "sub": "Synthetic Key · zsh\u{2028}", "secs": 60.0, "total": 600.0]]
        core.handle(["ev": "windows", "items": items])
        precondition(core.windows.first?.title == "file signing" && core.windows.first?.sub == "Synthetic Key · zsh")

        // A forwarded request that never showed a card: its history row comes from the core's words.
        guard Settings.shared.keepHistory else { return }
        let about = ["kind": "login", "title": "deploy@git.example.invalid",
                     "sub": "Synthetic Deploy Key · forwarded from build.example.invalid\u{202E}"]
        core.handle(["ev": "resolved", "id": 21, "outcome": "auto", "about": about])
        guard let row = core.history.first else { preconditionFailure("no history row") }
        precondition(row.sub == "Synthetic Deploy Key · forwarded from build.example.invalid" && safe(row.title))
        let masked = Display.masked(row.sub)
        precondition(masked.contains("forwarded from bu") && !masked.contains("build") && !masked.contains("Deploy"),
                     "forwarded history hides the key and the host it came through")
    }

    private static func tokens() {
        let core = Core()
        let device = String(repeating: "ab", count: 32)
        let listed: [[String: Any]] = [
            ["id": "t1", "name": "synthetic-token", "created": 1.0, "last_used": 2.0, "device": device],
            ["id": "t2", "created": 1.0, "last_used": 3.0, "device": device, "device_confirmed": true],
            ["id": "t3", "created": 1.0],
        ]
        core.handle(["ev": "agents", "paired": [["id": device, "paired": 1.0]], "denied": [["id": "removed", "at": 1.0]], "tokens": listed])
        precondition(core.paired.map(\.id) == [device] && core.blockedDevices.map(\.id) == ["removed"])
        precondition(Set(core.tokens.map(\.id)) == ["t1", "t2", "t3"] && core.tokens.allSatisfy { $0.seen == nil })
    }

    private static func locks() {
        let core = Core()
        let before = core.promptEpoch
        core.lock()
        precondition(core.promptEpoch == before + 1, "every lock tells the views to drop a waiting Touch ID prompt")
    }

    private static func clipboard() {
        let pb = NSPasteboard.withUniqueName()
        defer { pb.releaseGlobally() }
        let concealed = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")
        let first = CopiedToken.write("not-a-real-token", to: pb)
        precondition(pb.string(forType: .string) == "not-a-real-token" && pb.types?.contains(concealed) == true)

        pb.clearContents()
        pb.setString("copied later", forType: .string)
        precondition(!CopiedToken.clear(pb, ifUnchangedSince: first), "something copied since is not NodWarden's to clear")
        precondition(pb.string(forType: .string) == "copied later")

        let second = CopiedToken.write("not-a-real-token", to: pb)
        precondition(CopiedToken.clear(pb, ifUnchangedSince: second) && pb.string(forType: .string) == nil,
                     "an untouched token copy is cleared")
    }

    private static func logDirectory() throws {
        let fm = FileManager.default
        let base = fm.temporaryDirectory.appendingPathComponent("nodwarden-check-\(UUID().uuidString)")
        try fm.createDirectory(at: base, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: base) }
        func mode(_ url: URL) -> mode_t {
            var st = stat()
            precondition(lstat(url.path, &st) == 0, "missing: \(url.lastPathComponent)")
            return st.st_mode & 0o777
        }

        // A directory left readable by others is narrowed, and the log inside is private.
        let wide = base.appendingPathComponent("Wide")
        precondition(mkdir(wide.path, 0o755) == 0 && chmod(wide.path, 0o755) == 0 && mode(wide) == 0o755)
        _ = Core.openLog(in: wide)
        precondition(mode(wide) == 0o700 && mode(wide.appendingPathComponent("aac-core.log")) == 0o600)

        // A missing directory is made private from the start.
        let fresh = base.appendingPathComponent("Fresh")
        _ = Core.openLog(in: fresh)
        precondition(mode(fresh) == 0o700 && mode(fresh.appendingPathComponent("aac-core.log")) == 0o600)

        // A symlink in place of the directory is refused: nothing is written through it.
        let real = base.appendingPathComponent("Real"), link = base.appendingPathComponent("Link")
        precondition(mkdir(real.path, 0o700) == 0 && symlink(real.path, link.path) == 0)
        precondition(Core.openPrivateDirectory(link.path) == -1)
        _ = Core.openLog(in: link)
        precondition(!fm.fileExists(atPath: real.appendingPathComponent("aac-core.log").path))

        // So is a symlink in place of the log file.
        let planted = base.appendingPathComponent("Planted"), elsewhere = base.appendingPathComponent("elsewhere.txt")
        precondition(mkdir(planted.path, 0o700) == 0
                     && symlink(elsewhere.path, planted.appendingPathComponent("aac-core.log").path) == 0)
        _ = Core.openLog(in: planted)
        precondition(!fm.fileExists(atPath: elsewhere.path))
    }
}
