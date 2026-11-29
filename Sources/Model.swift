import AppKit
import Combine
import LocalAuthentication
import SwiftUI

// MARK: - Core bridge

struct CredRequest: Identifiable, Equatable {
    let id: Int
    /// What the request is for, as the user should read it: the item's own name for
    /// credentials (#15), the verified host for SSH logins.
    let title: String
    /// Second line: username, host, "requested by id", etc.
    let detail: String
    let device: String
    let arrived: Date
    let timeout: Double
    var ssh: SSHInfo? = nil
}

struct SSHInfo: Equatable {
    let key: String
    let purpose: String
    /// Executable name from the kernel, a hint: the requester can't fake its path,
    /// but it can still be any program you run.
    let app: String
    /// Set when the request was forwarded from another host (`ssh -A`): it was made
    /// there, not by `app`.
    var via: String? = nil
    /// Whether the core would remember an "Allow N minutes" for this request.
    var canRemember = true
}

/// An open Allow window, as the core reports it (#5).
struct AllowWindow: Identifiable, Equatable {
    let id: String
    /// "login", "git", "secret" or "other".
    let kind: String
    let title: String
    let sub: String
    let until: Date
    let total: Double
}

/// One finished request, for the History tab. Memory only: it names hosts, items and
/// usernames, which Bitwarden keeps encrypted on disk, so it is never written anywhere.
struct HistoryEntry: Identifiable, Equatable {
    enum Result: String { case allowed, auto, denied, expired, cancelled, notFound, locked, offline }
    let id: Int
    /// "login", "git", "secret" or "other".
    let kind: String
    let title: String
    let sub: String
    let result: Result
    var at: Date
    /// Back-to-back repeats folded into this row (auto and locked only).
    var count = 1
    var mobile = false
}

/// A device that paired with a token, or a token no device has used yet (#3).
struct Agent: Identifiable, Equatable {
    let id: String
    let name: String?
    /// Paired / created, and last connected (devices only).
    let since: Date
    var seen: Date? = nil
    /// "Unnamed · 7f3a9c" for the ones made before naming existed. Cleaned: a name is typed by
    /// someone, and it is drawn, spoken and put in the Touch ID prompt.
    var label: String {
        let n = name.map { Display.field($0, limit: 40) } ?? ""
        return n.isEmpty ? "Unnamed · \(Display.field(String(id.prefix(6))))" : n
    }

}

// MARK: - Display safety

/// Words that came from somewhere else (the vault, an agent, a remote host, a program's file
/// name), made safe to draw, speak or put in a Touch ID prompt, and the rules for hiding them.
/// Pure functions: tests/MacPrivacyCheck.swift checks them.
enum Display {
    static let fieldLimit = 128
    static let lineLimit = 256
    /// Each name inside the Touch ID prompt: short, so what is approved and for how long stays in view.
    static let promptLimit = 48
    /// How many leading characters a hidden value keeps, to tell rows apart.
    static let keep = 2

    /// Titles NodWarden words itself. They name nothing of yours and are never hidden; any other
    /// title is a host, an item, a login or something a requester chose.
    static let genericTitles: Set<String> = ["Git commit", "Git signing", "SSH signature", "Request"]
    /// NodWarden's word when a requester has no name.
    static let unnamed: Set<String> = ["unknown", "unknown program", "unknown host"]
    /// Whole parts of a second line that NodWarden writes itself.
    static let fixedParts: Set<String> = unnamed.union(["login", "git signing", "unverified data", "secret",
                                                        "no username", "+ 2FA code", "by id", "by search"])
    /// NodWarden's words in front of a value.
    static let leads = ["forwarded from ", "→ "]
    /// Separator look-alikes. Standing alone inside a value they would read as the end of it.
    private static let dots: Set<Substring> = ["·", "•", "∙", "⋅", "‧", "・"]

    /// Drops what can move, hide or reorder text: control characters, line and paragraph breaks,
    /// bidi overrides and isolates, zero-width and tag characters (all of Unicode "format"),
    /// private-use and unassigned code points, and stacks of more than two combining marks.
    /// Any break or odd space becomes one plain space.
    private static func scrub(_ s: String, keepSpaces: Bool) -> String {
        var out = String.UnicodeScalarView()
        var gap = false   // a space, break or control was skipped since the last character kept
        var base = false  // the last character kept can carry a combining mark
        var marks = 0
        for u in s.unicodeScalars {
            if keepSpaces, u == " " {
                if !out.isEmpty { out.append(u) }
                gap = false
                base = false
                continue
            }
            switch u.properties.generalCategory {
            case .control, .lineSeparator, .paragraphSeparator, .spaceSeparator:
                gap = true
                base = false
            case .format, .surrogate, .privateUse, .unassigned:
                continue
            case .nonspacingMark, .enclosingMark:
                guard base, marks < 2 else { continue }
                marks += 1
                out.append(u)
            default:
                if u == "\u{FFFC}" { continue } // object replacement: draws as nothing
                if gap, !out.isEmpty { out.append(" ") }
                gap = false
                base = true
                marks = 0
                out.append(u)
            }
        }
        var text = String(out)
        while text.hasSuffix(" ") { text.removeLast() }
        return text
    }

    /// Cuts the middle, never an end: an item is told by how its name starts, a host by how it ends.
    private static func elide(_ text: String, to limit: Int) -> String {
        guard limit > 2, text.count > limit else { return text }
        let head = limit / 2
        return String(text.prefix(head)) + "…" + String(text.suffix(limit - head - 1))
    }

    /// One value (a host, an item name, a username, a device, a key, a program): cleaned, on one
    /// line, with single spaces, and unable to imitate the " · " that separates values.
    static func field(_ s: String, limit: Int = fieldLimit) -> String {
        let words = scrub(s, keepSpaces: false).split(separator: " ").map { dots.contains($0) ? "-" : String($0) }
        return elide(words.joined(separator: " "), to: limit)
    }

    /// A value that may be missing, or empty once cleaned: then NodWarden's own word for it.
    static func field(_ s: String?, or fallback: String) -> String {
        let text = s.map { field($0) } ?? ""
        return text.isEmpty ? fallback : text
    }

    /// A line already put together ("user · host · → device"): cleaned, its separators kept.
    static func line(_ s: String, limit: Int = lineLimit) -> String {
        elide(scrub(s, keepSpaces: true), to: limit)
    }

    static func hides(_ index: Int, _ c: Character) -> Bool { index >= keep && (c.isLetter || c.isNumber) }

    /// The hint alone, for text that can't draw ink (the Touch ID prompt, a tooltip): "ro••@20•.•.•".
    static func hint(_ text: String) -> String {
        String(text.enumerated().map { i, c in hides(i, c) ? "•" : c })
    }

    /// One part of a second line.
    struct Part: Equatable {
        /// NodWarden's own words, always drawn: "→ ", "forwarded from ", or a whole part ("login").
        let lead: String
        /// What it names, hidden while masked. Empty when the part is only NodWarden's words.
        let value: String
        func text(masked: Bool) -> String { lead + (masked ? Display.hint(value) : value) }
    }

    /// A second line in parts. Anything not known to be NodWarden's own words is a value: a part
    /// this doesn't recognise is hidden, not shown.
    static func parts(_ line: String) -> [Part] {
        Display.line(line).split(separator: " ").split(separator: "·").map { part($0.joined(separator: " ")) }
    }

    static func part(_ text: String) -> Part {
        if fixedParts.contains(text) { return Part(lead: text, value: "") }
        for lead in leads where text.hasPrefix(lead) {
            let rest = String(text.dropFirst(lead.count))
            return unnamed.contains(rest) ? Part(lead: text, value: "") : Part(lead: lead, value: rest)
        }
        return Part(lead: "", value: text)
    }

    /// A second line with every value reduced to its hint.
    static func masked(_ line: String, separator: String = " · ") -> String {
        parts(line).map { $0.text(masked: true) }.joined(separator: separator)
    }

    /// The same for VoiceOver: NodWarden's words, and the first letters of each value.
    static func spoken(_ line: String) -> String {
        parts(line).map { $0.value.isEmpty ? $0.lead : "\($0.lead)\($0.value.prefix(keep)), hidden" }
            .joined(separator: ". ")
    }
}

extension CredRequest {
    /// The title is NodWarden's own wording ("Git commit"), not a host or an item: nothing to hide.
    var genericTitle: Bool { ssh != nil && Display.genericTitles.contains(title) }

    /// The card's second line. A credential request ends with who gets the secret.
    var detailLine: String { ssh == nil ? "\(detail)  ·  → \(device)" : detail }

    /// What the Touch ID prompt says after "NodWarden is trying to". `scope` is how long the
    /// approval lasts and always comes last, whole. Masked, every name (target, key, program,
    /// device, forwarding host) is its hint; the action and the scope are never hidden.
    func approvalReason(window: Bool, masked: Bool, scope: String) -> String {
        func name(_ s: String, fixed: Bool = false) -> String {
            let clean = Display.field(s, limit: Display.promptLimit)
            return masked && !fixed && !Display.unnamed.contains(clean) ? Display.hint(clean) : clean
        }
        guard let s = ssh else {
            return (window ? "allow \(name(title)) for \(name(device))" : "release \(name(title)) to \(name(device))") + scope
        }
        let target: String
        switch s.purpose {
        case "login": target = "log in to \(name(title, fixed: genericTitle)) with \(name(s.key))"
        case "git signing": target = (window ? "sign git commits with " : "sign a git commit with ") + name(s.key)
        case "unverified data": target = "sign unverified data with \(name(s.key))"
        default: target = "use \(name(s.key)) for \(name(s.purpose))"
        }
        // A forwarded request was made on the other host; the local program only relays it.
        let who = s.via.map { "a program on \(name($0))" } ?? name(s.app)
        return "let \(who) \(target)" + scope
    }
}

/// Something the panel tells you, worded here, never raw tool output. `retry`: the card offers
/// one, and what it does.
struct Notice: Equatable, Identifiable {
    enum Tone { case info, warning, error }
    enum Retry: Equatable { case unlock, refresh }
    let id: String
    let tone: Tone
    let symbol: String
    let title: String
    let detail: String
    var retry: Retry? = nil

    /// Words for every code the core or the app reports. Unknown codes get a general one.
    static func of(_ code: String) -> Notice {
        switch code {
        case "offline":
            return Notice(id: code, tone: .warning, symbol: "icloud.slash",
                          title: "Vault server unreachable",
                          detail: "Using the copy on this Mac. Changes made elsewhere show up once it's back.",
                          retry: .refresh)
        case "login":
            return Notice(id: code, tone: .error, symbol: "person.crop.circle.badge.exclamationmark",
                          title: "Bitwarden needs you to log in again",
                          detail: "Run bw login in a terminal, then unlock.", retry: .unlock)
        case "timeout":
            return Notice(id: code, tone: .warning, symbol: "hourglass",
                          title: "The vault took too long to answer",
                          detail: "Using what was already loaded.", retry: .refresh)
        case "keys_offline":
            return Notice(id: code, tone: .error, symbol: "key.slash",
                          title: "SSH keys couldn't be loaded",
                          detail: "The vault server is unreachable and there's no copy on this Mac yet.",
                          retry: .refresh)
        case "keys_failed":
            return Notice(id: code, tone: .error, symbol: "key.slash",
                          title: "SSH keys couldn't be loaded",
                          detail: "Bitwarden didn't return the vault. SSH and git signing won't work until it does.",
                          retry: .refresh)
        case "keys_none":
            return Notice(id: code, tone: .info, symbol: "key",
                          title: "No SSH keys in the vault",
                          detail: "Add an SSH key item in Bitwarden to use it here.", retry: .refresh)
        case "touchid_cancelled":
            return Notice(id: code, tone: .info, symbol: "touchid",
                          title: "Unlock cancelled", detail: "Nothing was unlocked.", retry: .unlock)
        case "desktop_unreachable":
            return Notice(id: code, tone: .error, symbol: "macwindow.badge.plus",
                          title: "Bitwarden Desktop isn't answering",
                          detail: "Open it and turn on unlock with Touch ID. If it's open, quit and reopen it.",
                          retry: .unlock)
        case "session_rejected", "bw_locked":
            return Notice(id: code, tone: .warning, symbol: "lock.trianglebadge.exclamationmark",
                          title: "The vault locked itself",
                          detail: "Bitwarden ended the session. Unlock again to continue.", retry: .unlock)
        case "tools_missing":
            return Notice(id: code, tone: .error, symbol: "wrench.and.screwdriver",
                          title: "Bitwarden CLI not found",
                          detail: "NodWarden needs node and bw. Install them, then reopen NodWarden.")
        case "lock_failed":
            return Notice(id: code, tone: .warning, symbol: "lock.trianglebadge.exclamationmark",
                          title: "Bitwarden didn't confirm the lock",
                          detail: "NodWarden forgot the session. Lock Bitwarden Desktop too to be sure.")
        case "core_restarted":
            return Notice(id: code, tone: .warning, symbol: "arrow.clockwise",
                          title: "NodWarden restarted its listener",
                          detail: "It stopped answering, so it was locked and started again.")
        case "agent_failed":
            return Notice(id: code, tone: .error, symbol: "terminal",
                          title: "The SSH agent couldn't start",
                          detail: "SSH logins and git signing won't go through NodWarden. Reopen it to try again.")
        case "flood":
            return Notice(id: code, tone: .warning, symbol: "exclamationmark.bubble",
                          title: "Too many requests at once",
                          detail: "An agent sent more than three; the extra ones were denied.")
        case "token_relay":
            return Notice(id: code, tone: .warning, symbol: "antenna.radiowaves.left.and.right.slash",
                          title: "Can't make a token right now",
                          detail: "Tokens need the Agent Access relay. Try again once it's connected.")
        case "token_failed":
            return Notice(id: code, tone: .error, symbol: "key.horizontal",
                          title: "The token wasn't made", detail: "The relay didn't answer in time. Try again.")
        case "identity_blocked":
            return Notice(id: code, tone: .info, symbol: "hand.raised", title: "Device identity blocked",
                          detail: "No tokens were deleted. Delete its reusable token separately, or revoke everything.")
        case "blocked_limit", "token_limit", "device_limit":
            return Notice(id: code, tone: .warning, symbol: "exclamationmark.circle", title: "Agent limit reached",
                          detail: "Review existing entries in Agents. No existing block or token was removed.")
        case "pairings_failed":
            return Notice(id: code, tone: .error, symbol: "externaldrive.badge.exclamationmark",
                          title: "Couldn't update the agent list",
                          detail: "The pairing files in ~/.access-protocol couldn't be read or written.")
        case "rendezvous_refused":
            return Notice(id: code, tone: .info, symbol: "hand.raised",
                          title: "A pairing code was refused",
                          detail: "Something tried to pair without a token. Only tokens made here are accepted.")
        default:
            return Notice(id: code, tone: .warning, symbol: "exclamationmark.circle",
                          title: "Something went wrong", detail: "Details are in ~/Library/Logs/NodWarden.")
        }
    }
}

enum VaultState: Equatable { case starting, locked, unlocked, offline(String) }

enum Outcome: Hashable {
    case approved(String, mobile: Bool = false), denied(String, mobile: Bool = false), auto(String), expired(String), notFound(String), locked(String), cancelled(String), offline(String)
}

/// Absolute tool paths, resolved once (#4). PATH is only used to find them; a path another
/// user could redirect is refused. Override the search with NODWARDEN_PATH.
/// Same rules as `resolve_trusted` in core/src/bw.rs.
