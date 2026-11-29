import AppKit
import LocalAuthentication
import SwiftUI

// MARK: - Status panel: home, Agents, new token. Everything stays inside the notch.

enum Page: Equatable {
    case home, agents, history, settings, approver, newToken
    case confirm(Removal)
    case rename(Agent, device: Bool)
}

enum Removal: Equatable {
    case device(Agent), token(Agent), all
}

extension Core {
    var lockSymbol: String {
        switch state {
        case .unlocked: return "lock.open.fill"
        case .offline: return "wifi.exclamationmark"
        default: return "lock.fill"
        }
    }

    var stateColor: Color {
        switch state {
        case .unlocked: return .green
        case .locked: return .red
        case .offline: return .orange
        case .starting: return .white.opacity(0.7)
        }
    }

    var stateLabel: String {
        switch state {
        case .unlocked: return "Unlocked"
        case .locked: return "Locked"
        case .starting: return "Starting"
        case .offline: return "Offline"
        }
    }

    /// The panel header's line, and a dot only when something isn't normal. `lead` is plain,
    /// `note` is tinted: "Ready · relay connected", "Ready · offline copy".
    var headerStatus: (dot: Color?, lead: String, note: String?, tint: Color?, pulse: Bool) {
        switch state {
        case .starting: return (.white.opacity(0.45), "Starting…", nil, nil, false)
        case .offline: return (Tint.bad, "Stopped · restarting…", nil, nil, false)
        // While unlocking the button says "Waiting for Touch ID…"; the dot breathes.
        case .locked:
            if opening { return (Tint.ok, "Opening vault…", nil, nil, true) }
            return (Tint.bad, "Locked", nil, nil, unlocking)
        case .unlocked:
            if notice?.tone == .error { return (Tint.bad, "Needs attention", nil, Tint.bad, false) }
            if stale { return (Tint.warn, "Ready", syncing ? "syncing…" : "offline copy", Tint.warn, false) }
            if relayNote != nil { return (Tint.warn, "Ready", "agents paused, reconnecting", Tint.warn, false) }
            return (nil, "Ready", "relay connected", nil, false)
        }
    }
}

@MainActor func islandPanel() -> IslandPanel? { NSApp?.windows.compactMap { $0 as? IslandPanel }.first }

struct PanelView: View {
    @ObservedObject var core: Core
    /// Watched so a change in Settings shows at once (masking, history).
    @ObservedObject private var settings = Settings.shared
    @Binding var page: Page
    /// Snapshot rendering: draw scrolling lists flat.
    var flat = false
    var mobilePreview: MobileStep?
    @State private var name = ""
    @State private var createdName: String?
    @State private var creating = false
    @State private var removing = false
    /// The live Touch ID prompt for a removal, a new token or a rename; cancelled when you leave
    /// the page that asked, and on every lock.
    @State private var prompt: LAContext?
    /// The page that raised `prompt`. A page that goes away late (its closing animation) cancels
    /// only its own prompt, never one a newer page has opened since.
    @State private var promptPage: Page?
    @State private var problem: String?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var key: String {
        if core.token != nil { return "created" }
        switch page {
        case .home: return "home"
        case .agents: return "agents"
        case .history: return "history"
        case .approver: return "approver"
        case .settings: return "settings"
        case .newToken: return "new"
        case .confirm: return "confirm"
        case .rename: return "rename"
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if core.token == nil, [.agents, .approver, .history, .settings].contains(page) { tabsHeader }
            Group {
                if core.token != nil {
                    tokenCreated
                } else {
                    switch page {
                    case .home: home
                    case .agents: agents
                    case .history: historyPage
                    case .settings: SettingsPage(core: core, scrolls: !flat)
                    case .approver: ApproverPane(core: core, preview: mobilePreview)
                    case .newToken: newToken
                    case .confirm(let r): confirm(r)
                    case .rename(let a, let device): rename(a, device: device)
                    }
                }
            }
            .id(key)
            .transition(reduceMotion ? .opacity : .blurSwap(y: 6))
        }
        .animation(reduceMotion ? .easeOut(duration: 0.15) : springSwap, value: key)
        .onChange(of: core.token) { _, t in if t != nil { creating = false } }
        .onChange(of: core.notice) { _, n in if n != nil { creating = false } }
        // A lock (idle, sleep, screen, another user): nothing stays waiting for a finger.
        .onChange(of: core.promptEpoch) { _, _ in cancelAuthorization() }
    }

    func go(_ p: Page) {
        guard page != p else { return }
        islandPanel()?.endFieldEditing()
        cancelAuthorization()
        problem = nil
        page = p
    }

    /// Ends the waiting Touch ID prompt, if any. Its late answer is ignored: it no longer is `prompt`.
    func cancelAuthorization() {
        prompt?.invalidate()
        prompt = nil
        promptPage = nil
        removing = false
    }

    /// A page went away without `go` (the island folded, a request took its place): its prompt
    /// goes with it.
    func left(_ p: Page) {
        if promptPage == p { cancelAuthorization() }
    }

    /// Touch ID before a change to who can pair (a new token, a rename), like a removal. What is
    /// being authorised is fixed by the caller before the prompt opens; `then` runs only if this
    /// exact prompt is still the live one when the sensor answers.
    func authorize(_ reason: String, retry: String, then action: @escaping () -> Void) {
        guard prompt == nil else { return }
        problem = nil
        let ctx = LAContext()
        prompt = ctx
        promptPage = page
        confirmManagement(ctx, reason) { ok, why in
            guard prompt === ctx else { return }
            prompt = nil
            promptPage = nil
            guard ok else {
                problem = why ?? "Touch ID was cancelled. \(retry)"
                return
            }
            action()
        }
    }

    // MARK: home

    var home: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                Mark(size: 30).opacity(core.state == .unlocked ? 1 : 0.6)
                // One status line always; a dot only when something isn't normal.
                let st = core.headerStatus
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 7) {
                        Wordmark()
                        if let dot = st.dot {
                            StateDot(color: dot, pulse: st.pulse).transition(.scale.combined(with: .opacity))
                        }
                    }
                    HStack(spacing: 5) {
                        Group {
                            if let note = st.note {
                                Text("\(st.lead) · ").foregroundColor(.white.opacity(0.55))
                                    + Text(note).foregroundColor(st.tint ?? .white.opacity(0.55))
                            } else {
                                Text(st.lead).foregroundColor(st.tint ?? .white.opacity(0.55))
                            }
                        }
                        .contentTransition(.interpolate)
                        if core.state == .unlocked && core.stale && core.notice?.tone != .error {
                            // Retries by itself; the button is for not waiting.
                            SyncButton(spinning: core.syncing) { core.refresh() }
                        }
                    }
                    .font(.system(size: 12))
                    .lineLimit(1)
                    .help(core.stale ? "Working from the copy on this Mac. NodWarden keeps trying the vault server." : "")
                }
                Spacer(minLength: 0)
                IconButton(symbol: "gearshape.fill", label: "Manage NodWarden") { go(.agents) }
                if core.state == .unlocked {
                    IconButton(symbol: "lock.fill", label: "Lock") { core.lock() }
                        .transition(.blurSwap())
                }
            }
            if let n = core.notice {
                // Stays until a later success resolves it, or you dismiss it (#14, #28).
                NoticeCard(notice: n, busy: core.unlocking || core.syncing,
                           retry: n.retry.map { r in { retry(r) } },
                           dismiss: { core.notice = nil })
                    .id(n.id)
                    .transition(.blurSwap(y: -6))
            }
            if core.state == .locked {
                Button { core.unlock() } label: {
                    HStack(spacing: 8) {
                        Image(systemName: "touchid").font(.system(size: 15, weight: .semibold))
                            .symbolEffect(.pulse, isActive: core.unlocking)
                        Text(core.opening ? "Opening vault…" : core.unlocking ? "Waiting for Touch ID…" : "Unlock with Touch ID")
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(Pill(.primary, height: 36))
                .disabled(core.unlocking)
                .transition(.blurSwap(y: 6))
            }
            if !core.windows.isEmpty {
                windowsSection.transition(.blurSwap(y: -6))
            }
        }
        .animation(reduceMotion ? .easeOut(duration: 0.15) : springSwap, value: core.state)
        .animation(reduceMotion ? .easeOut(duration: 0.15) : springSwap, value: core.windows.map(\.id))
        .animation(reduceMotion ? .easeOut(duration: 0.15) : springSwap, value: core.notice)
        .animation(reduceMotion ? .easeOut(duration: 0.15) : springSwap, value: core.headerStatus.lead + (core.headerStatus.note ?? ""))
    }

    func retry(_ r: Notice.Retry) {
        switch r {
        case .unlock:
            core.notice = nil
            if core.state == .unlocked { core.lock() }
            core.unlock()
        case .refresh:
            core.refresh()
        }
    }

    /// Windows that cover the same thing for the same program name are one row, "×N".
    struct WindowGroup: Identifiable {
        let id: String
        let kind: String, title: String, sub: String
        let ids: [String]
        let until: Date
        let total: Double
    }

    var groups: [WindowGroup] {
        Dictionary(grouping: core.windows) { "\($0.kind)|\($0.title)|\($0.sub)" }
            .compactMap { k, ws in
                guard let last = ws.max(by: { $0.until < $1.until }) else { return nil }
                return WindowGroup(id: k, kind: last.kind, title: last.title, sub: last.sub,
                                   ids: ws.map(\.id), until: last.until, total: last.total)
            }
            .sorted { $0.until > $1.until }
    }

    var windowsSection: some View {
        VStack(alignment: .leading, spacing: 7) {
            SectionLabel(text: "Allowed without asking") {
                // Open windows are visible and can be ended, so one you didn't mean to open is
                // caught (#5).
                Button("End all") { core.endWindows() }
                    .buttonStyle(.plain)
                    .font(.system(size: 11.5, weight: .semibold))
                    .foregroundStyle(.white.opacity(0.75))
            }
            Card {
                ForEach(Array(groups.enumerated()), id: \.element.id) { i, g in
                    if i > 0 { RowDivider() }
                    // Every title NodWarden didn't word itself is hidden, and every value on the
                    // second line (key, program, device). The End button's tooltip and its
                    // VoiceOver label say no more than the row does.
                    let hidden = Settings.shared.maskLists && !Display.genericTitles.contains(g.title)
                    let what = Display.line(g.title)
                    Row(symbol: symbol(g.kind), title: g.title, sub: g.sub, count: g.ids.count, hidden: hidden,
                        hiddenSub: Settings.shared.maskLists) {
                        HStack(spacing: 8) {
                            TimeRing(until: g.until, total: g.total)
                            XButton(label: "End \(hidden ? Display.hint(what) : what)") { core.endWindows(g.ids) }
                        }
                    }
                    .transition(.blurSwap())
                }
            }
        }
    }

    func symbol(_ kind: String) -> String {
        switch kind {
        case "login": return "terminal.fill"
        case "git": return "signature"
        case "secret": return "key.fill"
        default: return "questionmark"
        }
    }

    // MARK: agents (GitHub #3)

    func subHeader(_ title: String, _ sub: String, back: Page, trailing: AnyView? = nil) -> some View {
        HStack(spacing: 12) {
            IconButton(symbol: "chevron.left", label: "Back") { go(back) }
            VStack(alignment: .leading, spacing: 1) {
                Text(title).font(.system(size: 15, weight: .semibold))
                Text(sub).font(.system(size: 12)).foregroundStyle(.white.opacity(0.5)).lineLimit(1)
            }
            Spacer(minLength: 0)
            if let trailing { trailing }
        }
    }

    var agents: some View {
        VStack(alignment: .leading, spacing: 14) {
            if core.paired.isEmpty && core.tokens.isEmpty {
                HStack {
                    Text("No agents yet. Make a token and give it to one.")
                        .font(.system(size: 12)).foregroundStyle(.white.opacity(0.5))
                    Spacer()
                    newTokenLink
                }
                .padding(.horizontal, 4)
            }
            if !core.paired.isEmpty {
                VStack(alignment: .leading, spacing: 7) {
                    SectionLabel(text: "Paired") { EmptyView() }
                    Card {
                        ForEach(Array(core.paired.enumerated()), id: \.element.id) { i, a in
                            if i > 0 { RowDivider() }
                            Row(symbol: "desktopcomputer", title: a.label,
                                sub: "Paired \(day(a.since)) · \(seen(a.seen))") {
                                HStack(spacing: 6) {
                                    EditButton(label: "Rename \(a.label)") { name = a.name ?? ""; go(.rename(a, device: true)) }
                                    XButton(label: "Remove \(a.label)") { go(.confirm(.device(a))) }
                                }
                            }
                        }
                    }
                }
            }
            if !core.tokens.isEmpty {
                VStack(alignment: .leading, spacing: 7) {
                    SectionLabel(text: "Tokens") { newTokenLink }
                    Card {
                        ForEach(Array(core.tokens.enumerated()), id: \.element.id) { i, t in
                            if i > 0 { RowDivider() }
                            Row(symbol: "key.horizontal.fill", title: t.label, sub: "Created \(day(t.since)) · usage not tracked") {
                                HStack(spacing: 6) {
                                    EditButton(label: "Rename \(t.label)") { name = t.name ?? ""; go(.rename(t, device: false)) }
                                    XButton(label: "Delete \(t.label)") { go(.confirm(.token(t))) }
                                }
                            }
                        }
                    }
                }
            }
            if !core.blockedDevices.isEmpty {
                SectionLabel(text: "Blocked identities") { EmptyView() }
                Card {
                    ForEach(core.blockedDevices) { a in
                        Row(symbol: "hand.raised", title: a.label, sub: "Blocked since \(day(a.since))") {
                            AddLink(title: "Unblock") {
                                authorize("let \(a.label) pair again", retry: "Try Unblock again.") { core.unblock(a.id) }
                            }
                        }
                    }
                }
            }
            if !core.paired.isEmpty || !core.tokens.isEmpty || !core.blockedDevices.isEmpty || core.notice?.id == "pairings_failed" {
                DangerLink(title: "Revoke everything", help: "Remove every agent and token") { go(.confirm(.all)) }
            }
        }
        .onAppear { core.loadAgents() }
    }

    var newTokenLink: some View {
        AddLink(title: "New token") { name = ""; go(.newToken) }
    }

    var tabsHeader: some View {
        let tabs: [(String, Page)] = [("Agents", .agents), ("Mobile", .approver), ("History", .history), ("Settings", .settings)]
        return HStack(spacing: 10) {
            IconButton(symbol: "chevron.left", label: "Back") { go(.home) }
            Spacer(minLength: 0)
            Segmented(options: tabs.map { $0.0 }, selected: tabs.firstIndex { $0.1 == page } ?? 0) { go(tabs[$0].1) }
                .frame(maxWidth: 336)
        }
    }

    // MARK: history

    @State private var showAll = false

    var historyPage: some View {
        VStack(alignment: .leading, spacing: 14) {
            if core.history.isEmpty {
                VStack(spacing: 6) {
                    Image(systemName: "clock.arrow.circlepath").font(.system(size: 20, weight: .semibold))
                        .foregroundStyle(.white.opacity(0.35))
                    Text("Nothing yet").font(.system(size: 13, weight: .semibold)).foregroundStyle(.white.opacity(0.7))
                    Text("Requests you allow or deny show up here.\nKept in memory; cleared when NodWarden quits.")
                        .font(.system(size: 11)).foregroundStyle(.white.opacity(0.45)).multilineTextAlignment(.center)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 18)
            } else {
                let shown = Array(core.history.prefix(showAll ? 25 : 5))
                Group {
                    if showAll {
                        ScrollView(.vertical, showsIndicators: false) { historyDays(shown) }
                            .frame(height: 300)
                            .mask(LinearGradient(stops: [.init(color: .black, location: 0.88), .init(color: .clear, location: 1)],
                                                 startPoint: .top, endPoint: .bottom))
                    } else {
                        historyDays(shown)
                    }
                }
                if core.history.count > 5 {
                    Button(showAll ? "Show less" : "Show more") {
                        withAnimation(reduceMotion ? .easeOut(duration: 0.15) : springOpen) { showAll.toggle() }
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(.white.opacity(0.75))
                    .padding(.horizontal, 4)
                }
                DangerLink(title: "Clear history", help: "Forget every entry now") {
                    withAnimation(reduceMotion ? .easeOut(duration: 0.15) : springSwap) {
                        core.history.removeAll()
                        showAll = false
                    }
                }
            }
        }
    }

    func historyDays(_ entries: [HistoryEntry]) -> some View {
        let days = Dictionary(grouping: entries) { Calendar.current.startOfDay(for: $0.at) }
            .sorted { $0.key > $1.key }
        return VStack(alignment: .leading, spacing: 10) {
            ForEach(days, id: \.key) { day, items in
                VStack(alignment: .leading, spacing: 7) {
                    SectionLabel(text: dayLabel(day)) { EmptyView() }
                    Card {
                        ForEach(Array(items.enumerated()), id: \.element.id) { i, h in
                            if i > 0 { RowDivider() }
                            // The second line is hidden for every kind: a key name, a program, the
                            // host a request was forwarded from, a device's name or the id it
                            // stands in for are all as telling as the title.
                            Row(symbol: symbol(h.kind), title: h.title, sub: h.sub,
                                hidden: Settings.shared.maskLists && !Display.genericTitles.contains(h.title),
                                hiddenSub: Settings.shared.maskLists) {
                                VStack(alignment: .trailing, spacing: 3) {
                                    HStack(spacing: 4) {
                                        if h.mobile {
                                            Image(systemName: "ipad.and.iphone").font(.caption2)
                                                .help("Decision from mobile").accessibilityLabel("From mobile")
                                        }
                                        ResultBadge(result: h.result, count: h.count)
                                    }
                                    Text(h.at, format: .dateTime.hour().minute())
                                        .font(.system(size: 10.5).monospacedDigit()).foregroundStyle(.white.opacity(0.4))
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    func dayLabel(_ d: Date) -> String {
        if Calendar.current.isDateInToday(d) { return "Today" }
        if Calendar.current.isDateInYesterday(d) { return "Yesterday" }
        return d.formatted(.dateTime.day().month(.abbreviated))
    }

    func day(_ d: Date) -> String { d.formatted(.dateTime.month(.abbreviated).day()) }

    func seen(_ d: Date?) -> String {
        guard let d else { return "never connected" }
        if Date().timeIntervalSince(d) < 120 { return "active now" }
        let f = RelativeDateTimeFormatter()
        f.unitsStyle = .short
        return "last seen \(f.localizedString(for: d, relativeTo: Date()))"
    }

    func confirmText(_ r: Removal) -> (symbol: String, title: String, detail: String, reason: String) {
        switch r {
        case .device(let a):
            // Which token a device paired with isn't proven (the core only notes which one a
            // connection named), so this never promises that the token goes too.
            return ("desktopcomputer", "Remove “\(a.label)”?",
                    "Blocks this device identity. Its tokens are not deleted. Delete any token it holds, or revoke everything, to stop it pairing with a new identity.",
                    "remove the agent \(a.label)")
        case .token(let t):
            return ("key.horizontal.fill", "Delete token “\(t.label)”?",
                    "Deletes only this token. Device identities are not removed.",
                    "delete the agent token \(t.label)")
        case .all:
            return ("exclamationmark.triangle.fill", "Revoke everything?",
                    "Every agent loses access and needs a new token to come back.",
                    "remove every agent and token")
        }
    }

    func confirm(_ r: Removal) -> some View {
        let t = confirmText(r)
        return VStack(alignment: .leading, spacing: 14) {
            subHeader("Agents", "Who can ask for secrets", back: .agents)
            Card {
                VStack(alignment: .leading, spacing: 10) {
                    HStack(alignment: .top, spacing: 10) {
                        Tile(symbol: t.symbol)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(t.title).font(.system(size: 13, weight: .semibold)).lineLimit(1)
                            Text(t.detail).font(.system(size: 11)).foregroundStyle(.white.opacity(0.55))
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    if let problem {
                        Text(problem).font(.system(size: 11)).foregroundStyle(.orange.opacity(0.9))
                    }
                    HStack(spacing: 8) {
                        Spacer()
                        Button("Cancel") { go(.agents) }.buttonStyle(Pill(.quiet))
                            .keyboardShortcut(.cancelAction)
                        Button { remove(r, reason: t.reason) } label: {
                            HStack(spacing: 6) {
                                Image(systemName: "touchid").symbolEffect(.pulse, isActive: removing)
                                Text(r == .all ? "Revoke" : "Remove")
                            }
                        }
                        .buttonStyle(Pill(.danger))
                        .disabled(removing)
                    }
                }
                .padding(12)
            }
        }
        // Touch ID starts by itself, like a request; Remove asks again after a cancel.
        .onAppear { remove(r, reason: t.reason) }
        .onDisappear { left(.confirm(r)) }
    }

    /// Removing access needs Touch ID, like releasing it.
    func remove(_ r: Removal, reason: String) {
        guard !removing, prompt == nil else { return }
        removing = true
        problem = nil
        let ctx = LAContext()
        prompt = ctx
        promptPage = .confirm(r)
        confirmManagement(ctx, reason) { ok, why in
            // A prompt cancelled by leaving the card answers late; ignore it.
            guard prompt === ctx else { return }
            prompt = nil
            promptPage = nil
            removing = false
            guard ok else {
                problem = why ?? "Touch ID was cancelled. Click Remove to try again."
                return
            }
            switch r {
            case .device(let a): core.removeDevice(a.id)
            case .token(let t): core.removeToken(t.id)
            case .all: core.revokeAll()
            }
            go(.agents)
        }
    }

    // MARK: rename

    /// Same field as a new token. Renaming takes Touch ID: the name is what tells you who is
    /// asking, in every request and prompt, so a program that can click must not be able to
    /// change it. A device's token gets the new name too, so it stays the same after the next pairing.
    func rename(_ a: Agent, device: Bool) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            subHeader(device ? "Rename device" : "Rename token", "Now: \(a.label)", back: .agents)
            nameField(button: "Save", busy: prompt != nil) { saveName(a, device: device) }
            problemLine
        }
        .onDisappear { left(.rename(a, device: device)) }
    }

    func saveName(_ a: Agent, device: Bool) {
        // Fixed now: what the prompt names is what gets saved, whatever is typed meanwhile.
        let n = Display.field(name, limit: 40)
        let what = device ? "agent" : "agent token"
        authorize(n.isEmpty ? "remove the name of the \(what) \(a.label)" : "rename the \(what) \(a.label) to \(n)",
                  retry: "Click Save to try again.") {
            core.rename(a, device: device, to: n)
            go(.agents)
        }
    }

    /// Why Touch ID didn't go through on this page, until the next try.
    @ViewBuilder var problemLine: some View {
        if let problem {
            Text(problem).font(.system(size: 11)).foregroundStyle(.orange.opacity(0.9))
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 4)
        }
    }

    func nameField(button: String, busy: Bool = false, action: @escaping () -> Void) -> some View {
        NotchInputRow(placeholder: "e.g. laptop-claude", text: $name, submit: action) {
            Button(button, action: action)
                .buttonStyle(Pill(.primary, height: 36))
                .disabled(busy)
        }

    }

    // MARK: new token

    var newToken: some View {
        VStack(alignment: .leading, spacing: 14) {
            subHeader("New agent token", "Give it a name you'll recognise in requests", back: .agents)
            nameField(button: creating ? "Creating…" : "Create", busy: creating || prompt != nil, action: create)
            problemLine
            if core.relayNote != nil {
                Label("Waiting for the Agent Access relay", systemImage: "antenna.radiowaves.left.and.right.slash")
                    .font(.system(size: 11)).foregroundStyle(.white.opacity(0.5))
            }
        }
        .onDisappear { left(.newToken) }
    }

    /// A token lets a device pair and ask for secrets: making one takes Touch ID, like removing one.
    func create() {
        guard !creating else { return }
        // Fixed now: the prompt names the token that will be made.
        let n = Display.field(name, limit: 40)
        authorize(n.isEmpty ? "make a new agent token" : "make the agent token \(n)",
                  retry: "Click Create to try again.") {
            createdName = n.isEmpty ? nil : n
            creating = true
            core.newToken(name: n)
        }
    }

    // MARK: token created

    var tokenCreated: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                ZStack {
                    Circle().fill(.green.opacity(0.18))
                    Image(systemName: "checkmark").font(.system(size: 14, weight: .bold)).foregroundStyle(.green)
                }
                .frame(width: 30, height: 30)
                VStack(alignment: .leading, spacing: 1) {
                    Text(createdName.map { "\($0) is ready" } ?? "Agent token ready")
                        .font(.system(size: 15, weight: .semibold)).lineLimit(1)
                    Text("Copy it once. It leaves the clipboard after a minute.")
                        .font(.system(size: 12)).foregroundStyle(.white.opacity(0.5))
                }
                Spacer(minLength: 0)
            }
            HStack(spacing: 8) {
                Text(String(repeating: "•", count: 28))
                    .font(.system(size: 12.5, design: .monospaced)).foregroundStyle(.white.opacity(0.75))
                    .padding(.horizontal, 12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .frame(height: 36)
                    .background(.white.opacity(0.08), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                    .accessibilityLabel("Token, hidden")
                Button(action: copyToken) {
                    HStack(spacing: 6) { Image(systemName: "doc.on.doc"); Text("Copy") }
                }
                .buttonStyle(Pill(.primary, height: 36))
            }
            Text("On the agent's machine:  AAC_TOKEN=… aac run --domain …")
                .font(.system(size: 11, design: .monospaced)).foregroundStyle(.white.opacity(0.45))
        }
    }

    func copyToken() {
        guard let token = core.token else { return }
        CopiedToken.copy(token)
        core.token = nil
        createdName = nil
        go(.agents)
    }
}

/// A token on the clipboard (#6): this Mac only (no Universal Clipboard), marked concealed so
/// clipboard managers don't keep it, and gone after a minute if it is still the last thing
/// copied. "Still the last thing copied" is the clipboard's change count: NodWarden never reads
/// the clipboard, so it can't remove something you copied since.
enum CopiedToken {
    static let lifetime: TimeInterval = 60
    /// The last token copy still due to be cleared, for quitting before its minute is up.
    private static var pending: (board: NSPasteboard, change: Int)?

    /// Writes the token and returns the change count that identifies this copy.
    @discardableResult
    static func write(_ token: String, to pb: NSPasteboard) -> Int {
        // Written straight after `prepareForNewContents`. A `declareTypes` in between would
        // start the contents over, and may drop the this-Mac-only option with them.
        pb.prepareForNewContents(with: .currentHostOnly)
        pb.setString(token, forType: .string)
        pb.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        return pb.changeCount
    }

    /// Clears the clipboard only if nothing was copied since `change`. True if it cleared.
    @discardableResult
    static func clear(_ pb: NSPasteboard, ifUnchangedSince change: Int) -> Bool {
        guard pb.changeCount == change else { return false }
        pb.clearContents()
        return true
    }

    static func copy(_ token: String, to pb: NSPasteboard = .general, lifetime: TimeInterval = CopiedToken.lifetime) {
        let change = write(token, to: pb)
        pending = (pb, change)
        DispatchQueue.main.asyncAfter(deadline: .now() + lifetime) {
            CopiedToken.clear(pb, ifUnchangedSince: change)
            if let p = CopiedToken.pending, p.change == change, p.board === pb { CopiedToken.pending = nil }
        }
    }

    /// On quit: the token doesn't outlive the app on the clipboard.
    static func clearPending() {
        if let p = pending { clear(p.board, ifUnchangedSince: p.change) }
        pending = nil
    }
}

// MARK: - Building blocks



/// The one destructive action at the end of a tab: centred red text (Revoke everything,
/// Clear history).
struct DangerLink: View {
    let title: String
    let help: String
    let action: () -> Void
    var body: some View {
        Button(title, action: action)
            .buttonStyle(.plain)
            .font(.system(size: 12, weight: .semibold))
            .foregroundStyle(Pill.dangerText)
            .frame(maxWidth: .infinity)
            .help(help)
    }
}

struct ResultBadge: View {
    let result: HistoryEntry.Result
    var count = 1
    var style: (String, Color) {
        switch result {
        case .allowed: return ("Allowed", Tint.ok)
        case .auto: return (count > 1 ? "Auto ×\(count)" : "Auto", Tint.ok)
        case .denied: return ("Denied", Tint.bad)
        case .expired: return ("Timed out", Tint.warn)
        case .cancelled: return ("Cancelled", .white.opacity(0.5))
        case .notFound: return ("No match", .white.opacity(0.5))
        case .locked: return (count > 1 ? "Locked ×\(count)" : "Locked", .white.opacity(0.5))
        case .offline: return (count > 1 ? "Offline ×\(count)" : "Offline", Tint.warn)
        }
    }
    var body: some View {
        let (t, c) = style
        StatusBadge(title: t, color: c)
    }
}

/// Drifting, twinkling specks; positions come from a fixed seed so they don't jump on redraw.
struct Ink: View {
    @Environment(\.accessibilityReduceMotion) private var still
    var body: some View {
        TimelineView(.animation(minimumInterval: 1 / 30, paused: still)) { ctx in
            let t = still ? 0 : ctx.date.timeIntervalSinceReferenceDate
            Canvas { g, size in
                let n = Int(size.width * size.height / 4)
                var seed: UInt64 = 0x9E3779B97F4A7C15
                func rnd() -> Double {
                    seed &+= 0x9E3779B97F4A7C15
                    var z = seed
                    z = (z ^ (z >> 30)) &* 0xBF58476D1CE4E5B9
                    z = (z ^ (z >> 27)) &* 0x94D049BB133111EB
                    return Double(z ^ (z >> 31)) / Double(UInt64.max)
                }
                for _ in 0..<n {
                    let x0 = rnd() * size.width, y0 = rnd() * size.height
                    let speed = 1.5 + rnd() * 3.5, angle = rnd() * .pi * 2, phase = rnd() * 6
                    let x = (x0 + cos(angle) * speed * t).truncatingRemainder(dividingBy: size.width)
                    let y = (y0 + sin(angle) * speed * t).truncatingRemainder(dividingBy: size.height)
                    let a = 0.3 + 0.5 * (0.5 + 0.5 * sin(t * 2 + phase))
                    let r = 0.25 + rnd() * 0.25
                    g.fill(Path(ellipseIn: CGRect(x: (x + size.width).truncatingRemainder(dividingBy: size.width) - r,
                                                  y: (y + size.height).truncatingRemainder(dividingBy: size.height) - r,
                                                  width: r * 2, height: r * 2)),
                           with: .color(.white.opacity(a)))
                }
            }
        }
    }
}


/// A state dot; it breathes while something is waiting on you.
struct StateDot: View {
    let color: Color
    var pulse = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    var body: some View {
        if pulse && !reduceMotion {
            Circle().fill(color).frame(width: 7, height: 7)
                .phaseAnimator([1.0, 0.3]) { c, o in c.opacity(o) } animation: { _ in .easeInOut(duration: 0.8) }
        } else {
            Circle().fill(color).frame(width: 7, height: 7)
        }
    }
}

/// A problem, worded for people: tinted icon, title, one line of what it means, and Retry when
/// trying again can help.
struct NoticeCard: View {
    let notice: Notice
    var busy = false
    var retry: (() -> Void)?
    var dismiss: () -> Void

    var tint: Color {
        switch notice.tone {
        case .info: return .white.opacity(0.75)
        case .warning: return Tint.warn
        case .error: return Tint.bad
        }
    }

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            ZStack {
                RoundedRectangle(cornerRadius: 8, style: .continuous).fill(tint.opacity(0.16))
                Image(systemName: notice.symbol).font(.system(size: 13, weight: .semibold)).foregroundStyle(tint)
            }
            .frame(width: 30, height: 30)
            VStack(alignment: .leading, spacing: 2) {
                Text(notice.title).font(.system(size: 13, weight: .semibold)).lineLimit(1)
                Text(notice.detail).font(.system(size: 11)).foregroundStyle(.white.opacity(0.55))
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 6)
            if let retry {
                Button(action: retry) {
                    if busy {
                        ProgressView().controlSize(.mini).tint(.white).frame(width: 34)
                    } else {
                        Text("Retry")
                    }
                }
                .buttonStyle(Pill(.quiet, height: 26))
                .disabled(busy)
            } else {
                XButton(label: "Dismiss", action: dismiss)
            }
        }
        .padding(10)
        .background(.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).stroke(tint.opacity(0.18), lineWidth: 1))
        .accessibilityElement(children: .combine)
    }
}

struct IconButton: View {
    let symbol: String
    let label: String
    let action: () -> Void
    @State private var hover = false
    var body: some View {
        Button(action: action) {
            Image(systemName: symbol)
                .font(.system(size: 13, weight: .semibold))
                .frame(width: 30, height: 30)
                .background(.white.opacity(hover ? 0.18 : 0.1), in: Circle())
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .onHover { h in withAnimation(.easeOut(duration: 0.12)) { hover = h } }
        .help(label)
        .accessibilityLabel(label)
    }
}

/// Small "sync now" arrow; turns while a sync runs.
struct SyncButton: View {
    let spinning: Bool
    let action: () -> Void
    @State private var hover = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    var body: some View {
        Button(action: action) {
            Image(systemName: "arrow.triangle.2.circlepath")
                .font(.system(size: 10, weight: .bold))
                .foregroundStyle(Tint.warn.opacity(hover ? 1 : 0.8))
                .rotationEffect(.degrees(spinning && !reduceMotion ? 360 : 0))
                .animation(spinning && !reduceMotion ? .linear(duration: 1).repeatForever(autoreverses: false) : .default,
                           value: spinning)
                .frame(width: 18, height: 18)
                .background(Tint.warn.opacity(hover ? 0.2 : 0.1), in: Circle())
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .disabled(spinning)
        .onHover { h in withAnimation(.easeOut(duration: 0.12)) { hover = h } }
        .help("Sync now")
        .accessibilityLabel("Sync now")
    }
}

struct EditButton: View {
    let label: String
    let action: () -> Void
    @State private var hover = false
    var body: some View {
        Button(action: action) {
            Image(systemName: "pencil").font(.system(size: 10, weight: .bold))
                .foregroundStyle(.white.opacity(hover ? 0.95 : 0.6))
                .frame(width: 22, height: 22)
                .background(.white.opacity(hover ? 0.16 : 0.08), in: Circle())
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .onHover { h in withAnimation(.easeOut(duration: 0.12)) { hover = h } }
        .help(label)
        .accessibilityLabel(label)
    }
}

struct XButton: View {
    let label: String
    let action: () -> Void
    @State private var hover = false
    var body: some View {
        Button(action: action) {
            Image(systemName: "xmark").font(.system(size: 10, weight: .bold))
                .foregroundStyle(.white.opacity(hover ? 0.95 : 0.6))
                .frame(width: 22, height: 22)
                .background(.white.opacity(hover ? 0.16 : 0.08), in: Circle())
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .onHover { h in withAnimation(.easeOut(duration: 0.12)) { hover = h } }
        .help(label)
        .accessibilityLabel(label)
    }
}



struct NotchInputRow<Action: View>: View {
    let placeholder: String
    @Binding var text: String
    let submit: () -> Void
    var fieldLabel: String?
    @ViewBuilder var action: Action
    @FocusState private var focused: Bool

    var body: some View {
        HStack(spacing: 8) {
            TextField(placeholder, text: $text)
                .textFieldStyle(.roundedBorder)
                .controlSize(.large)
                .foregroundStyle(.primary)
                .focused($focused)
                .accessibilityLabel(fieldLabel ?? placeholder)
                .onSubmit(submit)
                .task {
                    await Task.yield()
                    guard !Task.isCancelled, let panel = islandPanel() else { return }
                    panel.makeKey()
                    focused = true
                }
            action
        }
    }
}

struct AddLink: View {
    let title: String
    let action: () -> Void

    var body: some View {
        Button(action: action) { Label(title, systemImage: "plus").labelStyle(.titleAndIcon) }
            .buttonStyle(.plain).font(.system(size: 11.5, weight: .semibold))
            .foregroundStyle(.white.opacity(0.8))
    }
}



struct RowDivider: View {
    var body: some View { Rectangle().fill(.white.opacity(0.07)).frame(height: 1).padding(.leading, 50) }
}

struct Row<Trailing: View>: View {
    let symbol: String
    let title: String
    let sub: String
    var count = 1
    /// Mask the title (a host, item name or login) until clicked; its first letters stay.
    var hidden = false
    /// Mask every value on the sub line too (username, key, program, device, forwarding host),
    /// keeping only NodWarden's own words ("→", "forwarded from", "secret").
    var hiddenSub = false
    @ViewBuilder var trailing: Trailing
    @State private var revealed = false
    var body: some View {
        HStack(spacing: 10) {
            Tile(symbol: symbol)
            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 5) {
                    MaskedText(text: title, masked: hidden && !revealed)
                        .font(.system(size: 13, weight: .semibold))
                    if count > 1 {
                        Text("×\(count)").font(.system(size: 10, weight: .bold))
                            .padding(.horizontal, 5).padding(.vertical, 1)
                            .background(.white.opacity(0.14), in: Capsule())
                    }
                }
                subLine.font(.system(size: 11)).foregroundStyle(.white.opacity(0.5))
            }
            .contentShape(Rectangle())
            .onTapGesture {
                guard hidden || hiddenSub else { return }
                withAnimation(.easeOut(duration: 0.3)) { revealed.toggle() }
            }
            .help(hidden || hiddenSub ? (revealed ? "Click to hide" : "Click to show") : "")
            Spacer(minLength: 8)
            trailing
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .onDisappear { revealed = false }
        .accessibilityElement(children: .contain)
    }

    var subLine: some View {
        MaskedLine(line: sub, masked: hiddenSub && !revealed, hiddenHelp: "Click the row to show.")
    }
}

/// A second line ("user · host · → device"). Shown, it is one piece of text; masked, NodWarden's
/// own words stay and every value is ink. Either way it is cleaned first: one line, no control or
/// direction characters. A part this doesn't recognise is treated as a value and hidden.
struct MaskedLine: View {
    let line: String
    let masked: Bool
    var separator = " · "
    var hiddenHelp = "Click to show."

    var body: some View {
        if masked {
            let parts = Display.parts(line)
            HStack(spacing: 0) {
                ForEach(Array(parts.enumerated()), id: \.offset) { i, p in
                    if i > 0 { Text(separator) }
                    if !p.lead.isEmpty { Text(p.lead) }
                    if !p.value.isEmpty { MaskedText(text: p.value, masked: true) }
                }
            }
            .lineLimit(1)
            // One element for VoiceOver, saying what the ink shows and no more.
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("\(Display.spoken(line)). \(hiddenHelp)")
            .transition(.opacity)
        } else {
            Text(Display.line(line)).lineLimit(1).transition(.opacity)
        }
    }
}

/// Text with everything but a short hint drawn as "invisible ink": the first two letters and
/// the punctuation (@ . : - · space) stay, so you can tell rows apart; letters and digits after
/// that are not drawn at all, only drifting specks where they would be. So a screenshot or a
/// screen recording of the notch shows "ro••@20•.•.•.•" and never the host itself.
struct MaskedText: View {
    let text: String
    let masked: Bool
    static let keep = Display.keep

    /// The hint alone, for text that can't draw ink (the Touch ID prompt): "ro••@20•.•.•".
    static func hint(_ text: String) -> String { Display.hint(text) }

    /// What is drawn or hidden: the text on one line, without control or direction characters,
    /// whoever wrote it. Cleaned here too, so nothing reaches the screen around it.
    var shown: String { Display.line(text) }

    /// Runs of (text, hidden).
    var runs: [(String, Bool)] {
        var out: [(String, Bool)] = []
        for (i, c) in shown.enumerated() {
            let hide = Display.hides(i, c)
            if let last = out.last, last.1 == hide { out[out.count - 1].0.append(c) } else { out.append((String(c), hide)) }
        }
        return out
    }

    var body: some View {
        if !masked {
            Text(shown).lineLimit(1).truncationMode(.middle).transition(.opacity)
        } else {
            HStack(spacing: 0) {
                ForEach(Array(runs.enumerated()), id: \.offset) { _, r in
                    if r.1 {
                        // Same width as the real letters, so the row keeps its shape; nothing of
                        // them is drawn.
                        Text(r.0).hidden().overlay { Ink() }
                    } else {
                        Text(r.0)
                    }
                }
            }
            .lineLimit(1)
            .fixedSize()
            // As wide as its text, never wider than the space given: a long masked name is cut.
            .frame(minWidth: 0, alignment: .leading)
            .layoutPriority(-1)
            .clipped()
            // One element with the hint as its label: the letters under the ink are laid out
            // for their width only and must not be readable by VoiceOver or anything using it.
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("\(shown.prefix(MaskedText.keep)), hidden. Click to show.")
            .transition(.opacity)
        }
    }
}

/// Time left in an Allow window: the ring drains, minutes (then seconds) in the middle.
struct TimeRing: View {
    let until: Date
    let total: Double
    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { ctx in
            let left = max(0, until.timeIntervalSince(ctx.date))
            ZStack {
                Circle().stroke(.white.opacity(0.12), lineWidth: 2.5)
                Circle().trim(from: 0, to: left / total)
                    .stroke(Color.green.opacity(0.85), style: StrokeStyle(lineWidth: 2.5, lineCap: .round))
                    .rotationEffect(.degrees(-90))
                    .animation(.linear(duration: 1), value: left)
                Text(left >= 60 ? "\(Int((left / 60).rounded(.up)))m" : "\(Int(left))s")
                    .font(.system(size: 9.5, weight: .bold).monospacedDigit())
                    .foregroundStyle(.white.opacity(0.85))
            }
            .frame(width: 30, height: 30)
            .accessibilityLabel("\(Int((left / 60).rounded(.up))) minutes left")
        }
    }
}
