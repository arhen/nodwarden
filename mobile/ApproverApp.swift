import SwiftUI
import VisionKit

@main struct NodWardenMobileApp: App {
    @StateObject private var inbox = Inbox()
    var body: some Scene {
        WindowGroup { ApproverView(inbox: inbox).preferredColorScheme(.dark) }
    }
}

struct ApproverView: View {
    @ObservedObject var inbox: Inbox
    @Environment(\.scenePhase) private var phase
    @Environment(\.dynamicTypeSize) private var typeSize
    @Environment(\.horizontalSizeClass) private var contentSizeClass
    @Environment(\.isSceneCaptured) private var captured
    @State private var scanning = false
    @State private var suppressNextAutomatic = false
    @State private var invitation: Invitation?
    @State private var removing = false
    private enum Page: String, CaseIterable { case requests = "Requests", history = "History", settings = "Settings" }
    @State private var page = Page.requests
    @State private var revealed: UUID?
    @AppStorage("autoBiometrics") private var autoBiometrics = true
    @AppStorage("autoTouchIDWhenMasked") private var autoWhenMasked = false
    @AppStorage("offerWindows") private var offerWindows = true
    @AppStorage("windowMinutes") private var windowMinutes = 10
    @AppStorage("maskHistory") private var maskHistory = true
    @AppStorage("maskRequests") private var maskRequests = false
    @AppStorage("keepHistory") private var keepHistory = true

    private var autoTicket: UUID? {
        guard page == .requests, phase == .active, !captured, !scanning, invitation == nil, !removing, autoBiometrics, (!maskRequests || autoWhenMasked), !inbox.busy, inbox.canDecide else { return nil }
        return inbox.offer?.ticket
    }

    private func decide(_ display: ApprovalOffer, _ deny: Bool, _ duration: Int?, automatic: Bool = false) {
        guard phase == .active, !captured, page == .requests, duration == nil || offerWindows else { return }
        inbox.decide(displayed: display, deny: deny, minutes: duration, masked: maskRequests, remember: keepHistory, automatic: automatic, allowMaskedAutomatic: autoWhenMasked)
    }

    var body: some View {
        TabView(selection: $page) {
            workspace(.requests).tabItem { Label("Requests", systemImage: "tray") }.tag(Page.requests)
            workspace(.history).tabItem { Label("History", systemImage: "clock") }.tag(Page.history)
            workspace(.settings).tabItem { Label("Settings", systemImage: "gearshape") }.tag(Page.settings)
        }
        .environment(\.horizontalSizeClass, .compact)
        .tint(.white)
        .accessibilityHidden(captured || phase != .active)
        .allowsHitTesting(!captured && phase == .active)
        .overlay {
            if captured || phase != .active {
                Color.black.ignoresSafeArea().overlay {
                    if captured { Text("Screen sharing paused approvals").foregroundStyle(.secondary) }
                }
            }
        }
        .onChange(of: captured) { _, recording in
            suppressNextAutomatic = true
            revealed = nil; scanning = false; invitation = nil
            inbox.setInteractive(!recording && phase == .active)
            inbox.foreground(!recording && phase == .active, allowAutomatic: false)
        }
        .onChange(of: phase, initial: true) { _, p in
            inbox.setInteractive(!captured && p == .active)
            if p == .active && !captured {
                inbox.foreground(true, allowAutomatic: !suppressNextAutomatic)
                suppressNextAutomatic = false
            }
            if p != .active { revealed = nil }
            if p == .background { inbox.foreground(false); invitation = nil; scanning = false; page = .requests }
        }
        .task(id: autoTicket) {
            guard let ticket = autoTicket, let shown = inbox.offer, shown.ticket == ticket else { return }
            try? await Task.sleep(for: .seconds(2))
            guard !Task.isCancelled, autoTicket == ticket else { return }
            decide(shown, false, nil, automatic: true)
        }
        .onChange(of: page) { _, next in revealed = nil; inbox.setViewingRequests(next == .requests) }
        .onChange(of: keepHistory, initial: true) { _, enabled in if !enabled { inbox.clearHistory() } }
        .confirmationDialog("Forget this Mac on this device?", isPresented: $removing) {
            Button("Forget Mac", role: .destructive) { inbox.forget() }
        } message: {
            Text("Deletes this device’s key. To end trust on the Mac immediately, choose Disconnect beside this device in the Mac’s Mobile tab.")
        }
        .sheet(isPresented: $scanning) {
            NavigationStack {
                Scanner { code in
                    scanning = false
                    if !captured, phase == .active { invitation = try? Invitation(qr: code) }
                } failed: {
                    scanning = false; inbox.message = "Camera unavailable. Allow camera access in Settings and try again."
                }
                .navigationTitle("Scan the Mac’s code").navigationBarTitleDisplayMode(.inline)
                .toolbar { Button("Cancel") { scanning = false } }
            }
        }
    }

    private func workspace(_ section: Page) -> some View {
        GeometryReader { geo in
            let wide = geo.size.width > 730 && !typeSize.isAccessibilitySize
            let inset: CGFloat = wide ? 44 : 20
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 12) {
                    Image("Mark").resizable().scaledToFit().foregroundStyle(.white).frame(width: 38, height: 38).accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 2) {
                        Wordmark(size: 23)
                        Text(connectionLabel).font(.subheadline).foregroundStyle(.secondary)
                    }
                    Spacer()
                    if inbox.device != nil || inbox.keyUnavailable {
                        Menu {
                            Button("Check now", systemImage: "arrow.clockwise") { inbox.refresh() }
                            Button("Forget this Mac", systemImage: "trash", role: .destructive) { removing = true }
                        } label: { Image(systemName: "ellipsis.circle").font(.title2).frame(width: 44, height: 44) }
                        .accessibilityLabel("Connection options")
                    }
                }
                .padding(.horizontal, inset).padding(.top, wide ? 32 : 12).padding(.bottom, 16)
                Divider()
                ScrollView {
                    let layout = wide ? AnyLayout(HStackLayout(alignment: .top, spacing: 40)) : AnyLayout(VStackLayout(alignment: .leading, spacing: 16))
                    layout {
                        VStack(alignment: .leading, spacing: 5) {
                            Text(section.rawValue).font(.largeTitle.bold()).accessibilityAddTraits(.isHeader)
                            if section == .history { Text("Approved on this device").font(.subheadline).foregroundStyle(.secondary) }
                            if section == .settings { Text("This device only").font(.subheadline).foregroundStyle(.secondary) }
                        }.frame(maxWidth: wide ? 205 : .infinity, alignment: .leading)
                        VStack(alignment: .leading, spacing: 14) {
                            switch section {
                            case .requests:
                                if let offer = inbox.offer {
                                    RequestCard(offer: offer, busy: inbox.busy, masked: maskRequests,
                                                minutes: offerWindows && offer.permits(windowMinutes) ? windowMinutes : nil) {
                                        decide(offer, $0, $1)
                                    }.id(offer.ticket).disabled(!inbox.canDecide)
                                } else { companionCard }
                                if let message = inbox.message { Text(message).font(.callout).foregroundStyle(.secondary) }
                            case .history: historyView
                            case .settings: settingsView
                            }
                        }.frame(maxWidth: .infinity, alignment: .leading)
                    }.padding(.horizontal, inset).padding(.vertical, wide ? 32 : 24)
                }
            }.frame(maxWidth: 1100).frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Color.black.ignoresSafeArea())
        }
        .environment(\.horizontalSizeClass, contentSizeClass)
    }

    private var connectionLabel: String {
        if inbox.keyUnavailable { return "Pairing unavailable" }
        if inbox.device == nil { return "No Mac paired" }
        if inbox.offline { return "Mac unreachable" }
        switch inbox.status {
        case .pairing: return "Pairing"
        case .locked: return "Vault locked"
        case .refused: return "Not paired"
        case nil: return "Connecting…"
        default: return "Paired · listening"
        }
    }

    private var historyView: some View {
        Surface {
            if !keepHistory { Text("History is off").foregroundStyle(.secondary) }
            else if inbox.history.isEmpty { Text("No approvals yet").foregroundStyle(.secondary) }
            else {
                LazyVStack(alignment: .leading, spacing: 16) {
                    ForEach(inbox.history) { row in
                        HStack(spacing: 12) {
                            Image(systemName: "checkmark.circle").foregroundStyle(Tint.ok).accessibilityHidden(true)
                            VStack(alignment: .leading, spacing: 4) {
                                Text(verbatim: maskHistory && revealed != row.id ? ApprovalOffer.masked(row.title) : row.title)
                                    .font(.headline).privacySensitive()
                                Text(row.kind + " · " + (row.minutes.map(ApprovalOffer.durationText) ?? "Once"))
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            VStack(alignment: .trailing, spacing: 4) {
                                StatusBadge(title: "Allowed", color: Tint.ok)
                                Text(row.at, format: .dateTime.month().day().hour().minute()).font(.caption2).foregroundStyle(.secondary)
                            }
                            if maskHistory {
                                Button { revealed = revealed == row.id ? nil : row.id } label: { Image(systemName: revealed == row.id ? "eye.slash" : "eye").frame(minWidth: 44, minHeight: 44) }
                                    .accessibilityLabel(revealed == row.id ? "Hide name" : "Reveal name")
                            }
                        }
                        Divider()
                    }
                }
                Button(role: .destructive) { inbox.clearHistory() } label: {
                    Text("Clear history").frame(maxWidth: .infinity, minHeight: 44).contentShape(Rectangle())
                }.tint(.red)
            }
        }
    }

    private var settingsView: some View {
        VStack(alignment: .leading, spacing: 16) {
            Surface {
                Text("Approval").font(.headline).accessibilityAddTraits(.isHeader)
                Toggle("Start biometrics automatically", isOn: $autoBiometrics)
                if autoBiometrics && maskRequests {
                    Toggle("Start Touch ID with names hidden", isOn: $autoWhenMasked)
                }
                Toggle("Offer timed approvals", isOn: $offerWindows)
                if offerWindows {
                    LabeledContent("Allow duration") {
                        Picker("Allow duration", selection: $windowMinutes) {
                            ForEach(ApprovalOffer.durations, id: \.self) { Text(ApprovalOffer.durationText($0)).tag($0) }
                        }.labelsHidden().tint(.white).frame(minHeight: 44)
                    }
                }
                Text("Touch ID can start for Allow once while Requests is open. With names hidden, the prompt won’t identify the item or requester. Cancel if you want to review first. Face ID and timed approvals still need a tap.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            Surface {
                Text("Privacy").font(.headline).accessibilityAddTraits(.isHeader)
                Toggle("Hide names in requests", isOn: $maskRequests)
                Toggle("Hide names in history", isOn: $maskHistory)
                Toggle("Keep history in memory", isOn: $keepHistory)
                Text("Turning this off clears this device’s history.").font(.footnote).foregroundStyle(.secondary)
            }
        }.tint(Tint.ok)
    }

    var companionCard: some View {
        let content: (String, String, String) = {
            if inbox.keyUnavailable { return ("lock", "Pairing unavailable", "Retry after unlocking, or forget the old pairing in Connection options.") }
            if invitation != nil { return ("network", "Connect to this relay?", "Compare this address with the one you entered on your Mac.") }
            if inbox.device == nil { return ("ipad.and.iphone", "Pair your Mac", "In the Mac notch, choose Mobile → Add device, then scan the code here.") }
            if inbox.offline && inbox.status != .pairing { return ("wifi.slash", "Mac unreachable", "Keep your Mac awake and check the private relay. Check the Mac’s paired devices before pairing again.") }
            switch inbox.status {
            case .pairing: return ("number", "Confirm on your Mac", "Enter all five groups in the Mac notch, then confirm there with Touch ID.")
            case .review: return ("exclamationmark.shield", "Review on your Mac", "This request is expired or its details can’t be displayed safely.")
            case .locked: return ("lock.fill", "Mac vault locked", "Unlock NodWarden on your Mac.")
            case .refused: return ("hand.raised", "Pairing not accepted", "Forget this Mac and pair again with a fresh code.")
            case nil: return ("arrow.triangle.2.circlepath", "Checking the Mac…", "")
            default: return ("tray", "No pending requests", "")
            }
        }()
        return Surface {
            HStack(alignment: .top, spacing: 12) {
                Tile(symbol: content.0).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 4) {
                    Text(content.1).font(.headline).accessibilityAddTraits(.isHeader)
                    if !content.2.isEmpty {
                        Text(content.2).font(.subheadline).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            if inbox.keyUnavailable {
                Button("Retry") { inbox.retryIdentity() }.buttonStyle(Pill(.primary, height: 46))
            } else if let invitation {
                Text(verbatim: invitation.relay.absoluteString).font(.callout.monospaced()).fixedSize(horizontal: false, vertical: true)
                HStack {
                    Button("Cancel") { self.invitation = nil }.buttonStyle(Pill(.quiet, height: 46))
                    Button("Connect") {
                        guard phase == .active, !captured else { return }
                        self.invitation = nil
                        inbox.pair(invitation)
                    }.buttonStyle(Pill(.primary, height: 46))
                }
            } else if inbox.device == nil {
                Button {
                    if DataScannerViewController.isSupported { scanning = true }
                    else { inbox.message = "Pairing needs a physical device with a supported camera and biometrics." }
                } label: { Label("Scan pairing code", systemImage: "qrcode.viewfinder").frame(maxWidth: .infinity) }
                .buttonStyle(Pill(.primary, height: 46))
            } else if inbox.status == .pairing, let d = inbox.device, let cipher = try? d.cipher {
                Text(cipher.comparison(d.signingPublic)).speechSpellsOutCharacters().font(.headline.monospaced()).frame(maxWidth: .infinity).privacySensitive()
            }
        }
    }
}
