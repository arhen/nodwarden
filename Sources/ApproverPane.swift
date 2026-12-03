import CoreImage.CIFilterBuiltins
import LocalAuthentication
import SwiftUI

/// `compare` carries the text in the code field: sample text in snapshots, and always empty
/// when live. The Mac never fills it in from the device that answered.
enum MobileStep {
    case devices, setup, relay, scan(Invitation, large: Bool = false), compare(String), paired
}

struct ApproverPane: View {
    @ObservedObject var core: Core
    var preview: MobileStep?
    @ObservedObject private var peers = MobilePeers.shared

    var body: some View {
        MobileDeviceList(core: core, preview: preview, peers: peers, host: peers.draft)
    }
}

private struct MobileDeviceList: View {
    @ObservedObject var core: Core
    var preview: MobileStep?
    @ObservedObject var peers: MobilePeers
    @ObservedObject var host: ApproverHost
    @State private var editing: ApproverHost?
    @State private var savedDevice: Int?
    @State private var name = ""
    @State private var adding = false
    @State private var setup = false
    @State private var configuring = false
    @State private var verified: URL?
    @State private var needsLoginApproval = false
    @State private var largeQR = false
    @State private var relay = ""
    @State private var choices: [URL]?
    @State private var editingRelay = false
    @AppStorage("lastPairedRelay") private var lastRelay = ""
    /// What the owner typed from the device's screen. Only ever written by the keyboard.
    @State private var entered = ""
    @State private var error: String?
    @State private var prompt: LAContext?

    private var step: MobileStep {
        if let preview { return preview }
        if let invite = host.invitation { return host.awaitingCode ? .compare("") : .scan(invite, large: largeQR) }
        if setup { return .setup }
        if adding { return .relay }
        return peers.devices.isEmpty ? .devices : .paired
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            switch step {
            case .devices, .paired:
                SectionLabel(text: peers.devices.isEmpty ? "Paired devices" : "Paired devices · \(peers.devices.count)/\(MobilePeers.limit)") {
                    if peers.devices.count < MobilePeers.limit {
                        AddLink(title: "Add device") {
                            editing = nil; choices = nil; relay = ""; verified = nil; editingRelay = false; error = nil; adding = true
                        }.disabled(prompt != nil || editing != nil || (peers.store != nil && !peers.loaded))
                    }
                }
                if peers.devices.isEmpty {
                    Card {
                        Row(symbol: "ipad.and.iphone", title: peers.storageError != nil && !peers.loaded ? "Devices unavailable" : "No device paired",
                            sub: peers.store == nil ? "Session only · pair again after restarting" : "Remembered on this Mac after restarting") { EmptyView() }
                    }
                } else {
                    Card {
                        VStack(spacing: 0) {
                            ForEach(peers.devices, id: \.number) { device in
                                if device !== peers.devices.first { RowDivider() }
                                if editing === device {
                                    renameEditor(device)
                                } else {
                                    MobilePeerRow(device: device, justRenamed: savedDevice == device.number, rename: {
                                        savedDevice = nil
                                        name = Settings.shared.maskLists ? "" : device.label ?? ""
                                        editing = device; error = nil
                                    }, disconnect: {
                                        authenticate("disconnect mobile device \(device.number)") {
                                            peers.disconnect(device)
                                        }
                                    }).disabled(editing != nil)
                                }
                            }
                        }.disabled(prompt != nil)
                    }
                    .id(core.promptEpoch)
                    Text(peers.store == nil ? "Session only · this build cannot save pairings." : "Remembered on this Mac until disconnected.").padding(.horizontal, 4)
                }
                if let issue = peers.storageError {
                    Text(issue).foregroundStyle(.orange)
                    if !peers.loaded { Button("Retry loading devices") { peers.restore(core: core) } }
                }
                Button("Set up private relay on this Mac…", action: showSetup)
                    .buttonStyle(.plain).disabled(prompt != nil || editing != nil)
                if verified != nil { Text("Private relay verified.").foregroundStyle(.secondary) }
                if let error { Text(error).foregroundStyle(.orange) }
            case .setup:
                SectionLabel(text: "Private relay") { EmptyView() }
                Card {
                    VStack(alignment: .leading, spacing: 10) {
                        heading("network", "Set up private relay on this Mac",
                                "Start the relay at login and use private Tailscale HTTPS. Both devices must use the same tailnet. This does not pair a device or enable public access.")
                        if let error { Text(error).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true) }
                        if needsLoginApproval {
                            Button("Open Login Items", action: LoginItem.openSystemSettings)
                        }
                        HStack {
                            Button("Cancel", action: cancel).buttonStyle(Pill(.quiet))
                            Spacer()
                            if configuring { ProgressView().controlSize(.small).accessibilityLabel("Checking private relay") }
                            else {
                                AllowButton(waiting: prompt != nil, filled: false, label: "Set up relay", height: 36) {
                                    authenticate("set up a private mobile relay that starts at login") { configuring = true }
                                }.disabled(prompt != nil)
                            }
                        }
                    }.padding(12)
                }
                .task(id: configuring) {
                    guard configuring, preview == nil else { return }
                    do {
                        let origin = try await RelaySetup.configure()
                        try Task.checkCancellation()
                        verified = origin; choices = [origin]; relay = origin.absoluteString
                        editingRelay = false; adding = peers.devices.count < MobilePeers.limit
                        setup = false; configuring = false
                    } catch {
                        guard !Task.isCancelled else { return }
                        needsLoginApproval = (error as? RelaySetup.Issue) == .approval
                        self.error = (error as? RelaySetup.Issue)?.localizedDescription ?? "Relay setup didn’t finish. Check Login Items and Tailscale, then retry."
                        configuring = false
                    }
                }
            case .relay:
                SectionLabel(text: "Add a device") {
                    Button("Cancel", action: cancel).buttonStyle(.plain)
                }
                Card {
                    VStack(alignment: .leading, spacing: 10) {
                        if editingRelay || preview != nil {
                            heading("antenna.radiowaves.left.and.right", "Relay address", "Use your NodWarden relay, not your vault address.")
                            NotchInputRow(placeholder: "https://relay.example.org", text: $relay, submit: start, fieldLabel: "Relay address") {
                                qrButton
                            }
                        } else if !relay.isEmpty {
                            heading("antenna.radiowaves.left.and.right", verified?.absoluteString == relay ? "Private relay verified" : choices?.isEmpty == true ? "Last paired relay" : "Relay found", relay)
                            HStack {
                                Button("Change") {
                                    error = nil
                                    if (choices?.count ?? 0) > 1 { relay = "" } else { editingRelay = true }
                                }
                                Spacer()
                                qrButton
                            }
                        } else {
                            heading("antenna.radiowaves.left.and.right", choices == nil ? "Looking for a relay…" : "Choose your relay",
                                    choices == nil ? "Checking private Tailscale Serve routes on this Mac." : "More than one private route points to the local relay.")
                            ForEach(choices ?? [], id: \.self) { url in
                                Button(url.absoluteString) { relay = url.absoluteString }
                            }
                            Button("Enter relay address manually") { editingRelay = true }
                        }
                        if choices?.isEmpty == true {
                            Button("Set up private relay on this Mac…", action: showSetup)
                        }
                        if let error { Text(error).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true) }
                    }.padding(12).disabled(prompt != nil)
                }
                .task {
                    guard preview == nil, choices == nil, !editingRelay else { return }
                    let routes = await RelayDiscovery.detect()
                    guard !Task.isCancelled, !editingRelay else { return }
                    choices = routes
                    if routes.count == 1 { relay = routes[0].absoluteString }
                    else if routes.isEmpty {
                        if let saved = URL(string: lastRelay), Invitation.valid(saved) { relay = saved.absoluteString }
                        else { editingRelay = true }
                    }
                }
            case .scan(let invite, let large):
                SectionLabel(text: "Add a device") {
                    Button("Cancel", action: cancel).buttonStyle(.plain)
                }
                Card {
                    let layout = large ? AnyLayout(VStackLayout(spacing: 8)) : AnyLayout(HStackLayout(spacing: 16))
                    layout {
                        if let image = Self.qr(invite.qr) {
                            let side: CGFloat = large ? 304 : 136
                            Button { largeQR.toggle() } label: {
                                Image(nsImage: image).interpolation(.none).resizable().frame(width: side, height: side)
                                    .padding(large ? 22 : 12).background(.white, in: RoundedRectangle(cornerRadius: 8))
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel(large ? "Shrink pairing QR code" : "Enlarge pairing QR code")
                            .help(large ? "Click to shrink" : "Click to enlarge")
                        }
                        VStack(alignment: large ? .center : .leading, spacing: 8) {
                            if !large {
                                Text("Scan on your device").font(.system(size: 13, weight: .semibold))
                                Text("Open NodWarden and tap Scan pairing code. This invitation lasts two minutes.")
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            Text(large ? "Click the code to shrink." : "Click the code to enlarge.")
                            if !host.reachable && preview == nil { Text("Connecting to relay…").foregroundStyle(.orange) }
                        }
                    }.padding(12).frame(maxWidth: .infinity)
                }
            case .compare(let sample):
                SectionLabel(text: "Confirm device") { EmptyView() }
                Card {
                    VStack(alignment: .leading, spacing: 12) {
                        heading("ipad.and.iphone", "Enter the device’s code",
                                "Type all five groups shown on your iPhone or iPad. This Mac does not show the code. A wrong code ends this invitation.")
                        NotchInputRow(placeholder: "•• •• •• •• ••", text: preview == nil ? $entered : .constant(sample),
                                      submit: pair, fieldLabel: "Code shown on the device") { EmptyView() }
                            .font(.system(size: 15, weight: .semibold, design: .monospaced))
                            .disabled(prompt != nil)
                        actions("Pair", ready: preview != nil || LinkCipher.canonicalCode(entered) != nil, action: pair)
                    }.padding(12)
                }
            }
        }
        .font(.system(size: 11)).foregroundStyle(.white.opacity(0.65))
        .allowsHitTesting(preview == nil)
        .task(id: savedDevice) {
            guard savedDevice != nil else { return }
            do { try await Task.sleep(for: .seconds(5)) } catch { return }
            savedDevice = nil
        }
        .onChange(of: host.invitation) { old, new in
            largeQR = false
            entered = ""
            guard old != nil, new == nil else { return }
            // The invitation is gone: a Touch ID prompt still open for it must not act.
            prompt?.invalidate(); prompt = nil
            if adding, let why = host.failure { error = Self.explain(why) }
        }
        .onChange(of: core.promptEpoch) { _, _ in
            prompt?.invalidate(); prompt = nil
            if !host.paired { cancel() }
        }
        .onChange(of: entered) { _, typed in if typed.count > 32 { entered = String(typed.prefix(32)) } }
        .onDisappear {
            prompt?.invalidate(); prompt = nil
            if !host.paired && preview == nil { host.stop() }
        }
    }

    private var qrButton: some View {
        AllowButton(waiting: prompt != nil, filled: false, label: "Show pairing QR", height: 36, action: start)
    }

    private func heading(_ symbol: String, _ title: String, _ detail: String) -> some View {
        HStack(alignment: .center, spacing: 10) {
            Tile(symbol: symbol)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.system(size: 13, weight: .semibold)).foregroundStyle(.white)
                Text(detail).fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func actions(_ title: String, ready: Bool = true, action: @escaping () -> Void) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            if let error { Text(error).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true) }
            HStack(spacing: 8) {
                Spacer()
                Button("Cancel", action: cancel).buttonStyle(Pill(.quiet))
                AllowButton(waiting: prompt != nil, filled: false, label: title, action: action).disabled(!ready)
            }
        }
    }

    /// Typed code first, then Touch ID on this Mac; the host compares only after both.
    private func pair() {
        guard let code = LinkCipher.canonicalCode(entered) else {
            error = "Enter all five groups shown on the device."; return
        }
        guard let invite = host.invitation else { return }
        authenticate("pair the device whose code you typed") {
            if peers.pair(host, invitation: invite, code: code) {
                lastRelay = invite.relay.absoluteString
                adding = false; entered = ""; error = nil
            } else if let issue = peers.storageError { error = issue; adding = false }
        }
    }

    private func endRename() {
        islandPanel()?.endFieldEditing()
        editing = nil; name = ""; error = nil
    }

    private func renameEditor(_ device: ApproverHost) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Rename device \(device.number)").font(.system(size: 13, weight: .semibold)).foregroundStyle(.white)
                Spacer()
                Button("Cancel", action: endRename).buttonStyle(.plain)
            }
            NotchInputRow(placeholder: "Device name", text: $name, submit: saveName, fieldLabel: "Name for device \(device.number)") {
                Button("Save", action: saveName).buttonStyle(Pill(.primary, height: 32))
                    .disabled(MobilePeers.validName(name) == nil)
            }
        }
        .padding(10)
        .onExitCommand { if prompt == nil { endRename() } }
    }

    private func saveName() {
        guard let editing, let proposed = MobilePeers.validName(name) else { return }
        authenticate("rename mobile device \(editing.number)") {
            if peers.rename(editing, to: proposed) {
                savedDevice = editing.number
                endRename()
            } else { error = peers.storageError ?? "Device is no longer paired." }
        }
    }

    private static func explain(_ failure: ApproverHost.Failure) -> String {
        switch failure {
        case .expired:
            return "Invitation expired. Show a new QR code to try again."
        case .mismatch:
            return "That code does not belong to the device that answered. Nothing was paired. Forget this Mac on your device, then show a new QR code."
        case .contention:
            return "More than one device answered this invitation. Nothing was paired. Forget this Mac on your device, then show a new QR code where only you can see it."
        }
    }

    private func start() {
        guard let url = URL(string: relay.trimmingCharacters(in: .whitespacesAndNewlines)), Invitation.valid(url) else {
            error = "Enter an HTTPS address without a path or credentials."; return
        }
        authenticate("show a pairing code for a mobile device") {
            do { try peers.start(relay: url, core: core) } catch { self.error = "Cannot start pairing." }
        }
    }

    private func showSetup() {
        error = nil; verified = nil; needsLoginApproval = false; setup = true
    }

    private func cancel() {
        prompt?.invalidate(); prompt = nil
        setup = false; configuring = false; verified = nil; needsLoginApproval = false
        adding = false; error = nil; entered = ""; editing = nil; name = ""
        if !host.paired { host.stop() }
    }

    private func authenticate(_ reason: String, then action: @escaping () -> Void) {
        guard prompt == nil, preview == nil else { return }
        error = nil
        let ctx = LAContext()
        let epoch = core.promptEpoch
        prompt = ctx
        confirmManagement(ctx, reason) { ok, why in
            guard prompt === ctx else { return }
            prompt = nil
            guard epoch == core.promptEpoch else { return }
            if ok { action() } else { error = why ?? "Touch ID cancelled." }
        }
    }

    private static func qr(_ value: String) -> NSImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(value.utf8)
        guard let image = filter.outputImage,
              let cg = CIContext().createCGImage(image, from: image.extent) else { return nil }
        return NSImage(cgImage: cg, size: NSSize(width: cg.width, height: cg.height))
    }
}

private struct MobilePeerRow: View {
    @ObservedObject var device: ApproverHost
    let justRenamed: Bool
    let rename, disconnect: () -> Void
    @ObservedObject private var settings = Settings.shared
    @State private var revealed = false

    var body: some View {
        let fallback = "Device \(device.number)"
        let hide = settings.maskLists && device.label != nil && !revealed
        let status = device.reachable ? "Relay connected" : "Reconnecting to relay"
        let detail = hide ? status + " · Name hidden" : device.label == nil ? status : "\(fallback) · \(status)"
        Row(symbol: "ipad.and.iphone", title: hide ? fallback : device.label ?? fallback,
            sub: justRenamed ? (hide ? "Name saved · Use ⋯ to show it" : "Name saved") : detail) {
            Menu {
                if settings.maskLists && device.label != nil {
                    Button(revealed ? "Hide name" : "Show name") { revealed.toggle() }
                    Divider()
                }
                Button("Rename…", action: rename)
                Divider()
                Button("Disconnect…", role: .destructive, action: disconnect)
            } label: {
                Image(systemName: "ellipsis.circle").font(.system(size: 16)).frame(width: 28, height: 28)
            }
            .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
            .help("Actions for device \(device.number)").accessibilityLabel("Actions for device \(device.number)")
        }
        .onChange(of: settings.maskLists) { _, _ in revealed = false }
        .onDisappear { revealed = false }
    }
}
