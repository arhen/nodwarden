import CoreImage.CIFilterBuiltins
import LocalAuthentication
import SwiftUI

/// `compare` carries the text in the code field: sample text in snapshots, and always empty
/// when live. The Mac never fills it in from the device that answered.
enum MobileStep {
    case devices, relay, scan(Invitation, large: Bool = false), compare(String), paired
}

struct ApproverPane: View {
    @ObservedObject var core: Core
    var preview: MobileStep?
    @ObservedObject private var host = ApproverHost.shared
    @State private var adding = false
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
        if host.paired { return .paired }
        if let invite = host.invitation { return host.awaitingCode ? .compare("") : .scan(invite, large: largeQR) }
        return adding ? .relay : .devices
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            switch step {
            case .devices:
                SectionLabel(text: "Paired device") {
                    AddLink(title: "Add device") {
                        choices = nil; relay = ""; editingRelay = false; error = nil; adding = true
                    }
                }
                Card {
                    Row(symbol: "ipad.and.iphone", title: "No device paired",
                        sub: "Approve requests from an iPhone or iPad") { EmptyView() }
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
                            heading("antenna.radiowaves.left.and.right", choices?.isEmpty == true ? "Last paired relay" : "Relay found", relay)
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
            case .paired:
                SectionLabel(text: "Paired device") { EmptyView() }
                Card {
                    Row(symbol: "ipad.and.iphone", title: "iPhone or iPad", sub: host.reachable ? "Paired · listening" : "Paired · reconnecting") { EmptyView() }
                }
                Text("Paired until NodWarden quits.").padding(.horizontal, 4)
                DangerLink(title: "Disconnect device", help: "Stop accepting decisions from this device", action: cancel)
            }
        }
        .font(.system(size: 11)).foregroundStyle(.white.opacity(0.65))
        .allowsHitTesting(preview == nil)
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
        .onChange(of: host.paired) { _, paired in if paired { adding = false; error = nil } }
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
        authenticate("pair the device whose code you typed") {
            if host.confirm(code), let url = host.invitation?.relay { lastRelay = url.absoluteString }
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
            do { try host.start(relay: url, core: core) } catch { self.error = "Cannot start pairing." }
        }
    }

    private func cancel() {
        prompt?.invalidate(); prompt = nil
        adding = false; error = nil; entered = ""
        host.stop()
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
