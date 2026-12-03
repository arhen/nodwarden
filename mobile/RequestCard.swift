import SwiftUI

struct RequestCard: View {
    let offer: ApprovalOffer
    let busy: Bool
    var masked = false
    var minutes: Int?
    let decide: (Bool, Int?) -> Void
    @State private var revealed = false
    @Environment(\.scenePhase) private var phase

    @State private var ready = false

    private func name(_ s: String) -> String {
        masked && !revealed ? ApprovalOffer.masked(s) : s
    }

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { tick in
            let valid = offer.deadline > tick.date
            Surface {
                HStack {
                    Label(offer.kind, systemImage: "key.horizontal.fill").font(.subheadline.bold()).foregroundStyle(Tint.brand)
                    Spacer()
                    if valid {
                        Text(timerInterval: tick.date...offer.deadline, countsDown: true).monospacedDigit()
                            .font(.footnote).fixedSize(horizontal: true, vertical: false)
                    } else { Text("Expired").font(.footnote) }
                }
                HStack {
                    Text(verbatim: name(offer.title)).font(.title2.bold())
                    if masked {
                        Button { revealed.toggle() } label: { Image(systemName: revealed ? "eye.slash" : "eye").frame(minWidth: 44, minHeight: 44) }
                            .accessibilityLabel(revealed ? "Hide names" : "Reveal names")
                    }
                }.privacySensitive()
                VStack(alignment: .leading, spacing: 6) {
                    Text(verbatim: name(offer.detail))
                    Text("Requested by " + name(offer.requester))
                    Text("On " + name(offer.mac))
                }.font(.callout).foregroundStyle(.secondary).privacySensitive()
                Divider()
                VStack(spacing: 8) {
                    Button { if ready { decide(false, nil) } } label: {
                        Label(busy ? "Confirming…" : "Allow once", systemImage: "checkmark.shield").frame(maxWidth: .infinity)
                    }.buttonStyle(Pill(.primary, height: 46))
                    if let minutes {
                        Button { if ready { decide(false, minutes) } } label: {
                            Text("Allow for \(ApprovalOffer.durationText(minutes))").frame(maxWidth: .infinity)
                        }.buttonStyle(Pill(.quiet, height: 46))
                    }
                    Button(role: .destructive) { decide(true, nil) } label: {
                        Text("Deny request").frame(maxWidth: .infinity, minHeight: 44).contentShape(Rectangle())
                    }
                }.disabled(!valid || busy || !ready)
            }
        }
        .task(id: phase == .active && !busy) {
            ready = false
            guard phase == .active, !busy else { return }
            do { try await Task.sleep(for: .seconds(1)) } catch { return }
            ready = true
        }
        .onChange(of: phase) { _, p in if p != .active { revealed = false } }
    }
}

#Preview("One-time request") {
    RequestCard(offer: ApprovalOffer(ticket: UUID(), mac: "Studio Mac", kind: "Secret access", title: "Staging API token",
                detail: "Staging service · by name", requester: "Demo agent", deadline: .now.addingTimeInterval(90)),
                busy: false) { _, _ in }
        .padding().preferredColorScheme(.dark)
}
