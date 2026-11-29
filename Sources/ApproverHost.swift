import CryptoKit
import Foundation

@MainActor final class MobilePeers: ObservableObject {
    static let shared = MobilePeers()
    static let limit = 4
    @Published private(set) var devices: [ApproverHost] = []
    @Published private(set) var draft = ApproverHost()
    private var nextNumber = 1

    func start(relay: URL, core: Core) throws {
        guard devices.count < Self.limit, draft.invitation == nil else { throw LinkError.unavailable }
        try draft.start(relay: relay, core: core)
    }

    func pair(_ host: ApproverHost, invitation: Invitation, code: String) -> Bool {
        guard host === draft, host.invitation == invitation, devices.count < Self.limit, host.confirm(code) else { return false }
        host.number = nextNumber
        nextNumber += 1
        devices.append(host)
        draft = ApproverHost()
        return true
    }

    static func validName(_ input: String) -> String? {
        let name = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, name.unicodeScalars.count <= 40, ApprovalOffer.display(name, limit: 40) == name else { return nil }
        return name
    }

    func rename(_ host: ApproverHost, to input: String) -> Bool {
        guard devices.contains(where: { $0 === host }), let name = Self.validName(input) else { return false }
        host.label = name
        return true
    }

    func disconnect(_ host: ApproverHost) {
        guard devices.contains(where: { $0 === host }) else { return }
        host.stop()
        devices.removeAll { $0 === host }
    }

    func stop() {
        draft.stop()
        for host in devices { host.stop() }
        devices.removeAll()
    }
}

/// Trust belongs to this running Mac app, not a user-writable preferences file.
@MainActor final class ApproverHost: ObservableObject {
    /// Why an invitation ended without pairing.
    enum Failure: Equatable { case expired, mismatch, contention }

    fileprivate(set) var number = 0
    @Published fileprivate(set) var label: String?
    private var submittedTickets: [UUID] = []
    @Published private(set) var invitation: Invitation?
    /// One device has answered and the owner must now type the code that device shows. The
    /// candidate's own code is never published, so there is nothing on this Mac to copy or agree to.
    @Published private(set) var awaitingCode = false
    @Published private(set) var paired = false
    @Published private(set) var reachable = false
    /// Set when an invitation ends on its own, until the next `start` or `stop`.
    @Published private(set) var failure: Failure?
    private var candidate: (device: Data, signing: Data, code: String)?
    private var ticket: (request: CredRequest, offer: ApprovalOffer, bytes: Data)?
    private var listener: Task<Void, Never>?
    private var lastSequence: UInt64 = 0
    private let hostName = Host.current().localizedName ?? "Mac"
    private var validUntil = Date.distantPast

    func start(relay: URL, core: Core) throws {
        stop()
        let key = Curve25519.KeyAgreement.PrivateKey()
        // The relay credential is random and unrelated to `key`, which never leaves this process.
        let secret = RoomSecret()
        let invite = try Invitation(relay: relay, host: key.publicKey.rawRepresentation, roomID: secret.room)
        validUntil = Date().addingTimeInterval(120)
        invitation = invite
        listener = Task {
            var failures = 0, unreadable = 0
            while !Task.isCancelled {
                if !paired && Date() >= validUntil { end(.expired); return }
                do {
                    let (data, http) = try await RelayHTTP.exchange(invite.room.appendingPathComponent("next"), bearer: secret.bearer)
                    try Task.checkCancellation()
                    if !reachable { reachable = true }
                    failures = 0
                    guard !data.isEmpty, let id = http.value(forHTTPHeaderField: "X-Exchange"),
                          id.utf8.count == 32, id.allSatisfy(\.isHexDigit) else {
                        try await Task.sleep(for: .milliseconds(250))
                        continue
                    }
                    guard let cipher = try? LinkCipher(key, peer: Data(data.prefix(32)), isHost: true),
                          let call = try? cipher.readCall(data) else {
                        // Not from a holder of this invitation, or damaged. Hand the room back
                        // at once rather than block it until the caller times out, then slow down.
                        unreadable = min(unreadable + 1, 4)
                        _ = try? await RelayHTTP.exchange(invite.room.appendingPathComponent(id), bearer: secret.bearer, method: "DELETE")
                        try? await Task.sleep(for: .milliseconds(125 << unreadable))
                        continue
                    }
                    if paired && candidate?.device != cipher.device || call.sequence == 0 || (candidate?.device == cipher.device && call.sequence <= lastSequence) {
                        _ = try? await RelayHTTP.exchange(invite.room.appendingPathComponent(id), bearer: secret.bearer, method: "DELETE")
                        continue
                    }
                    unreadable = 0
                    let reply = answer(call, cipher: cipher, core: core)
                    if candidate?.device == cipher.device { lastSequence = call.sequence }
                    let body = try cipher.reply(reply)
                    if failure == .contention {
                        // end() cancelled this listener; deliver its final refusal outside that task.
                        Task { _ = try? await RelayHTTP.exchange(invite.room.appendingPathComponent(id), body: body, bearer: secret.bearer) }
                        return
                    }
                    _ = try await RelayHTTP.exchange(invite.room.appendingPathComponent(id), body: body, bearer: secret.bearer)
                } catch LinkError.exchangeGone {
                    continue
                } catch {
                    if Task.isCancelled { return }
                    reachable = false
                    failures = min(failures + 1, 4)
                    try? await Task.sleep(for: .seconds(1 << failures))
                }
            }
        }
    }

    /// Call after local Touch ID, with the code the owner read from the device and typed here.
    /// An incomplete entry is not an attempt. A complete code that does not belong to the
    /// device that answered ends the invitation: there is one attempt and no second candidate.
    @discardableResult func confirm(_ entered: String, now: Date = .now) -> Bool {
        guard !paired, invitation != nil else { return false }
        guard now < validUntil else { end(.expired); return false }
        guard let candidate, let code = LinkCipher.canonicalCode(entered) else { return false }
        guard code == candidate.code else { end(.mismatch); return false }
        paired = true
        awaitingCode = false
        return true
    }

    func stop() {
        listener?.cancel()
        listener = nil
        invitation = nil
        lastSequence = 0
        candidate = nil
        awaitingCode = false
        ticket = nil
        submittedTickets.removeAll()
        paired = false
        reachable = false
        failure = nil
    }

    private func end(_ reason: Failure) {
        stop()
        failure = reason
    }

    func answer(_ call: DeviceCall, cipher: LinkCipher, core: Core, now: Date = .now) -> HostReply {
        let known = candidate?.device == cipher.device && candidate?.signing == call.signingKey
        let authenticated = paired && known
        func reply(_ status: HostReply.Status, _ bytes: Data? = nil) -> HostReply {
            let receipts = authenticated ? call.awaitingReceipts?.prefix(32).filter { submittedTickets.contains($0) && core.approvedMobileTickets.contains($0) } : nil
            return HostReply(nonce: call.nonce, status: status, offer: bytes, approvedTickets: receipts)
        }
        let key = try? P256.Signing.PublicKey(x963Representation: call.signingKey)
        if !paired {
            guard invitation != nil, now < validUntil else { return reply(.refused) }
            if candidate == nil {
                guard key != nil else { return reply(.refused) }
                candidate = (cipher.device, call.signingKey, cipher.comparison(call.signingKey))
                awaitingCode = true
                return reply(.pairing)
            }
            // Arriving first earns nothing. A second device means the invitation was seen by
            // someone else: neither is paired and the owner starts again with a new code.
            guard known else { end(.contention); return reply(.refused) }
            return reply(.pairing)
        }
        guard known, let key else { return reply(.refused) }
        guard core.state == .unlocked else { ticket = nil; return reply(.locked) }
        guard let r = core.queue.first, r.arrived.addingTimeInterval(r.timeout) > now else {
            let hadOffer = ticket != nil
            ticket = nil
            return reply(call.ticket == nil && !hadOffer ? .idle : .handled)
        }
        guard core.submitted != r else {
            ticket = nil
            return reply(.handled)
        }
        let eligible = Settings.shared.offerWindows && (r.ssh?.canRemember ?? true) && r.ssh?.via == nil
        if let id = call.ticket {
            // A decision can arrive late; the relay or the network may have held it. It counts
            // only while its offer is still the live one and before the deadline, checked here
            // at the moment of use, and the ticket is spent on first use.
            guard let t = ticket, t.request == r, id == t.offer.ticket, t.offer.deadline > now else { return reply(.handled) }
            if let minutes = call.minutes {
                guard !call.deny, eligible, t.offer.allowsWindow == true, ApprovalOffer.durations.contains(minutes) else { return reply(.refused) }
            }
            if !call.deny {
                guard let raw = call.signature, let sig = try? P256.Signing.ECDSASignature(derRepresentation: raw),
                      key.isValidSignature(sig, for: ApprovalOffer.signingBytes(t.bytes, minutes: call.minutes)) else { return reply(.refused) }
            }
            ticket = nil
            guard core.decide(r, call.deny ? "deny" : call.minutes == nil ? "approve" : "approve_for",
                              minutes: call.minutes, mobile: id) else { return reply(.handled) }
            if !call.deny {
                submittedTickets.append(id)
                if submittedTickets.count > Core.historyLimit { submittedTickets.removeFirst() }
            }
            // Acknowledges submission only. The Rust core still owns cancellation, expiry and release.
            return reply(.sent)
        }
        if ticket?.request != r || (ticket?.offer.deadline ?? .distantPast) <= now {
            // Requester-supplied text is cleaned and bounded before the signed bytes are fixed.
            let offer = ApprovalOffer(ticket: UUID(), mac: ApprovalOffer.display(hostName, limit: 64),
                                      kind: ApprovalOffer.display(r.ssh?.purpose ?? "Secret access", limit: 40),
                                      title: ApprovalOffer.display(r.title, limit: 120),
                                      detail: ApprovalOffer.display(r.detail, limit: 200),
                                      requester: ApprovalOffer.display(r.ssh?.via.map { "a program on \($0)" } ?? r.device, limit: 64),
                                      deadline: min(r.arrived.addingTimeInterval(r.timeout), now.addingTimeInterval(ApprovalOffer.maxLifetime)),
                                      allowsWindow: eligible)
            guard let bytes = try? JSONEncoder().encode(offer), bytes.count < 8_000 else { return reply(.refused) }
            ticket = (r, offer, bytes)
        }
        return reply(.review, ticket?.bytes)
    }
}
