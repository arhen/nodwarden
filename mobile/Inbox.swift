import Foundation
import LocalAuthentication
import SwiftUI

struct MobileApproval: Identifiable {
    let id: UUID
    let kind, title: String
    let minutes: Int?
    let at: Date
}

struct MobilePrompt {
    private(set) var lastAttempt: UUID?
    var firstPoll = true
    private var automaticTicket: UUID?

    private var idleSince: ContinuousClock.Instant?

    mutating func observed(_ ticket: UUID?, idle: Bool = false, now: ContinuousClock.Instant = .now) {
        if let ticket {
            if firstPoll || idleSince.map({ lastAttempt == nil || now - $0 >= .seconds(2) }) == true {
                automaticTicket = ticket
            } else if ticket != automaticTicket {
                automaticTicket = nil
            }
            idleSince = nil
        } else {
            automaticTicket = nil
            idleSince = idle ? (idleSince ?? now) : nil
        }
        firstPoll = false
    }

    mutating func begin(displayed: ApprovalOffer, current: ApprovalOffer?, automatic: Bool, touchID: Bool, masked: Bool = false, allowMaskedAutomatic: Bool = false) -> Bool {
        guard displayed == current, displayed.deadline > .now else { return false }
        if automatic {
            guard touchID, (!masked || allowMaskedAutomatic), automaticTicket == displayed.ticket, lastAttempt != displayed.ticket else { return false }
        }
        automaticTicket = nil
        lastAttempt = displayed.ticket
        return true
    }
}

@MainActor final class Inbox: ObservableObject {
    @Published private(set) var history: [MobileApproval] = []
    private var unconfirmed: [MobileApproval] = []
    private var prompt = MobilePrompt()
    private var historyEpoch = UUID()

    func clearHistory() {
        historyEpoch = UUID()
        history.removeAll()
        unconfirmed.removeAll()
    }
    @Published private(set) var device: DeviceIdentity?
    @Published private(set) var keyUnavailable = false
    @Published private(set) var status: HostReply.Status?
    @Published private(set) var offer: ApprovalOffer?
    @Published private(set) var offline = false
    @Published private(set) var busy = false
    @Published var message: String?
    @Published private var bytes: Data?
    var canDecide: Bool { bytes != nil && !offline }
    private var viewingRequests = true

    var pollInterval: Duration {
        if offline { return .seconds(3) }
        return .seconds(viewingRequests || status == .pairing ? 1 : 5)
    }

    func setViewingRequests(_ value: Bool) {
        guard viewingRequests != value else { return }
        viewingRequests = value
        interrupt()
        if value {
            bytes = nil
            refresh()
        }
    }
    private var worker: Task<Void, Never>?
    private var biometric: LAContext?
    private var promptMonitor: Task<Void, Never>?
    private var generation = UUID()
    private var active = false
    private var interactive = false
    private var sequence: UInt64 = 0
    private var hostSession: UUID?

    func interrupt() { prompt.observed(nil) }

    func setInteractive(_ value: Bool) {
        interactive = value
        if !value { interrupt() }
    }

    private func loadIdentity() {
        guard device == nil else { return }
        do {
            device = try DeviceIdentity.load()
            keyUnavailable = false
            message = nil
        } catch {
            keyUnavailable = true
            message = "Unlock this device and retry. If the pairing is outdated, forget it and scan a new code."
        }
    }
    func pair(_ invitation: Invitation) {
        do {
            guard active, device == nil, !keyUnavailable else { throw LinkError.invalid }
            interrupt()
            let identity = try DeviceIdentity(invitation)
            try identity.save()
            device = identity
            status = nil
            message = nil
            refresh()
        } catch { message = "Cannot pair. Use a current NodWarden QR code on a device with a passcode and biometrics enrolled." }
    }
    func forget() {
        do {
            try DeviceIdentity.remove()
            stop()
            device = nil
            keyUnavailable = false
            clearHistory()
            message = nil
        } catch { message = "Could not remove the pairing from Keychain." }
    }
    func foreground(_ value: Bool, allowAutomatic: Bool = true) {
        if value && !active {
            prompt.firstPoll = allowAutomatic
            loadIdentity()
        }
        active = value
        if value { if worker == nil { refresh() } } else { stop() }
    }
    func retryIdentity() {
        guard active else { return }
        loadIdentity()
        refresh()
    }
    private func stop() {
        prompt.observed(nil)
        generation = UUID()
        worker?.cancel()
        worker = nil
        promptMonitor?.cancel()
        promptMonitor = nil
        biometric?.invalidate()
        biometric = nil
        busy = false
        bytes = nil
        offer = nil
        status = nil
        offline = false
    }
    static let noLongerPending = "That request is no longer pending. It may have been handled elsewhere or expired."

    static func stillPending(_ reply: HostReply, bytes: Data, deadline: Date, now: Date = .now) -> Bool {
        reply.status == .review && reply.offer == bytes && deadline > now
    }

    func receivePoll(_ r: HostReply, now: Date = .now) throws {
        if let ids = r.approvedTickets, !ids.isEmpty {
            let confirmed = unconfirmed.filter { ids.contains($0.id) }
            if !confirmed.isEmpty {
                history = Array((confirmed + history).sorted { $0.at > $1.at }.prefix(200))
                unconfirmed.removeAll { ids.contains($0.id) }
            }
        }
        let next = try r.offer.map { try JSONDecoder().decode(ApprovalOffer.self, from: $0) }
        let valid = r.status == .review && next?.safeToDisplay == true && (next?.deadline ?? .distantPast) > now
        let live = valid ? next : nil
        let payload = valid ? r.offer : nil
        let previous = offer
        if bytes != payload { bytes = payload }
        if offer != live { offer = live }
        if interactive && viewingRequests { prompt.observed(live?.ticket, idle: r.status == .idle) }
        else { interrupt() }
        if let previous, live == nil, (r.status == .idle || r.status == .handled), previous.deadline > now {
            message = Self.noLongerPending
        } else if let live, live != previous, live.ticket != prompt.lastAttempt, message != nil {
            message = nil
        }
        if status != r.status { status = r.status }
        if offline { offline = false }
    }

    func refresh() {
        guard active, let device, !busy else { return }
        worker?.cancel()
        let g = UUID()
        generation = g
        worker = Task {
            var failures = 0
            while !Task.isCancelled {
                do {
                    let before = unconfirmed.count
                    unconfirmed.removeAll { Date.now.timeIntervalSince($0.at) > 180 }
                    if before != unconfirmed.count { message = "Mac didn’t confirm an approval. Check the result on your Mac." }
                    let poll = DeviceCall(nonce: UUID(), signingKey: device.signingPublic, awaitingReceipts: unconfirmed.isEmpty ? nil : unconfirmed.map(\.id))
                    let r = try await exchange(poll, device)
                    guard g == generation else { return }
                    try receivePoll(r)
                    failures = 0
                } catch {
                    guard g == generation else { return }
                    prompt.observed(nil)
                    failures += 1
                    if !offline { offline = true }
                    if bytes != nil { bytes = nil }
                    if failures >= 3 && offer != nil { offer = nil }
                }
                try? await Task.sleep(for: pollInterval)
            }
        }
    }
    func decide(displayed: ApprovalOffer, deny: Bool, minutes: Int? = nil, masked: Bool, remember: Bool, automatic: Bool = false, allowMaskedAutomatic: Bool = false) {
        guard active, interactive, viewingRequests, !busy, !offline, let bytes, let offer, offer.deadline > Date.now, let device else { return }
        if automatic {
            guard !deny, minutes == nil else { return }
        }
        if let minutes {
            guard !deny, offer.permits(minutes) else { return }
        }
        let ctx = LAContext()
        let touch = automatic && ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) && ctx.biometryType == .touchID
        guard prompt.begin(displayed: displayed, current: offer, automatic: automatic, touchID: touch, masked: masked, allowMaskedAutomatic: allowMaskedAutomatic) else { return }
        let epoch = historyEpoch
        message = nil
        worker?.cancel()
        let g = UUID()
        generation = g
        busy = true
        biometric = ctx
        worker = Task {
            guard generation == g, active, !Task.isCancelled else { return }
            var submitting = false
            var interrupted: String?
            let monitor: Task<Void, Never>? = deny ? nil : Task {
                do {
                    while !Task.isCancelled {
                        try await Task.sleep(for: .seconds(1))
                        guard generation == g, active else { return }
                        let r = try await exchange(DeviceCall(nonce: UUID(), signingKey: device.signingPublic), device)
                        try Task.checkCancellation()
                        guard generation == g else { return }
                        guard Self.stillPending(r, bytes: bytes, deadline: offer.deadline) else {
                            interrupted = Self.noLongerPending
                            ctx.invalidate()
                            return
                        }
                    }
                } catch {
                    guard !Task.isCancelled, generation == g else { return }
                    interrupted = "Couldn’t check the request. No decision sent."
                    ctx.invalidate()
                }
            }
            promptMonitor = monitor
            defer {
                monitor?.cancel()
                if generation == g {
                    promptMonitor = nil
                    busy = false
                    ctx.invalidate()
                    biometric = nil
                    self.bytes = nil
                    if submitting || interrupted != nil || offer.deadline <= .now { self.offer = nil; status = nil }
                    if let interrupted { message = interrupted }
                    refresh()
                }
            }
            do {
                let sig = deny ? nil : try await device.sign(bytes, minutes: minutes, masked: masked, context: ctx)
                try Task.checkCancellation()
                // The system sheet can finish just before the scene becomes active again.
                let resumeUntil = ContinuousClock.now.advanced(by: .seconds(5))
                while !interactive && generation == g && active && offer.deadline > .now && ContinuousClock.now < resumeUntil {
                    try await Task.sleep(for: .milliseconds(50))
                }
                guard generation == g else { return }
                guard active, interactive, viewingRequests, offer.deadline > Date.now else {
                    message = "No decision sent. Open the request again if it is still waiting."
                    return
                }
                monitor?.cancel()
                await monitor?.value
                guard generation == g, interrupted == nil, active, interactive, viewingRequests, offer.deadline > .now,
                      !Task.isCancelled else { return }
                submitting = true
                if !deny && remember && epoch == historyEpoch {
                    unconfirmed.removeAll { $0.id == offer.ticket }
                    unconfirmed.insert(MobileApproval(id: offer.ticket, kind: offer.kind, title: offer.title, minutes: minutes, at: .now), at: 0)
                    unconfirmed = Array(unconfirmed.prefix(32))
                }
                let r = try await exchange(DeviceCall(nonce: UUID(), signingKey: device.signingPublic, ticket: offer.ticket, signature: sig, deny: deny, minutes: minutes), device)
                guard generation == g else { return }
                if r.status != .sent {
                    unconfirmed.removeAll { $0.id == offer.ticket }
                    message = Self.noLongerPending
                }
            } catch {
                guard generation == g else { return }
                let cancelled = (error as? LAError).map { [.userCancel, .appCancel, .systemCancel].contains($0.code) } ?? false
                message = submitting ? "Couldn’t confirm delivery. Check the result on your Mac." :
                    offer.deadline <= .now ? "Request expired." : cancelled ? nil : "Biometrics unavailable. Check enrollment or pair again."
            }
        }
    }

    private func exchange(_ call: DeviceCall, _ identity: DeviceIdentity) async throws -> HostReply {
        let cipher = try identity.cipher
        sequence = max(sequence + 1, UInt64(max(0, Date().timeIntervalSince1970) * 1_000_000))
        var call = call
        call.sequence = sequence
        call.supportsResume = true
        call.hostSession = hostSession
        let url = identity.invitation.room.appendingPathComponent("call")
        let body = try cipher.call(call)
        let data: Data
        do { (data, _) = try await RelayHTTP.exchange(url, body: body) }
        catch LinkError.occupied {
            try await Task.sleep(for: .milliseconds(250))
            try Task.checkCancellation()
            guard active, call.ticket == nil || (interactive && viewingRequests) else { throw CancellationError() }
            (data, _) = try await RelayHTTP.exchange(url, body: body)
        }
        let reply = try cipher.readReply(data, nonce: call.nonce)
        try Task.checkCancellation()
        hostSession = reply.hostSession
        return reply
    }
}
