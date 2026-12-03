import AppKit
import Combine
import CryptoKit
import Foundation
@testable import NodWardenMac

@main enum ApproverCheck {
    @MainActor static func main() throws {
        try MacPrivacyCheck.run()
        try checkMultipleApprovers()
        try checkRestoredPeer()
        checkPaste()
        let serve = #"""
        {"TCP":{"443":{"HTTPS":true},"8443":{"HTTPS":true},"8080":{"HTTP":true}},
         "Web":{"mac.example:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:8736"}}},
                "http.example:8080":{"Handlers":{"/":{"Proxy":"http://localhost:8736"}}},
                "other.example:443":{"Handlers":{"/":{"Proxy":"http://localhost:8222"}}},
                "nested.example:443":{"Handlers":{"/":{"Proxy":"http://localhost:8736"},"/v2":{"Proxy":"http://localhost:8222"}}}},
         "AllowFunnel":{"public.example:8443":true},
         "Foreground":{"local":{"TCP":{"8443":{"HTTPS":true}},
             "Web":{"mac.example:8443":{"Handlers":{"/":{"Proxy":"http://localhost:8736/"}}},
                    "public.example:8443":{"Handlers":{"/":{"Proxy":"http://localhost:8736"}}}}}}}
        """#
        precondition(RelayDiscovery.origins(Data(serve.utf8)).map(\.absoluteString) == ["https://mac.example", "https://mac.example:8443"])
        precondition(RelayDiscovery.origins(Data("not JSON".utf8)).isEmpty)
        try checkRelaySetup()
        var prompt = MobilePrompt()
        let a = ApprovalOffer(ticket: UUID(), mac: "Mac", kind: "login", title: "Example", detail: "Read", requester: "Test", deadline: .now.addingTimeInterval(60))
        let b = ApprovalOffer(ticket: UUID(), mac: "Mac", kind: "login", title: "Next", detail: "Read", requester: "Test", deadline: a.deadline)
        let inbox = Inbox()
        let idle = HostReply(nonce: UUID(), status: .idle)
        try inbox.receivePoll(idle)
        var updates = 0
        let observation = inbox.objectWillChange.sink { updates += 1 }
        try inbox.receivePoll(idle)
        precondition(updates == 0 && inbox.pollInterval == .seconds(1))
        inbox.setViewingRequests(false)
        precondition(inbox.pollInterval == .seconds(5))
        let review = HostReply(nonce: UUID(), status: .review, offer: try JSONEncoder().encode(a))
        try inbox.receivePoll(review)
        updates = 0
        try inbox.receivePoll(review)
        precondition(updates == 0 && inbox.offer == a)
        inbox.setViewingRequests(true)
        precondition(!inbox.canDecide && inbox.offer == a && inbox.pollInterval == .seconds(1))
        try inbox.receivePoll(review)
        precondition(inbox.canDecide)
        try inbox.receivePoll(review, now: a.deadline)
        precondition(!inbox.canDecide && inbox.offer == nil)
        observation.cancel()
        var hidden = MobilePrompt()
        hidden.observed(nil, idle: true); hidden.observed(a.ticket)
        precondition(!hidden.begin(displayed: a, current: a, automatic: true, touchID: true, masked: true))
        precondition(!hidden.begin(displayed: a, current: a, automatic: true, touchID: false, masked: true, allowMaskedAutomatic: true))
        precondition(!hidden.begin(displayed: a, current: b, automatic: true, touchID: true, masked: true, allowMaskedAutomatic: true))
        precondition(hidden.begin(displayed: a, current: a, automatic: true, touchID: true, masked: true, allowMaskedAutomatic: true))
        precondition(!hidden.begin(displayed: a, current: a, automatic: true, touchID: true, masked: true, allowMaskedAutomatic: true))
        precondition(a.biometricReason(minutes: nil, masked: true) == "Allow this request this time only? Request details are hidden.")
        precondition(a.biometricReason(minutes: 1440, masked: true) == "Allow this request for 1 day without asking again? Request details are hidden.")
        precondition(a.biometricReason(minutes: 5, masked: true) == "Allow this request for 5 minutes without asking again? Request details are hidden.")
        precondition(a.safeToDisplay)
        let unsafeOffer = ApprovalOffer(ticket: a.ticket, mac: a.mac, kind: a.kind, title: "X\u{202e}Y", detail: a.detail, requester: a.requester, deadline: a.deadline)
        precondition(!unsafeOffer.safeToDisplay)
        prompt.observed(a.ticket)
        precondition(!prompt.begin(displayed: a, current: b, automatic: false, touchID: true))
        precondition(!prompt.begin(displayed: a, current: a, automatic: true, touchID: false))
        precondition(prompt.begin(displayed: a, current: a, automatic: true, touchID: true))
        prompt.firstPoll = true; prompt.observed(a.ticket)
        precondition(!prompt.begin(displayed: a, current: a, automatic: true, touchID: true))
        precondition(prompt.begin(displayed: a, current: a, automatic: false, touchID: false))
        let t = ContinuousClock.now
        prompt.observed(b.ticket)
        precondition(!prompt.begin(displayed: b, current: b, automatic: true, touchID: true), "a queue advance must not arm")
        prompt.observed(nil, idle: true, now: t)
        prompt.observed(b.ticket, now: t + .milliseconds(500))
        precondition(!prompt.begin(displayed: b, current: b, automatic: true, touchID: true), "no immediate re-arm after a decision")
        prompt.observed(nil, idle: true, now: t)
        prompt.observed(nil, idle: true, now: t + .seconds(1))
        prompt.observed(b.ticket, now: t + .seconds(3))
        precondition(prompt.begin(displayed: b, current: b, automatic: true, touchID: true), "new request while already open and idle")
        prompt.observed(nil, idle: true, now: t); prompt.observed(b.ticket, now: t + .seconds(3))
        precondition(!prompt.begin(displayed: b, current: b, automatic: true, touchID: true), "cancelled ticket stays manual")
        prompt.observed(nil, idle: true); prompt.observed(nil); prompt.observed(a.ticket)
        precondition(!prompt.begin(displayed: a, current: a, automatic: true, touchID: true), "offline, inactive or hidden is not idle")
        var fresh = MobilePrompt()
        fresh.observed(nil, idle: true); fresh.observed(a.ticket)
        precondition(!fresh.begin(displayed: a, current: a, automatic: true, touchID: false))
        precondition(fresh.begin(displayed: a, current: a, automatic: true, touchID: true), "first poll can be empty")
        let core = Core(), host = ApproverHost()
        let relay = URL(string: "https://example.invalid")!
        try host.start(relay: relay, core: core)
        defer { host.stop() }

        // Wire v2: the invitation names a room; only the host holds what opens it.
        let invite = try Invitation(qr: host.invitation!.qr)
        precondition(invite == host.invitation && invite.qr.hasPrefix("nodwarden:pair:2:"))
        precondition(!Invitation.valid(URL(string: "http://example.org")!))
        precondition(invite.host.count == 32 && invite.roomID.count == 32 && invite.roomID != Invitation.unservable)
        precondition(invite.room.path.hasPrefix("/v2/") && invite.room.lastPathComponent.count == 64)
        let mac = Curve25519.KeyAgreement.PrivateKey(), pad = Curve25519.KeyAgreement.PrivateKey()
        let secret = RoomSecret(), anotherSecret = RoomSecret()
        precondition(secret.bearer.count == 32 && secret.bearer != anotherSecret.bearer && secret.room != anotherSecret.room)
        precondition(secret.room == Data(SHA256.hash(data: secret.bearer)) && secret.room != secret.bearer)
        let issued = try Invitation(relay: relay, host: mac.publicKey.rawRepresentation, roomID: secret.room)
        let payload = Data(base64Encoded: String(issued.qr.dropFirst(Invitation.scheme.count)))!
        let fields = try JSONSerialization.jsonObject(with: payload) as! [String: Any]
        precondition(Set(fields.keys) == ["host", "relay", "room", "v"] && fields["v"] as? Int == 2)
        precondition(fields["room"] as? String == secret.room.base64EncodedString())
        precondition(fields["host"] as? String == mac.publicKey.rawRepresentation.base64EncodedString())
        let withheld = [secret.bearer.base64EncodedString(), mac.rawRepresentation.base64EncodedString()]
        precondition(fields.values.allSatisfy { !withheld.contains($0 as? String ?? "") }, "no relay secret or private key in an invitation")
        precondition(payload.range(of: secret.bearer) == nil && payload.range(of: mac.rawRepresentation) == nil)

        // Old or altered invitations fail closed, including a stored v1 pairing.
        func qr(_ object: [String: Any], scheme: String = Invitation.scheme) throws -> String {
            try scheme + JSONSerialization.data(withJSONObject: object).base64EncodedString()
        }
        let v1: [String: Any] = ["relay": "https://example.invalid", "host": mac.publicKey.rawRepresentation.base64EncodedString()]
        precondition((try? Invitation(qr: try qr(v1, scheme: "nodwarden:pair:1:"))) == nil, "v1 code")
        precondition((try? Invitation(qr: try qr(v1))) == nil, "v1 payload under the v2 prefix")
        precondition((try? Invitation(qr: try qr(fields, scheme: "nodwarden:pair:1:"))) == nil, "v2 payload under the v1 prefix")
        precondition((try? JSONDecoder().decode(Invitation.self, from: JSONSerialization.data(withJSONObject: v1))) == nil, "stored v1 pairing")
        precondition((try? Invitation(qr: try qr(fields))) == issued)
        for (key, value) in [("v", 1 as Any), ("v", 3 as Any), ("room", Data(count: 31).base64EncodedString() as Any),
                             ("host", Data(count: 33).base64EncodedString() as Any), ("relay", "http://example.invalid" as Any),
                             ("relay", "https://example.invalid/path" as Any)] {
            var altered = fields
            altered[key] = value
            precondition((try? Invitation(qr: try qr(altered))) == nil, "accepted an invitation with a bad \(key)")
        }
        precondition((try? Invitation(relay: relay, host: mac.publicKey.rawRepresentation, roomID: Data(count: 16))) == nil)
        let fixture = try Invitation(relay: relay, host: Data(repeating: 0, count: 32))
        precondition(fixture.roomID == Invitation.unservable, "the two-argument form is for snapshots and opens no room")

        let signer = P256.Signing.PrivateKey()
        let device = try LinkCipher(pad, peer: mac.publicKey.rawRepresentation, isHost: false)
        let server = try LinkCipher(mac, peer: pad.publicKey.rawRepresentation, isHost: true)
        let poll = DeviceCall(nonce: UUID(), signingKey: signer.publicKey.x963Representation)
        let sent = try device.call(poll)
        let opened = try server.readCall(sent)
        precondition(opened.nonce == poll.nonce)
        var corrupted = sent; corrupted[corrupted.count-1] ^= 1
        precondition((try? server.readCall(corrupted)) == nil)
        let reply = try server.reply(.init(nonce: poll.nonce, status: .idle))
        let padded = try server.reply(.init(nonce: poll.nonce, status: .review, offer: Data(repeating: 42, count: 512)))
        precondition(reply.count == padded.count)
        precondition((try? device.readReply(reply, nonce: UUID())) == nil)
        precondition((try? device.readReply(reply, nonce: poll.nonce))?.status == .idle)
        precondition((try? server.readCall(pad.publicKey.rawRepresentation + reply)) == nil, "a reply is not a call")
        let once = ApprovalOffer.signingBytes(Data([1])), timed = ApprovalOffer.signingBytes(Data([1]), minutes: 5)
        precondition(String(decoding: once, as: UTF8.self).hasPrefix("NodWarden/v2/approve-once") && once != timed)
        precondition(String(decoding: timed, as: UTF8.self).hasPrefix("NodWarden/v2/approve-for/5"))

        // The comparison code exists on the device; the Mac only accepts it typed.
        let code = device.comparison(poll.signingKey)
        precondition(code == server.comparison(poll.signingKey) && code.split(separator: " ").count == 5 && code.count == 14)
        precondition(LinkCipher.canonicalCode(code) == code)
        precondition(LinkCipher.canonicalCode("  " + code.lowercased().replacingOccurrences(of: " ", with: "") + "\n") == code)
        precondition(LinkCipher.canonicalCode(code.replacingOccurrences(of: " ", with: "-")) == code)
        for partial in ["", "wrong", String(code.dropLast(3)), code + " 00", "GG GG GG GG GG", "１２ ３４ ５６ ７８ ９０"] {
            precondition(LinkCipher.canonicalCode(partial) == nil, "accepted \(partial)")
        }
        let wrongCode = (code.first == "0" ? "1" : "0") + String(code.dropFirst())
        precondition(LinkCipher.canonicalCode(wrongCode) == wrongCode && wrongCode != code)
        let rivalPad = Curve25519.KeyAgreement.PrivateKey(), rivalSigner = P256.Signing.PrivateKey()
        let rivalServer = try LinkCipher(mac, peer: rivalPad.publicKey.rawRepresentation, isHost: true)
        let rivalPoll = DeviceCall(nonce: UUID(), signingKey: rivalSigner.publicKey.x963Representation)
        let rivalCode = rivalServer.comparison(rivalPoll.signingKey)
        func answer(_ c: DeviceCall, at now: Date = .now) -> HostReply { host.answer(c, cipher: server, core: core, now: now) }
        func rival(_ c: DeviceCall) -> HostReply { host.answer(c, cipher: rivalServer, core: core) }

        // An incomplete entry is not an attempt and changes nothing.
        precondition(!host.awaitingCode && !host.confirm(code), "nothing to confirm before a device answers")
        precondition(answer(poll).status == .pairing && host.awaitingCode && !host.paired)
        precondition(!host.confirm("wrong") && !host.confirm("") && !host.confirm(String(code.dropLast(3))))
        precondition(host.invitation != nil && host.awaitingCode && !host.paired && host.failure == nil)
        // A complete code for some other device ends the invitation: one attempt, no rescue.
        precondition(!host.confirm(wrongCode))
        precondition(host.invitation == nil && host.failure == .mismatch && !host.awaitingCode && !host.paired)
        precondition(!host.confirm(code) && !host.paired, "the right code cannot revive a dead invitation")
        precondition(answer(poll).status == .refused && !host.awaitingCode)

        // The rival's own code is also a mismatch when the candidate is someone else.
        try host.start(relay: relay, core: core)
        precondition(host.failure == nil && host.invitation != nil && host.invitation != invite, "each invitation is fresh")
        precondition(rival(rivalPoll).status == .pairing && host.awaitingCode)
        precondition(!host.confirm(code) && host.failure == .mismatch && !host.paired, "typing your own device's code never pairs a stranger")

        // A competing candidate ends the invitation for both; arriving first earns nothing.
        try host.start(relay: relay, core: core)
        precondition(answer(poll).status == .pairing && answer(poll).status == .pairing, "the same device may keep polling")
        precondition(rival(rivalPoll).status == .refused)
        precondition(host.invitation == nil && host.failure == .contention && !host.awaitingCode)
        precondition(!host.confirm(code) && !host.confirm(rivalCode) && !host.paired)
        precondition(answer(poll).status == .refused && rival(rivalPoll).status == .refused)
        // The same transport key with a different signing key is a competitor too.
        try host.start(relay: relay, core: core)
        precondition(answer(poll).status == .pairing)
        let swapped = DeviceCall(nonce: UUID(), signingKey: P256.Signing.PrivateKey().publicKey.x963Representation)
        precondition(answer(swapped).status == .refused && host.failure == .contention && !host.confirm(code))

        // A malformed signing key cannot become the candidate, and an expired invitation admits no one.
        try host.start(relay: relay, core: core)
        precondition(answer(DeviceCall(nonce: UUID(), signingKey: Data([4, 1, 2]))).status == .refused)
        precondition(!host.awaitingCode && host.invitation != nil && host.failure == nil)
        precondition(answer(poll, at: .now.addingTimeInterval(121)).status == .refused && !host.awaitingCode)
        precondition(answer(poll).status == .pairing)
        precondition(!host.confirm(code, now: .now.addingTimeInterval(121)) && !host.paired, "confirmed after the invitation expired")
        // Cancel still clears everything, silently.
        host.stop()
        precondition(host.invitation == nil && host.failure == nil && !host.awaitingCode && !host.confirm(code))

        // The owner types the device's code, in any spacing or case, and only then is it paired.
        try host.start(relay: relay, core: core)
        precondition(answer(poll).status == .pairing)
        precondition(host.confirm(code.lowercased().replacingOccurrences(of: " ", with: "")) && host.paired)
        precondition(!host.awaitingCode && host.failure == nil && host.invitation != nil)
        precondition(rival(rivalPoll).status == .refused && host.paired, "a stranger cannot disturb a finished pairing")
        precondition(!host.confirm(wrongCode) && host.paired, "nothing to confirm once paired")
        precondition(answer(poll).status == .locked)
        core.state = .unlocked
        let r = CredRequest(id: 1, title: "Example", detail: "Read", device: "Agent", arrived: .now, timeout: 60)
        core.queue = [r]
        let bytes = answer(poll).offer!
        var choice = poll
        choice.ticket = try JSONDecoder().decode(ApprovalOffer.self, from: bytes).ticket
        precondition(answer(choice).status == .refused)
        choice.signature = try signer.signature(for: ApprovalOffer.signingBytes(bytes + Data([0]))).derRepresentation
        precondition(answer(choice).status == .refused)
        choice.signature = try signer.signature(for: ApprovalOffer.signingBytes(bytes)).derRepresentation
        core.queue = []
        precondition(answer(choice).status == .handled)
        core.queue = [r]
        _ = answer(poll)
        precondition(answer(choice).status == .handled, "old ticket cannot authorize a new offer")
        let current = answer(poll).offer!
        choice.ticket = try JSONDecoder().decode(ApprovalOffer.self, from: current).ticket
        choice.signature = try signer.signature(for: ApprovalOffer.signingBytes(current)).derRepresentation
        choice.minutes = 10
        precondition(answer(choice).status == .refused, "a once signature cannot open a window")
        choice.signature = try signer.signature(for: ApprovalOffer.signingBytes(current, minutes: 5)).derRepresentation
        precondition(answer(choice).status == .refused, "duration cannot be changed")
        choice.minutes = 1440
        precondition(answer(choice).status == .refused, "a short-window signature cannot grant a day")
        choice.signature = try signer.signature(for: ApprovalOffer.signingBytes(current, minutes: 1440)).derRepresentation
        precondition(answer(choice).status == .sent)
        precondition(answer(choice).status == .handled)
        var lookup = poll
        lookup.awaitingReceipts = [choice.ticket!]
        precondition(answer(lookup).approvedTickets == [], "submission is not approval")
        let about: [String: Any] = ["kind": "secret", "title": "Example", "sub": "Agent", "mobile": choice.ticket!.uuidString]
        core.handle(["ev": "resolved", "id": 1, "outcome": "approved", "about": about])
        precondition(answer(lookup).approvedTickets == [choice.ticket!])
        precondition(core.history.first?.mobile == true && core.history.first?.result == .allowed)
        core.handle(["ev": "resolved", "id": 2, "outcome": "approved", "about": ["kind":"secret","title":"Local","sub":"Agent"]])
        precondition(core.history.first?.mobile == false && core.history.count == 2)
        let forwarded = CredRequest(id: 3, title: "example", detail: "Forwarded", device: "ssh", arrived: .now, timeout: 60,
                                   ssh: SSHInfo(key: "test", purpose: "login", app: "ssh", via: "remote", canRemember: false))
        core.queue = [forwarded]
        let forbidden = answer(poll).offer!
        let restricted = try JSONDecoder().decode(ApprovalOffer.self, from: forbidden)
        precondition(restricted.allowsWindow == false && restricted.requester == "a program on remote")
        choice.ticket = restricted.ticket
        choice.signature = try signer.signature(for: ApprovalOffer.signingBytes(forbidden, minutes: 5)).derRepresentation
        precondition(answer(choice).status == .refused)
        let impostor = DeviceCall(nonce: UUID(), signingKey: P256.Signing.PrivateKey().publicKey.x963Representation)
        precondition(answer(impostor).status == .refused)

        // Late delivery: a decision the relay held counts before the deadline, once, and never after.
        func offer(_ bytes: Data) throws -> ApprovalOffer { try JSONDecoder().decode(ApprovalOffer.self, from: bytes) }
        func approve(_ bytes: Data) throws -> DeviceCall {
            try DeviceCall(nonce: UUID(), signingKey: poll.signingKey, ticket: offer(bytes).ticket,
                           signature: signer.signature(for: ApprovalOffer.signingBytes(bytes)).derRepresentation)
        }
        let t0 = Date.now
        let slow = CredRequest(id: 4, title: "Slow", detail: "Read", device: "Agent", arrived: t0, timeout: 100_000)
        core.queue = [slow]
        let firstBytes = answer(poll, at: t0).offer!
        let first = try offer(firstBytes)
        precondition(first.deadline > t0.addingTimeInterval(ApprovalOffer.maxLifetime - 1)
                     && first.deadline < t0.addingTimeInterval(ApprovalOffer.maxLifetime + 1), "an offer's lifetime is bounded whatever the request allows")
        precondition(answer(poll, at: first.deadline.addingTimeInterval(-1)).offer == firstBytes, "the live offer is stable until its deadline")
        let late = try approve(firstBytes)
        precondition(answer(late, at: first.deadline.addingTimeInterval(0.5)).status == .handled, "a valid signature is worthless after the deadline")
        let renewedBytes = answer(poll, at: first.deadline.addingTimeInterval(1)).offer!
        let renewed = try offer(renewedBytes)
        precondition(renewed.ticket != first.ticket && renewed.deadline > first.deadline)
        precondition(answer(late, at: first.deadline.addingTimeInterval(2)).status == .handled, "an expired ticket cannot authorize its replacement")
        let delayed = try approve(renewedBytes)
        let justInTime = renewed.deadline.addingTimeInterval(-1)
        precondition(answer(delayed, at: justInTime).status == .sent, "late but before the deadline is still the owner's decision")
        precondition(answer(delayed, at: justInTime).status == .handled, "a ticket is spent on first use")
        precondition(answer(poll, at: justInTime).status == .handled && answer(poll, at: justInTime).offer == nil)
        // The request's own expiry binds too.
        let brief = CredRequest(id: 5, title: "Brief", detail: "Read", device: "Agent", arrived: t0, timeout: 30)
        core.queue = [brief]
        let briefApproval = try approve(answer(poll, at: t0).offer!)
        precondition(answer(briefApproval, at: t0.addingTimeInterval(31)).status == .handled, "approved a request after it expired")
        precondition(answer(poll, at: t0.addingTimeInterval(31)).offer == nil)
        // A denial is a decision like any other: first one wins, and it is final.
        let contested = CredRequest(id: 6, title: "Contested", detail: "Read", device: "Agent", arrived: t0, timeout: 60)
        core.queue = [contested]
        let contestedBytes = answer(poll, at: t0).offer!
        var denial = try DeviceCall(nonce: UUID(), signingKey: poll.signingKey, ticket: offer(contestedBytes).ticket)
        denial.deny = true
        let afterDenial = try approve(contestedBytes)
        precondition(answer(denial, at: t0.addingTimeInterval(10)).status == .sent)
        precondition(answer(afterDenial, at: t0.addingTimeInterval(11)).status == .handled, "a signed approval cannot follow a denial")

        // Requester-supplied text is cleaned and bounded before it is signed or shown.
        let hostile = CredRequest(id: 7, title: "pay\u{202E}lave\u{0007}\n\nroll" + String(repeating: "x", count: 5_000),
                                  detail: "line one\r\n\tline two\u{2028}three\u{200B}", device: "  agent\u{0000}  ", arrived: .now, timeout: 60)
        core.queue = [hostile]
        let cleaned = try offer(answer(poll).offer!)
        let unsafe: [Unicode.GeneralCategory] = [.control, .format, .lineSeparator, .paragraphSeparator, .privateUse, .unassigned]
        for text in [cleaned.mac, cleaned.kind, cleaned.title, cleaned.detail, cleaned.requester] {
            precondition(!text.isEmpty && text.unicodeScalars.count <= 201)
            precondition(text.unicodeScalars.allSatisfy { !unsafe.contains($0.properties.generalCategory) })
        }
        precondition(cleaned.title.hasPrefix("paylave rollxxx") && cleaned.title.hasSuffix("x…") && cleaned.title.unicodeScalars.count == 121)
        precondition(cleaned.detail == "line one line two three" && cleaned.requester == "agent")
        precondition(ApprovalOffer.display("\u{202E}\u{0000} \n", limit: 10) == "—" && ApprovalOffer.display("ab", limit: 2) == "ab")
        precondition(ApprovalOffer.display("abc", limit: 2) == "ab…" && ApprovalOffer.display("a\tb", limit: 2) == "a…")
        print("Passed: manual biometric retry, paste routing, v2 invitations, typed-code pairing, mismatch and contention resets, "
              + "signed durations, history origin, receipts, lock, replay, late delivery and display text.")
    }

    private static func checkRelaySetup() throws {
        let host = "mac.example", port = "8443", site = host + ":" + port
        let base: [String: Any] = ["TCP": [port: ["HTTPS": true]],
                                   "Web": [site: ["Handlers": ["/": ["Proxy": "http://127.0.0.1:8736"]]]]]
        func plan(_ object: [String: Any], host: String = "mac.example") throws -> URL? {
            try RelaySetup.existingRoute(JSONSerialization.data(withJSONObject: object), host: host)
        }
        let empty = try plan([:]), ready = try plan(base)
        precondition(empty == nil && ready?.absoluteString == "https://mac.example:8443")
        for extra: [String: Any] in [
            ["AllowFunnel": [site: true]], ["AllowFunnel": ["other.example:443": true]],
            ["Foreground": ["session": base]], ["Services": ["other": [:]]],
            ["TCP": [port: ["HTTPS": true], "80": ["HTTP": true]]],
            ["Web": [site: ["Handlers": ["/": ["Proxy":"http://localhost:8222"]]]]],
            ["Web": [site: ["Handlers": ["/": ["Proxy":"http://localhost:8736"], "/v2": ["Text":"other"]]]]]
        ] {
            do { _ = try plan(base.merging(extra) { _, new in new }); preconditionFailure("accepted unmanaged configuration") }
            catch RelaySetup.Issue.conflict {}
        }
        do { _ = try plan(base, host: "different.example"); preconditionFailure("accepted a foreign origin") }
        catch RelaySetup.Issue.conflict {}
        do { _ = try RelaySetup.existingRoute(Data("bad".utf8), host: host); preconditionFailure("invalid config interpreted as empty") }
        catch RelaySetup.Issue.conflict {}
        print("Passed: empty and persistent private Serve plans; reject public, foreground, foreign and conflicting routes.")
    }

    @MainActor private static func checkMultipleApprovers() throws {
        let peers = MobilePeers(), core = Core(), relay = URL(string: "https://example.invalid")!
        defer { peers.stop() }
        core.state = .unlocked

        typealias Peer = (host: ApproverHost, cipher: LinkCipher, signer: P256.Signing.PrivateKey)
        func pair() throws -> Peer {
            try peers.start(relay: relay, core: core)
            let host = peers.draft, invite = host.invitation!
            let pad = Curve25519.KeyAgreement.PrivateKey(), signer = P256.Signing.PrivateKey()
            let cipher = try LinkCipher(Curve25519.KeyAgreement.PrivateKey(), peer: pad.publicKey.rawRepresentation, isHost: true)
            let poll = DeviceCall(nonce: UUID(), signingKey: signer.publicKey.x963Representation)
            precondition(host.answer(poll, cipher: cipher, core: core).status == .pairing)
            precondition(peers.pair(host, invitation: invite, code: cipher.comparison(poll.signingKey)))
            return (host, cipher, signer)
        }
        func call(_ p: Peer, _ call: DeviceCall? = nil) -> HostReply {
            p.host.answer(call ?? DeviceCall(nonce: UUID(), signingKey: p.signer.publicKey.x963Representation), cipher: p.cipher, core: core)
        }
        let a = try pair(), b = try pair()
        precondition(a.host.invitation?.room != b.host.invitation?.room && a.host.number != b.host.number)
        precondition(peers.rename(a.host, to: "Studio iPad") && a.host.label == "Studio iPad" && b.host.label == nil)
        precondition(!peers.rename(a.host, to: "bad\u{202E}name") && !peers.rename(a.host, to: " "))
        for (id, denyFirst) in [false, true].enumerated() {
            let r = CredRequest(id: id, title: "Fixture", detail: "Read", device: "Test", arrived: .now, timeout: 60)
            core.queue = [r]
            let ar = call(a), br = call(b), ab = ar.offer!, bb = br.offer!
            let ao = try JSONDecoder().decode(ApprovalOffer.self, from: ab), bo = try JSONDecoder().decode(ApprovalOffer.self, from: bb)
            precondition(ao.ticket != bo.ticket)
            precondition(!Inbox.stillPending(ar, bytes: bb, deadline: bo.deadline))
            precondition(!Inbox.stillPending(br, bytes: bb, deadline: bo.deadline, now: bo.deadline))
            let crossed = DeviceCall(nonce: UUID(), signingKey: b.signer.publicKey.x963Representation,
                                     ticket: ao.ticket, deny: true)
            precondition(call(b, crossed).status == .handled, "no cross-device ticket reuse")
            let allow = DeviceCall(nonce: UUID(), signingKey: a.signer.publicKey.x963Representation, ticket: ao.ticket,
                                   signature: try a.signer.signature(for: ApprovalOffer.signingBytes(ab)).derRepresentation)
            let deny = DeviceCall(nonce: UUID(), signingKey: b.signer.publicKey.x963Representation, ticket: bo.ticket, deny: true)
            let open = Inbox()
            try open.receivePoll(br)
            precondition(open.canDecide && Inbox.stillPending(br, bytes: bb, deadline: bo.deadline))
            precondition((denyFirst ? call(b, deny) : call(a, allow)).status == .sent)
            precondition((denyFirst ? call(a, allow) : call(b, deny)).status == .handled)
            precondition(!core.decide(r, "approve"), "Mac cannot override mobile while waiting for Rust")
            let status = call(b)
            precondition(!Inbox.stillPending(status, bytes: bb, deadline: bo.deadline))
            try open.receivePoll(status)
            precondition(!open.canDecide && open.offer == nil && open.message == Inbox.noLongerPending)
            let winner = denyFirst ? bo.ticket : ao.ticket
            core.handle(["ev": "resolved", "id": id, "outcome": denyFirst ? "denied" : "approved",
                         "about": ["kind": "secret", "title": "Fixture", "sub": "Test", "mobile": winner.uuidString]])
            func receipts(_ peer: Peer) -> [UUID]? {
                call(peer, DeviceCall(nonce: UUID(), signingKey: peer.signer.publicKey.x963Representation,
                                      awaitingReceipts: [ao.ticket, bo.ticket])).approvedTickets
            }
            precondition(receipts(a) == (denyFirst ? [] : [ao.ticket]) && receipts(b) == [])
            let reopened = Inbox()
            try reopened.receivePoll(call(b))
            precondition(reopened.offer == nil && reopened.history.isEmpty && reopened.message == nil)
        }

        core.queue = [CredRequest(id: 9, title: "Next", detail: "Read", device: "Test", arrived: .now, timeout: 60)]
        let pending = call(b).offer!
        let ticket = try JSONDecoder().decode(ApprovalOffer.self, from: pending).ticket
        precondition(core.decide(core.queue[0], "deny"))
        precondition(call(b, DeviceCall(nonce: UUID(), signingKey: b.signer.publicKey.x963Representation, ticket: ticket, deny: true)).status == .handled)
        try peers.start(relay: relay, core: core)
        peers.draft.stop()
        precondition(call(a).status != .refused && call(b).status != .refused)
        _ = try pair(); _ = try pair()
        do { try peers.start(relay: relay, core: core); preconditionFailure("device limit not enforced") } catch LinkError.unavailable {}
        peers.disconnect(a.host)
        precondition(call(a).status == .refused && call(b).status != .refused && !peers.rename(a.host, to: "Removed"))
        _ = try pair()
        peers.stop()
        precondition(peers.devices.isEmpty && call(b).status == .refused)
        print("Passed: independent pairings, rename, limit, disconnect, Mac/mobile and mobile/mobile races, stale prompts, reopen and private receipts.")
    }

    @MainActor private static func checkRestoredPeer() throws {
        let peers = MobilePeers(), core = Core(), signing = P256.Signing.PrivateKey()
        try peers.start(relay: URL(string: "https://example.invalid")!, core: core)
        let host = peers.draft, invitation = host.invitation!
        let phone = try LinkCipher(Curve25519.KeyAgreement.PrivateKey(), peer: invitation.host, isHost: false)
        var poll = DeviceCall(nonce: UUID(), signingKey: signing.publicKey.x963Representation, supportsResume: true)
        precondition(host.answer(poll, cipher: phone, core: core).status == .pairing)
        precondition(peers.pair(host, invitation: invitation, code: phone.comparison(poll.signingKey)))
        precondition(peers.rename(host, to: "Phone"))
        let record = try host.record(), stored = try JSONEncoder().encode(record)
        peers.stop()
        func launch() throws -> ApproverHost {
            try MobilePeers.restore([JSONDecoder().decode(SavedPeer.self, from: stored)], core: core)[0]
        }
        let first = try launch(), cipher = try LinkCipher(record.material().0, peer: record.device, isHost: true)
        let restoredCall = try cipher.readCall(phone.call(poll))
        let challenge = try phone.readReply(cipher.reply(first.answer(restoredCall, cipher: cipher, core: core)), nonce: poll.nonce)
        precondition(first.invitation == invitation)
        precondition(challenge.hostSession != nil && challenge.offer == nil && first.label == "Phone")
        poll.hostSession = challenge.hostSession
        core.state = .unlocked
        core.queue = [CredRequest(id: 1, title: "Fixture", detail: "", device: "", arrived: .now, timeout: 60)]
        let bytes = first.answer(poll, cipher: cipher, core: core).offer!
        let staleID = try JSONDecoder().decode(ApprovalOffer.self, from: bytes).ticket
        var decision = poll
        decision.ticket = staleID
        decision.signature = try signing.signature(for: ApprovalOffer.signingBytes(bytes)).derRepresentation
        let invite = first.invitation
        first.stop()
        let second = try launch()
        defer { second.stop() }
        precondition(second.invitation == invite && second.number == record.number && second.paired && !second.awaitingCode)
        let restart = second.answer(decision, cipher: cipher, core: core)
        precondition(restart.hostSession != nil && restart.hostSession != poll.hostSession && restart.offer == nil && core.submitted == nil)
        poll.hostSession = restart.hostSession
        core.state = .locked
        precondition(second.answer(poll, cipher: cipher, core: core).status == .locked)
        core.state = .unlocked
        let fresh = second.answer(poll, cipher: cipher, core: core).offer!
        precondition(bytes != fresh)
        decision.hostSession = poll.hostSession
        precondition(second.answer(decision, cipher: cipher, core: core).status == .handled && core.submitted == nil)
        let impostor = DeviceCall(nonce: UUID(), signingKey: P256.Signing.PrivateKey().publicKey.x963Representation, hostSession: poll.hostSession)
        precondition(second.answer(impostor, cipher: cipher, core: core).status == .refused)
        do { _ = try MobilePeers.restore([record, record], core: core); preconditionFailure("duplicate peers restored") }
        catch LinkError.invalid {}
        print("Passed: remembered room, keys and label; fresh session, locked vault, rejected stale decisions and wrong signer.")
    }

    @MainActor private static func checkPaste() {
        final class DummyEditor: NSTextView {
            override func paste(_ sender: Any?) { insertText("example", replacementRange: selectedRange()) }
        }
        _ = NSApplication.shared
        let panel = IslandPanel(contentRect: NSRect(x: 0, y: 0, width: 120, height: 32),
                                styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
        let editor = DummyEditor(frame: panel.contentView!.bounds)
        editor.isFieldEditor = true
        panel.contentView = editor
        precondition(panel.makeFirstResponder(editor))
        func paste(_ modifiers: NSEvent.ModifierFlags) -> Bool {
            let e = NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: modifiers, timestamp: 0,
                                     windowNumber: panel.windowNumber, context: nil, characters: "v",
                                     charactersIgnoringModifiers: "v", isARepeat: false, keyCode: 9)!
            return panel.pasteIfEditing(e)
        }
        precondition(paste(.command) && paste(.control) && editor.string == "exampleexample")
        precondition(!paste([]) && !paste([.command, .shift]))
        panel.endFieldEditing()
        precondition(panel.firstResponder !== editor && !paste(.command), "Leaving an input must end editing")
        precondition(panel.makeFirstResponder(editor) && paste(.command), "Input must work on return")
        editor.isEditable = false
        precondition(!paste(.command))
    }
}
