import CryptoKit
import Foundation

// Wire v2. Nothing here interoperates with v1, on purpose:
// - Invitations are `nodwarden:pair:2:` and carry a room id. A v1 QR code, a v1 payload under
//   the new prefix and a stored v1 pairing all fail to decode. A device paired under v1 must
//   delete its stored pairing and scan a fresh code.
// - The relay path is `/v2/<room>/…`. The room id is the SHA-256 of a random secret that only
//   the Mac holds and presents as a bearer to read and answer its room (`RoomSecret`). The
//   device gets the room id, which can post calls and nothing else.
// - Key derivation, the comparison code and the signed approval domains are labelled v2, so
//   v1 ciphertext does not open and a v1 signature does not verify.

enum LinkError: Error { case invalid, unavailable, exchangeGone, occupied }

private func hexString(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

/// The host's relay credential: 32 random bytes, independent of every agreement and signing
/// key, so the relay never sees anything it could decrypt or sign with. It leaves the Mac only
/// as the bearer on the Mac's own relay requests. Invitations carry its hash, never the secret.
struct RoomSecret {
    let bearer: Data
    var room: Data { Data(SHA256.hash(data: bearer)) }
    init() { bearer = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) } }
}

struct Invitation: Codable, Equatable {
    static let version = 2
    static let scheme = "nodwarden:pair:2:"
    /// No preimage is known for this room, so no host can ever serve it. Snapshot fixtures only.
    static let unservable = Data(count: 32)

    let relay: URL
    /// The host's X25519 public key.
    let host: Data
    /// SHA-256 of the host's relay secret: enough to call the host, not to read its room.
    let roomID: Data

    static func valid(_ url: URL) -> Bool {
        guard let c = URLComponents(url: url, resolvingAgainstBaseURL: false) else { return false }
        return c.scheme == "https" && c.host?.isEmpty == false && c.user == nil && c.password == nil
            && c.query == nil && c.fragment == nil && (c.path == "" || c.path == "/")
    }

    var room: URL { relay.appendingPathComponent("v2/" + hexString(roomID)) }

    var qr: String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return Self.scheme + ((try? encoder.encode(self)) ?? Data()).base64EncodedString()
    }

    init(relay: URL, host: Data, roomID: Data = Invitation.unservable) throws {
        guard Self.valid(relay), host.count == 32, roomID.count == 32 else { throw LinkError.invalid }
        self.relay = relay
        self.host = host
        self.roomID = roomID
    }

    init(qr: String) throws {
        guard qr.utf8.count <= 2048, qr.hasPrefix(Self.scheme),
              let data = Data(base64Encoded: String(qr.dropFirst(Self.scheme.count))) else { throw LinkError.invalid }
        self = try JSONDecoder().decode(Self.self, from: data)
    }

    private enum CodingKeys: String, CodingKey { case version = "v", relay, host, roomID = "room" }

    /// Also how a stored pairing loads: anything but a complete v2 invitation is refused.
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        guard try c.decode(Int.self, forKey: .version) == Self.version else { throw LinkError.invalid }
        try self.init(relay: c.decode(URL.self, forKey: .relay), host: c.decode(Data.self, forKey: .host),
                      roomID: c.decode(Data.self, forKey: .roomID))
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(Self.version, forKey: .version)
        try c.encode(relay, forKey: .relay)
        try c.encode(host, forKey: .host)
        try c.encode(roomID, forKey: .roomID)
    }
}

struct ApprovalOffer: Codable, Equatable {
    let ticket: UUID
    let mac, kind, title, detail, requester: String
    let deadline: Date

    var allowsWindow: Bool?
    var allowsDay: Bool?
    func permits(_ minutes: Int) -> Bool {
        allowsWindow == true && Self.durations.contains(minutes) && (minutes != 1440 || allowsDay == true)
    }
    static let durations = [5, 10, 30, 60, 1440]
    static func durationText(_ minutes: Int) -> String { minutes == 1440 ? "1 day" : "\(minutes) minutes" }
    /// No offer, and so no signed decision, stays usable longer than this after it is issued.
    static let maxLifetime: TimeInterval = 120

    static func masked(_ text: String) -> String {
        String(text.enumerated().map { i, c in i >= 2 && (c.isLetter || c.isNumber) ? "•" : c })
    }

    /// Text from a requester, made safe to show and to put in a biometric prompt: one line, no
    /// control, bidirectional-override or other invisible format characters, at most `limit`
    /// scalars. The host applies it before signing bytes are fixed, so both sides see the same.
    static func display(_ text: String, limit: Int) -> String {
        var out = String.UnicodeScalarView(), kept = 0, space = false, cut = false
        for scalar in text.unicodeScalars {
            switch scalar.properties.generalCategory {
            case .format, .privateUse, .unassigned, .surrogate: continue
            case .control, .lineSeparator, .paragraphSeparator, .spaceSeparator: space = kept > 0; continue
            default: break
            }
            if kept + (space ? 1 : 0) >= limit { cut = true; break }
            if space { out.append(" "); kept += 1; space = false }
            out.append(scalar)
            kept += 1
        }
        return kept == 0 ? "—" : String(out) + (cut ? "…" : "")
    }

    static func signingBytes(_ offer: Data, minutes: Int? = nil) -> Data {
        let prefix = minutes.map { "NodWarden/v2/approve-for/\($0)\0" } ?? "NodWarden/v2/approve-once\0"
        return Data(prefix.utf8) + offer
    }
}

struct DeviceCall: Codable {
    let nonce: UUID
    let signingKey: Data
    var ticket: UUID?
    var signature: Data?
    var deny = false
    var minutes: Int?
    var awaitingReceipts: [UUID]?
    var sequence: UInt64 = 0
    var supportsResume: Bool?
    var hostSession: UUID?
}

struct HostReply: Codable {
    enum Status: String, Codable { case pairing, idle, review, locked, handled, sent, refused }
    let nonce: UUID
    var status: Status
    var offer: Data?
    var approvedTickets: [UUID]?
    var hostSession: UUID?
}

// The QR pins the host key. The Mac pins both device keys after the owner types the code the
// device shows. Direction-specific keys prevent a relay reflecting a call as a reply.
struct LinkCipher {
    let device: Data
    let host: Data
    private let up, down: SymmetricKey

    init(_ key: Curve25519.KeyAgreement.PrivateKey, peer: Data, isHost: Bool) throws {
        let remote = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peer)
        let shared = try key.sharedSecretFromKeyAgreement(with: remote)
        let mine = key.publicKey.rawRepresentation
        device = isHost ? peer : mine
        host = isHost ? mine : peer
        let salt = host + device
        func derive(_ label: String) -> SymmetricKey {
            shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: salt, sharedInfo: Data(("NodWarden/v2/" + label).utf8), outputByteCount: 32)
        }
        up = derive("call")
        down = derive("reply")
    }

    /// Five groups binding the host key and both device keys. Shown on the device only.
    func comparison(_ signing: Data) -> String {
        SHA256.hash(data: Data("NodWarden/v2/compare\0".utf8) + host + device + signing).prefix(5)
            .map { String(format: "%02X", $0) }.joined(separator: " ")
    }

    /// A typed comparison code in the form `comparison` produces, or nil unless it is exactly
    /// five hex pairs. Spacing and letter case are the typist's choice.
    static func canonicalCode(_ typed: String) -> String? {
        let digits = Array(typed.uppercased().filter { !$0.isWhitespace && $0 != "-" })
        guard digits.count == 10, digits.allSatisfy({ $0.isASCII && $0.isHexDigit }) else { return nil }
        return (0..<5).map { String(digits[$0 * 2 ..< $0 * 2 + 2]) }.joined(separator: " ")
    }

    func call(_ c: DeviceCall) throws -> Data {
        try device + ChaChaPoly.seal(JSONEncoder().encode(c), using: up).combined
    }

    func readCall(_ bytes: Data) throws -> DeviceCall {
        guard bytes.prefix(32) == device else { throw LinkError.invalid }
        let data = try ChaChaPoly.open(.init(combined: bytes.dropFirst(32)), using: up)
        return try JSONDecoder().decode(DeviceCall.self, from: data)
    }

    func reply(_ r: HostReply) throws -> Data {
        var data = try JSONEncoder().encode(r)
        guard data.count <= 12288 else { throw LinkError.invalid }
        data.append(Data(repeating: 32, count: 12288 - data.count))
        return try ChaChaPoly.seal(data, using: down).combined
    }

    func readReply(_ bytes: Data, nonce: UUID) throws -> HostReply {
        let data = try ChaChaPoly.open(.init(combined: bytes), using: down)
        let r = try JSONDecoder().decode(HostReply.self, from: data)
        guard r.nonce == nonce else { throw LinkError.invalid }
        return r
    }
}

final class RelayHTTP: NSObject, URLSessionTaskDelegate, Sendable {
    static let shared = RelayHTTP()
    private static let session: URLSession = {
        let c = URLSessionConfiguration.ephemeral
        c.urlCache = nil
        c.httpShouldSetCookies = false
        c.timeoutIntervalForResource = 18
        c.urlCredentialStorage = nil
        c.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: c, delegate: shared, delegateQueue: nil)
    }()

    // Redirects are refused, so a host bearer is only ever sent to the relay the owner entered.
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    /// `bearer` is the host's `RoomSecret`; devices never pass one. `method` overrides the
    /// default of POST with a body and GET without.
    static func exchange(_ url: URL, body: Data? = nil, bearer: Data? = nil, method: String? = nil) async throws -> (Data, HTTPURLResponse) {
        guard bearer == nil || url.scheme == "https" else { throw LinkError.invalid }
        var req = URLRequest(url: url, timeoutInterval: 18)
        req.httpMethod = method ?? (body == nil ? "GET" : "POST")
        req.httpBody = body
        req.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        req.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        if let bearer { req.setValue("Bearer " + hexString(bearer), forHTTPHeaderField: "Authorization") }
        let (bytes, response) = try await session.bytes(for: req)
        guard let http = response as? HTTPURLResponse else { throw LinkError.unavailable }
        if http.statusCode == 409 { throw LinkError.occupied }
        if http.statusCode == 410, bearer != nil, body != nil { throw LinkError.exchangeGone }
        guard (200..<300).contains(http.statusCode) else { throw LinkError.unavailable }
        var data = Data()
        for try await byte in bytes {
            guard data.count < 16_384 else { throw LinkError.invalid }
            data.append(byte)
        }
        return (data, http)
    }
}
