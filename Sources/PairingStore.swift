import CryptoKit
import Foundation
import Security

struct SavedPeer: Codable {
    let number: Int
    var label: String?
    let relay: URL
    let hostKey, bearer, device, signing: Data

    var roomID: Data { Data(SHA256.hash(data: bearer)) }

    func material() throws -> (Curve25519.KeyAgreement.PrivateKey, Invitation) {
        guard (1...4).contains(number), bearer.count == 32, device.count == 32,
              label == nil || MobilePeers.validName(label!) == label else { throw LinkError.invalid }
        let key = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: hostKey)
        _ = try P256.Signing.PublicKey(x963Representation: signing)
        _ = try LinkCipher(key, peer: device, isHost: true)
        return (key, try Invitation(relay: relay, host: key.publicKey.rawRepresentation, roomID: roomID))
    }
}

struct PairingStore {
    static var appGroup: String? {
        guard let task = SecTaskCreateFromSelf(nil),
              let app = SecTaskCopyValueForEntitlement(task, "com.apple.application-identifier" as CFString, nil) as? String,
              app.hasSuffix(".io.github.nodwarden"),
              let groups = SecTaskCopyValueForEntitlement(task, "keychain-access-groups" as CFString, nil) as? [String],
              groups.contains(app) else { return nil }
        return app
    }

    let group: String
    private var query: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "NodWarden.mobile-peers.v1",
         kSecAttrAccessGroup as String: group, kSecUseDataProtectionKeychain as String: true,
         kSecAttrSynchronizable as String: false]
    }

    func load() throws -> [SavedPeer] {
        var q = query, result: CFTypeRef?
        q[kSecReturnAttributes as String] = true
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitAll
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let rows = result as? [[String: Any]], rows.count <= 4 else { throw LinkError.unavailable }
        return try rows.map { row in
            guard let data = row[kSecValueData as String] as? Data else { throw LinkError.invalid }
            let peer = try JSONDecoder().decode(SavedPeer.self, from: data)
            guard row[kSecAttrAccount as String] as? String == String(peer.number),
                  row[kSecAttrGeneric as String] as? Data == peer.roomID else { throw LinkError.invalid }
            return peer
        }.sorted { $0.number < $1.number }
    }

    func save(_ peer: SavedPeer, new: Bool) throws {
        var q = slot(peer.number, peer.roomID)
        let data = try JSONEncoder().encode(peer)
        let status: OSStatus
        if new {
            q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            q[kSecValueData as String] = data
            status = SecItemAdd(q as CFDictionary, nil)
        } else {
            status = SecItemUpdate(q as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        }
        guard status == errSecSuccess else { throw LinkError.unavailable }
    }

    private func slot(_ number: Int, _ room: Data) -> [String: Any] {
        var q = query
        q[kSecAttrAccount as String] = String(number)
        q[kSecAttrGeneric as String] = room
        return q
    }

    func contains(number: Int, room: Data) -> Bool {
        SecItemCopyMatching(slot(number, room) as CFDictionary, nil) == errSecSuccess
    }

    func remove(_ peer: SavedPeer) throws {
        let status = SecItemDelete(slot(peer.number, peer.roomID) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw LinkError.unavailable }
    }
}
