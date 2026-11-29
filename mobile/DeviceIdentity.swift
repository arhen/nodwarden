import CryptoKit
import LocalAuthentication
import Security
import Foundation

extension ApprovalOffer {
    func biometricReason(minutes: Int?, masked: Bool) -> String {
        let scope = minutes.map { "for \($0) minutes without asking again" } ?? "this time only"
        if masked { return "Allow this request \(scope)? Request details are hidden." }
        return "Allow \(scope)? \(kind): \(title). Requested by \(requester) on \(mac). \(detail)"
    }

    var safeToDisplay: Bool {
        [(kind, 64), (title, 512), (detail, 1024), (requester, 256), (mac, 256)].allSatisfy { text, limit in
            text.utf8.count <= limit && !text.unicodeScalars.contains {
                [.control, .format, .lineSeparator, .paragraphSeparator].contains($0.properties.generalCategory)
            }
        }
    }
}

struct DeviceIdentity: Codable {
    let installID: UUID
    let invitation: Invitation
    let agreementKey, enclaveKey, signingPublic: Data

    init(_ invitation: Invitation) throws {
        guard SecureEnclave.isAvailable else { throw LinkError.unavailable }
        var error: Unmanaged<CFError>?
        guard let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                   [.privateKeyUsage, .biometryCurrentSet], &error) else { throw LinkError.unavailable }
        let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: acl)
        installID = UUID()
        self.invitation = invitation
        enclaveKey = key.dataRepresentation
        signingPublic = key.publicKey.x963Representation
        agreementKey = Curve25519.KeyAgreement.PrivateKey().rawRepresentation
    }

    var cipher: LinkCipher {
        get throws {
            try LinkCipher(.init(rawRepresentation: agreementKey), peer: invitation.host, isHost: false)
        }
    }

    func sign(_ bytes: Data, minutes: Int?, masked: Bool, context: LAContext) async throws -> Data {
        let offer = try JSONDecoder().decode(ApprovalOffer.self, from: bytes)
        guard offer.safeToDisplay, offer.deadline > .now else { throw LinkError.invalid }
        context.localizedFallbackTitle = ""
        if let minutes {
            guard offer.allowsWindow == true, ApprovalOffer.durations.contains(minutes) else { throw LinkError.invalid }
        }
        let reason = offer.biometricReason(minutes: minutes, masked: masked)
        guard try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason),
              offer.deadline > Date.now else { throw LinkError.invalid }
        let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: enclaveKey, authenticationContext: context)
        return try key.signature(for: ApprovalOffer.signingBytes(bytes, minutes: minutes)).derRepresentation
    }

    private static var query: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "NodWarden.Approver.v1",
         kSecAttrAccount as String: "paired-host", kSecAttrSynchronizable as String: false]
    }
    static func load() throws -> Self? {
        var q = query
        q[kSecReturnData as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else { throw LinkError.unavailable }
        let identity = try JSONDecoder().decode(Self.self, from: data)
        guard UserDefaults.standard.string(forKey: "pairedInstallation") == identity.installID.uuidString else { throw LinkError.invalid }
        return identity
    }
    func save() throws {
        var q = Self.query
        q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        q[kSecValueData as String] = try JSONEncoder().encode(self)
        guard SecItemAdd(q as CFDictionary, nil) == errSecSuccess else { throw LinkError.unavailable }
        UserDefaults.standard.set(installID.uuidString, forKey: "pairedInstallation")
    }
    static func remove() throws {
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw LinkError.unavailable }
        UserDefaults.standard.removeObject(forKey: "pairedInstallation")
    }
}
