import CryptoKit
import Foundation
import SecretAgentKit

/// Where the device keys live. On an iPhone they are made inside the Secure
/// Enclave and cannot leave it; the Keychain holds only the handles. The
/// Simulator has no Secure Enclave and falls back to software keys.
enum KeyStore {
    static var hardware: Bool {
        // Newer Simulators report a Secure Enclave, but a key that asks for the device unlock cannot be used there.
        #if targetEnvironment(simulator)
        false
        #else
        SecureEnclave.isAvailable
        #endif
    }

    private static func item(_ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "dev.lightsoft.secretagent", kSecAttrAccount as String: account]
    }

    private static func read(_ account: String) -> Data? {
        var query = item(account)
        query[kSecReturnData as String] = true
        var out: CFTypeRef?
        return SecItemCopyMatching(query as CFDictionary, &out) == errSecSuccess ? out as? Data : nil
    }

    /// Fails loudly: a key that was not kept would be a vault nobody can open after a restart.
    private static func write(_ account: String, _ data: Data) throws {
        SecItemDelete(item(account) as CFDictionary)
        var add = item(account)
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw KitError.message("This phone could not keep its key (keychain error \(status)).") }
    }

    static func wipe() {
        for account in ["sign", "enc"] { SecItemDelete(item(account) as CFDictionary) }
        UserDefaults.standard.removeObject(forKey: "state")
    }

    /// The keys for this phone, made on first use.
    static func keys() throws -> (SignKey, EncKey) {
        if hardware {
            let sign: SecureEnclave.P256.Signing.PrivateKey
            if let blob = read("sign") { sign = try .init(dataRepresentation: blob) } else {
                // Signs every request to the hub, so it does not ask each time.
                let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage], nil)!
                sign = try .init(accessControl: access)
                try write("sign", sign.dataRepresentation)
            }
            let enc: SecureEnclave.P256.KeyAgreement.PrivateKey
            if let blob = read("enc") { enc = try .init(dataRepresentation: blob) } else {
                // Opens the vault key: each use asks for the device unlock (face, fingerprint or passcode).
                let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], nil)!
                enc = try .init(accessControl: access)
                try write("enc", enc.dataRepresentation)
            }
            return (EnclaveSignKey(sign), EnclaveEncKey(enc))
        }
        let sign: P256.Signing.PrivateKey
        if let raw = read("sign") { sign = try .init(rawRepresentation: raw) } else { sign = .init(); try write("sign", sign.rawRepresentation) }
        let enc: P256.KeyAgreement.PrivateKey
        if let raw = read("enc") { enc = try .init(rawRepresentation: raw) } else { enc = .init(); try write("enc", enc.rawRepresentation) }
        return (SoftwareSignKey(sign), SoftwareEncKey(enc))
    }

    static func loadState() -> PhoneState? {
        UserDefaults.standard.data(forKey: "state").flatMap { try? JSONDecoder().decode(PhoneState.self, from: $0) }
    }

    static func saveState(_ state: PhoneState) {
        UserDefaults.standard.set(try? JSONEncoder().encode(state), forKey: "state")
    }
}
