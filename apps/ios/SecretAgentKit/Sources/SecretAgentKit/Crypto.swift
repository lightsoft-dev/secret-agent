// Crypto for the phone app, on CryptoKit. The formats are those of
// spec/PROTOCOL.md; the tests check them against the Rust daemon.

import CryptoKit
import Foundation
import LocalAuthentication

public enum KitError: LocalizedError {
    case message(String)
    case hub(Int, String)
    public var errorDescription: String? {
        switch self {
        case .message(let m), .hub(_, let m): return m
        }
    }
}

// MARK: - encodings

public func b64u(_ data: Data) -> String {
    data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
}

public func unb64u(_ s: String) -> Data? {
    var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    t += String(repeating: "=", count: (4 - t.count % 4) % 4)
    return Data(base64Encoded: t)
}

public func randomBytes(_ n: Int) -> Data {
    var d = Data(count: n)
    d.withUnsafeMutableBytes { _ = SecRandomCopyBytes(kSecRandomDefault, n, $0.baseAddress!) }
    return d
}

public func randomId() -> String { randomBytes(12).map { String(format: "%02x", $0) }.joined() }
func sha256(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

/// Canonical JSON: keys sorted, no whitespace, strings escaped as JSON.stringify does.
public func canonicalJson(_ value: Any) -> String {
    switch value {
    case let d as [String: Any]:
        return "{" + d.keys.sorted { Array($0.utf16).lexicographicallyPrecedes(Array($1.utf16)) }.map { jsonString($0) + ":" + canonicalJson(d[$0]!) }.joined(separator: ",") + "}"
    case let a as [Any]: return "[" + a.map(canonicalJson).joined(separator: ",") + "]"
    case let s as String: return jsonString(s)
    case let n as NSNumber:
        if CFGetTypeID(n) == CFBooleanGetTypeID() { return n.boolValue ? "true" : "false" }
        return n.stringValue
    default: return "null"
    }
}

func jsonString(_ s: String) -> String {
    var out = "\""
    for u in s.unicodeScalars {
        switch u {
        case "\"": out += "\\\""
        case "\\": out += "\\\\"
        case "\n": out += "\\n"
        case "\r": out += "\\r"
        case "\t": out += "\\t"
        case "\u{08}": out += "\\b"
        case "\u{0C}": out += "\\f"
        default:
            if u.value < 0x20 { out += String(format: "\\u%04x", u.value) } else { out.unicodeScalars.append(u) }
        }
    }
    return out + "\""
}

// MARK: - keys

/// A key others seal to. In the app it lives in the Secure Enclave and asks
/// for the device unlock on each use.
public protocol EncKey {
    var publicRaw: Data { get }  // uncompressed SEC1 point
    func dh(_ peer: Data) throws -> Data
    /// The same key for one decision: the device unlock is asked once, at its first use.
    /// Drop it when the decision is made or left.
    func session() -> EncKey
}

extension EncKey {
    public func session() -> EncKey { self }
}

/// A key that signs hub requests and deliveries.
public protocol SignKey {
    var publicRaw: Data { get }
    func sign(_ message: Data) throws -> Data  // r||s
}

public struct SoftwareEncKey: EncKey {
    public let key: P256.KeyAgreement.PrivateKey
    public init(_ key: P256.KeyAgreement.PrivateKey = .init()) { self.key = key }
    public var publicRaw: Data { key.publicKey.x963Representation }
    public func dh(_ peer: Data) throws -> Data {
        try key.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: peer)).withUnsafeBytes { Data($0) }
    }
}

public struct SoftwareSignKey: SignKey {
    public let key: P256.Signing.PrivateKey
    public init(_ key: P256.Signing.PrivateKey = .init()) { self.key = key }
    public var publicRaw: Data { key.publicKey.x963Representation }
    public func sign(_ message: Data) throws -> Data { try key.signature(for: message).rawRepresentation }
}

public struct EnclaveEncKey: EncKey {
    public let key: SecureEnclave.P256.KeyAgreement.PrivateKey
    public init(_ key: SecureEnclave.P256.KeyAgreement.PrivateKey) { self.key = key }
    public var publicRaw: Data { key.publicKey.x963Representation }
    public func dh(_ peer: Data) throws -> Data {
        try key.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: peer)).withUnsafeBytes { Data($0) }
    }
    public func session() -> EncKey {
        // The unlock belongs to the context: once it is given, this copy of the key does not ask again.
        guard let key = try? SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: key.dataRepresentation, authenticationContext: LAContext()) else { return self }
        return EnclaveEncKey(key)
    }
}

public struct EnclaveSignKey: SignKey {
    public let key: SecureEnclave.P256.Signing.PrivateKey
    public init(_ key: SecureEnclave.P256.Signing.PrivateKey) { self.key = key }
    public var publicRaw: Data { key.publicKey.x963Representation }
    public func sign(_ message: Data) throws -> Data { try key.signature(for: message).rawRepresentation }
}

public func fingerprint(signPub: String, encPub: String) -> String {
    let hex = sha256(Data("\(signPub).\(encPub)".utf8)).prefix(8).map { String(format: "%02X", $0) }.joined()
    return stride(from: 0, to: 16, by: 4).map { i in String(hex.dropFirst(i).prefix(4)) }.joined(separator: " ")
}

// MARK: - HKDF and HPKE (RFC 9180 base mode: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM)

func hmac(_ key: Data, _ data: Data) -> Data { Data(HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key))) }
func hkdfExtract(_ salt: Data, _ ikm: Data) -> Data { hmac(salt.isEmpty ? Data(count: 32) : salt, ikm) }
func hkdfExpand(_ prk: Data, _ info: Data, _ length: Int) -> Data {
    var out = Data(), block = Data(), i: UInt8 = 1
    while out.count < length {
        block = hmac(prk, block + info + Data([i]))
        out += block
        i += 1
    }
    return out.prefix(length)
}

/// HKDF-SHA256 with an empty salt.
func hkdf(_ ikm: Data, _ info: String, _ length: Int = 32) -> Data { hkdfExpand(hkdfExtract(Data(), ikm), Data(info.utf8), length) }

private func i2osp(_ n: Int, _ len: Int) -> Data { Data((0..<len).map { UInt8((n >> (8 * (len - 1 - $0))) & 255) }) }
private let kemSuite = Data("KEM".utf8) + i2osp(0x0010, 2)
private let hpkeSuite = Data("HPKE".utf8) + i2osp(0x0010, 2) + i2osp(0x0001, 2) + i2osp(0x0002, 2)
private let v1 = Data("HPKE-v1".utf8)
private func labeledExtract(_ salt: Data, _ suite: Data, _ label: String, _ ikm: Data) -> Data { hkdfExtract(salt, v1 + suite + Data(label.utf8) + ikm) }
private func labeledExpand(_ prk: Data, _ suite: Data, _ label: String, _ info: Data, _ len: Int) -> Data {
    hkdfExpand(prk, i2osp(len, 2) + v1 + suite + Data(label.utf8) + info, len)
}

private func keySchedule(dh: Data, enc: Data, recipient: Data, info: Data) -> (SymmetricKey, AES.GCM.Nonce) {
    let shared = labeledExpand(labeledExtract(Data(), kemSuite, "eae_prk", dh), kemSuite, "shared_secret", enc + recipient, 32)
    let context = Data([0]) + labeledExtract(Data(), hpkeSuite, "psk_id_hash", Data()) + labeledExtract(Data(), hpkeSuite, "info_hash", info)
    let secret = labeledExtract(shared, hpkeSuite, "secret", Data())
    return (SymmetricKey(data: labeledExpand(secret, hpkeSuite, "key", context, 32)), try! AES.GCM.Nonce(data: labeledExpand(secret, hpkeSuite, "base_nonce", context, 12)))
}

public typealias Sealed = [String: String]  // {enc, ct}
public typealias Boxed = [String: String]   // {nonce, ct}

public func hpkeSeal(to recipientB64u: String, info: String, _ plaintext: Data) throws -> Sealed {
    guard let recipient = unb64u(recipientB64u) else { throw KitError.message("Bad public key.") }
    let eph = SoftwareEncKey()
    let (key, nonce) = keySchedule(dh: try eph.dh(recipient), enc: eph.publicRaw, recipient: recipient, info: Data(info.utf8))
    let box = try AES.GCM.seal(plaintext, using: key, nonce: nonce)
    return ["enc": b64u(eph.publicRaw), "ct": b64u(box.ciphertext + box.tag)]
}

public func hpkeOpen(_ key: EncKey, info: String, _ sealed: Sealed) throws -> Data {
    guard let enc = unb64u(sealed["enc"] ?? ""), let ct = unb64u(sealed["ct"] ?? ""), ct.count >= 16 else { throw KitError.message("Bad sealed value.") }
    let (k, nonce) = keySchedule(dh: try key.dh(enc), enc: enc, recipient: key.publicRaw, info: Data(info.utf8))
    return try AES.GCM.open(AES.GCM.SealedBox(nonce: nonce, ciphertext: ct.dropLast(16), tag: ct.suffix(16)), using: k)
}

public func aeadSeal(_ key: Data, aad: String, _ plaintext: Data) throws -> Boxed {
    let nonce = AES.GCM.Nonce()
    let box = try AES.GCM.seal(plaintext, using: SymmetricKey(data: key), nonce: nonce, authenticating: Data(aad.utf8))
    return ["nonce": b64u(Data(nonce)), "ct": b64u(box.ciphertext + box.tag)]
}

public func aeadOpen(_ key: Data, aad: String, _ boxed: Boxed) throws -> Data {
    guard let nonce = unb64u(boxed["nonce"] ?? ""), let ct = unb64u(boxed["ct"] ?? ""), ct.count >= 16 else { throw KitError.message("Bad box.") }
    return try AES.GCM.open(AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce), ciphertext: ct.dropLast(16), tag: ct.suffix(16)), using: SymmetricKey(data: key), authenticating: Data(aad.utf8))
}

// MARK: - recovery code

private let b32 = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

public func recoveryText(_ bytes: Data) -> String {
    var bits = 0, acc = 0, out = ""
    for b in bytes {
        acc = (acc << 8) | Int(b); bits += 8
        while bits >= 5 { out.append(b32[(acc >> (bits - 5)) & 31]); bits -= 5 }
        acc &= (1 << bits) - 1
    }
    if bits > 0 { out.append(b32[(acc << (5 - bits)) & 31]) }
    return stride(from: 0, to: out.count, by: 4).map { String(out.dropFirst($0).prefix(4)) }.joined(separator: "-")
}

public func recoveryParse(_ text: String) throws -> Data {
    var bits = 0, acc = 0, out = Data()
    for ch in text.uppercased() where ch.isLetter || ch.isNumber {
        guard let v = b32.firstIndex(of: ch) else { throw KitError.message("A recovery code uses only A–Z and 2–7.") }
        acc = (acc << 5) | v; bits += 5
        if bits >= 8 { out.append(UInt8((acc >> (bits - 8)) & 255)); bits -= 8 }
        acc &= (1 << bits) - 1
    }
    guard out.count == 32 else { throw KitError.message("A recovery code is 52 characters.") }
    return out
}

func recoveryKek(_ code: Data) -> Data { hkdf(code, "secret-agent/kek/recovery/v1") }
func recoveryToken(_ code: Data) -> Data { hkdf(code, "secret-agent/recovery-auth/v1") }
