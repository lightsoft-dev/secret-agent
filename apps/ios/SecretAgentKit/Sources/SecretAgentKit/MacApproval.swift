import Foundation
import CryptoKit

private let macKeyLabel = "secret-agent/mac-key/v1\n"
private let macGrantLabel = "secret-agent/mac-grant/v1\n"

/// A second, explicit enrollment. The normal pairing QR never grants approval rights.
public struct MacApprovalCode: Sendable, Equatable {
    public let computer: String
    public let signing: String
    public let encryption: String

    public init(computer: String, signing: String, encryption: String) {
        self.computer = computer
        self.signing = signing
        self.encryption = encryption
    }

    public var fingerprint: String { SecretAgentKit.fingerprint(signPub: signing, encPub: encryption) }

    public var text: String {
        "sa-mac1." + b64u(Data(canonicalJson(["computer": computer, "sign_pub": signing, "enc_pub": encryption]).utf8))
    }
}

extension Phone {
    public func readMacCode(_ text: String) throws -> MacApprovalCode {
        guard text.hasPrefix("sa-mac1."), let data = unb64u(String(text.dropFirst(8))),
              let code = try JSONSerialization.jsonObject(with: data) as? [String: String],
              let id = code["computer"], let sign = code["sign_pub"], let enc = code["enc_pub"] else {
            throw KitError.message("This is not a Mac approval code.")
        }
        let scan = MacApprovalCode(computer: id, signing: sign, encryption: enc)
        try checkMacCode(scan)
        return scan
    }

    private func checkMacCode(_ scan: MacApprovalCode) throws {
        let sign = scan.signing, enc = scan.encryption
        guard let paired = state.computers[scan.computer],
              let s = unb64u(sign), let e = unb64u(enc),
              b64u(s) == sign, b64u(e) == enc, s != e,
              let originalSign = unb64u(paired.signPub), let originalEnc = unb64u(paired.encPub),
              ![originalSign, originalEnc].contains(s), ![originalSign, originalEnc].contains(e),
              (try? P256.Signing.PublicKey(x963Representation: s)) != nil,
              (try? P256.KeyAgreement.PublicKey(x963Representation: e)) != nil else {
            throw KitError.message("Scan the approval code on a Mac already paired with this phone.")
        }
    }

    public func enableMacApproval(_ scan: MacApprovalCode) async throws {
        let id = scan.computer
        try checkMacCode(scan)
        let stateNow = try await remote()
        guard let pinned = state.computers[id],
              let device = (stateNow["devices"] as? [JSON])?.first(where: { $0["id"] as? String == id }),
              device["status"] as? String == "active", device["admitted"] as? Bool != false,
              !keyChanged(device), device["mac_approval"] as? Bool == false else {
            throw KitError.message("Check the paired Mac, disable any previous grant and update the hub before continuing.")
        }
        // Bind the *phone-pinned* recipient into the wrap as well as the certificate.
        // A computer or hub cannot substitute a different delivery key.
        var grant: JSON = ["computer": id, "recipient": pinned.encPub, "vault": state.vaultLabel,
                           "sign_pub": scan.signing, "enc_pub": scan.encryption]
        var ck = try vaultKey(stateNow)
        defer { ck.resetBytes(in: 0..<ck.count) }
        grant["sealed"] = try hpkeSeal(to: scan.encryption, info: macKeyLabel + canonicalJson(grant), ck)
        let signature = b64u(try signKey.sign(Data((macGrantLabel + canonicalJson(grant)).utf8)))
        _ = try await call("POST", "/v1/devices/\(id)/mac-approval", [
            "certificate": ["grant": grant, "signature": signature] as JSON,
            "previous": device["mac_version"] ?? NSNull()
        ])
    }

    public func disableMacApproval(_ id: String) async throws {
        guard state.computers[id] != nil else { throw KitError.message("This Mac is not paired.") }
        _ = try await call("POST", "/v1/devices/\(id)/mac-approval", ["certificate": NSNull()])
    }
}

/// Immutable local review. Only daemon-generated identifiers are used as routes.
/// The target, mode and session come from the request the user actually saw.
public struct MacRequest: Equatable, Sendable {
    public let id: String, nonce: String, secret: String, mode: String, target: String, session: String, reason: String

    public init?(_ row: JSON) {
        guard let id = row["id"] as? String, let nonce = row["mac_nonce"] as? String,
              [id, nonce].allSatisfy({ $0.utf8.count == 24 && $0.allSatisfy { $0.isASCII && $0.isHexDigit } }),
              let secret = row["secret"] as? String, let mode = row["mode"] as? String, ["http", "run"].contains(mode),
              let target = row["target"] as? String, !target.isEmpty, let session = row["session"] as? String else { return nil }
        self.id = id; self.nonce = nonce; self.secret = secret; self.mode = mode
        self.target = target; self.session = session; self.reason = row["reason"] as? String ?? ""
    }

    /// Only the authenticated app can open the key. The daemon verifies the phone
    /// certificate before supplying the packet and again before consuming a lease.
    func delivery(computer: String, packet: JSON, signing: SignKey, encryption: EncKey) throws -> JSON {
        guard var scope = packet["grant"] as? JSON, scope["computer"] as? String == computer,
              scope["sign_pub"] as? String == b64u(signing.publicRaw), scope["enc_pub"] as? String == b64u(encryption.publicRaw),
              let wrap = scope.removeValue(forKey: "sealed") as? Sealed,
              let recipient = scope["recipient"] as? String, let vault = scope["vault"] as? String,
              let stored = packet["secret"] as? JSON, stored["id"] as? String == secret,
              let box = stored["box"] as? Boxed, let policy = stored["meta"] as? String,
              let meta = try JSONSerialization.jsonObject(with: Data(policy.utf8)) as? JSON,
              meta["name"] as? String == secret, let modes = meta["modes"] as? [String], modes.contains(mode),
              let hosts = meta["hosts"] as? [String], mode == "run" || hosts.isEmpty || hosts.contains(target),
              let limit = meta["max_lease_secs"] as? Int, limit > 0,
              let header = meta["header"] as? String, header.contains("{}"), header.contains(":") else {
            throw KitError.message("The Mac grant or the key’s policy does not cover this request.")
        }
        var ck = try hpkeOpen(encryption, info: macKeyLabel + canonicalJson(scope), wrap)
        defer { ck.resetBytes(in: 0..<ck.count) }
        var value = try aeadOpen(ck, aad: "secret-agent/secret/v1\n" + policy, box)
        defer { value.resetBytes(in: 0..<value.count) }
        let issued = Int(Date().timeIntervalSince1970)
        var lease: JSON = [
            "lease_id": nonce, "vault_id": vault, "secret_id": secret, "computer_id": computer,
            "session_id": session, "mode": mode, "target": target,
            "issued_at": issued, "expires_at": issued + min(60, limit), "max_uses": 1,
            "header": mode == "http" ? header as Any : NSNull(),
        ]
        if let item = leaseItem(meta) { lease["item"] = item }
        return try signedDelivery(lease, value: value, recipient: recipient, signing: signing)
    }

    public func decide(hub: String, computer: String, packet: JSON?, signing: SignKey, encryption: EncKey) async throws {
        var body: JSON = ["approve": packet != nil]
        if let packet {
            body["delivery"] = try delivery(computer: computer, packet: packet, signing: signing, encryption: encryption)
        }
        try Task.checkCancellation()
        _ = try await hubCall(hub, signing, computer, "POST", "/v1/requests/\(id)/mac-decision", body)
    }
}
