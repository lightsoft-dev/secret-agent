// The phone's side of the protocol: the same steps as pwa/phone.js.

import Foundation

public typealias JSON = [String: Any]

private let umkLabel = "secret-agent/umk/v1"
private let ckLabel = "secret-agent/ck/v1\n"
private let secretLabel = "secret-agent/secret/v1\n"
private let deliveryLabel = "secret-agent/delivery/v1\n"
private let depositLabel = "secret-agent/deposit/v1\n"

/// What the phone remembers between launches. No key material is in here.
public struct PhoneState: Codable, Equatable {
    public var hub: String
    public var name: String
    public var vaultLabel: String
    public var hubVaultId: String
    public var deviceId: String
    public var computers: [String: Computer] = [:]
    /// Kept on this phone only: the hub does not learn them and cannot put a key in one.
    /// Optional, so a state saved before groups existed still loads.
    public var groups: [KeyGroup]?

    public struct Computer: Codable, Equatable {
        public var name: String
        public var encPub: String
        public var signPub: String
    }
}

/// Keys that are turned on together for some hours, and the computers that get them.
public struct KeyGroup: Codable, Equatable, Identifiable, Sendable {
    public var id: String, name: String
    public var keys: [String], computers: [String]
    public init(id: String = randomId(), name: String, keys: [String] = [], computers: [String] = []) {
        self.id = id; self.name = name; self.keys = keys; self.computers = computers
    }
}

/// The longest that access opened ahead lasts.
public let maxAheadSecs = 8 * 3600

/// What a computer's pairing code carries.
public struct PairCode: Equatable, Sendable {
    public let name: String, signPub: String, encPub: String, code: String
    public var fingerprint: String { SecretAgentKit.fingerprint(signPub: signPub, encPub: encPub) }
}

public struct Policy {
    public var hosts: [String]
    public var allowRun: Bool
    /// For commands only: the daemon never sends it to a website.
    public var commandsOnly = false
    /// The uses a plain value is stored for.
    public var modes: [String] { commandsOnly ? ["run"] : ["http"] + (allowRun ? ["run"] : []) }
    public var header: String
    public var maxSecs: Int
    /// "login", "totp", "ssh" or "file" for a typed item, with its visible fields. The type then decides the use.
    public var type: String?
    public var fields: [String: String] = [:]
    public init(type: String, fields: [String: String], maxSecs: Int = 3600) {
        self.init(maxSecs: maxSecs)
        self.type = type; self.fields = fields
    }
    public init(hosts: [String] = [], allowRun: Bool = false, header: String = "Authorization: Bearer {}", maxSecs: Int = 3600) {
        self.hosts = hosts; self.allowRun = allowRun; self.header = header; self.maxSecs = maxSecs
    }
}

public enum Choice: Sendable {
    case deny
    case once
    case seconds(Int)
}

func hubCall(_ base: String, _ signKey: SignKey, _ deviceId: String, _ method: String, _ path: String, _ body: JSON? = nil, timeout: TimeInterval = 40) async throws -> JSON {
    let text = body.map { String(decoding: try! JSONSerialization.data(withJSONObject: $0), as: UTF8.self) } ?? ""
    let time = Int(Date().timeIntervalSince1970)
    let message = "secret-agent/request/v1\n\(method)\n\(path)\n\(time)\n\(b64u(sha256(Data(text.utf8))))"
    guard let url = URL(string: base + path) else { throw KitError.message("The hub address is not a URL.") }
    var request = URLRequest(url: url, timeoutInterval: timeout)
    request.httpMethod = method
    request.setValue(deviceId, forHTTPHeaderField: "x-sa-device")
    request.setValue(String(time), forHTTPHeaderField: "x-sa-time")
    request.setValue(b64u(try signKey.sign(Data(message.utf8))), forHTTPHeaderField: "x-sa-sig")
    request.setValue("application/json", forHTTPHeaderField: "content-type")
    if method != "GET" { request.httpBody = Data(text.utf8) }
    let data: Data, response: URLResponse
    do {
        (data, response) = try await URLSession.shared.data(for: request)
    } catch {
        throw KitError.hub(0, "Cannot reach the hub (\(error.localizedDescription)).")
    }
    let json = (try? JSONSerialization.jsonObject(with: data)) as? JSON ?? [:]
    let status = (response as? HTTPURLResponse)?.statusCode ?? 0
    guard (200..<300).contains(status) else { throw KitError.hub(status, json["error"] as? String ?? "The hub answered \(status).") }
    return json
}

/// The user master key, sealed to this device's key. Opening it is what asks for the device unlock.
private func wrapUmk(_ umk: Data, _ encKey: EncKey) throws -> Sealed {
    let inner = canonicalJson(["v": 1, "gate": "none", "umk": b64u(umk)] as JSON)
    return try hpkeSeal(to: b64u(encKey.publicRaw), info: umkLabel, Data(inner.utf8))
}

public final class Phone {
    public private(set) var state: PhoneState
    public let signKey: SignKey
    public let encKey: EncKey
    private let save: (PhoneState) -> Void

    public init(state: PhoneState, signKey: SignKey, encKey: EncKey, save: @escaping (PhoneState) -> Void) {
        self.state = state; self.signKey = signKey; self.encKey = encKey; self.save = save
    }

    public var signPub: String { b64u(signKey.publicRaw) }
    public var encPub: String { b64u(encKey.publicRaw) }

    private static func plain(_ hub: String, _ method: String, _ path: String, _ body: JSON? = nil) async throws -> (Int, JSON) {
        guard let url = URL(string: hub.trimmingCharacters(in: CharacterSet(charactersIn: "/ ")) + path) else { throw KitError.message("The hub address is not a URL.") }
        var request = URLRequest(url: url, timeoutInterval: 20)
        request.httpMethod = method
        if let body {
            request.httpBody = try JSONSerialization.data(withJSONObject: body)
            request.setValue("application/json", forHTTPHeaderField: "content-type")
        }
        let (data, response) = try await URLSession.shared.data(for: request)
        return ((response as? HTTPURLResponse)?.statusCode ?? 0, (try? JSONSerialization.jsonObject(with: data)) as? JSON ?? [:])
    }

    /// Whether a hub asks for an account (an email address and a code) before it makes a vault.
    public static func accountRequired(hub: String) async -> Bool {
        guard let (status, info) = try? await plain(hub, "GET", "/v1/info"), status == 200 else { return false }
        return info["account_required"] as? Bool ?? false
    }

    /// Asks the hub to email a sign-up code. A development hub hands the code back instead.
    public static func sendCode(hub: String, email: String) async throws -> String? {
        let status: Int, reply: JSON
        do { (status, reply) = try await plain(hub, "POST", "/v1/account/start", ["email": email]) } catch { throw KitError.hub(0, "Cannot reach the hub (\(error.localizedDescription)).") }
        guard (200..<300).contains(status) else { throw KitError.hub(status, reply["error"] as? String ?? "The hub answered \(status).") }
        return reply["dev_code"] as? String
    }

    /// Creates a vault. Returns the phone and the recovery code, to show once.
    /// `account` is the email and its code, on a hub that asks for one.
    public static func create(hub: String, name: String, account: (email: String, code: String)? = nil, signKey: SignKey, encKey: EncKey, save: @escaping (PhoneState) -> Void) async throws -> (Phone, String) {
        let hub = hub.trimmingCharacters(in: CharacterSet(charactersIn: "/ "))
        let umk = randomBytes(32), ck = randomBytes(32), code = randomBytes(32), label = randomId()
        var request: JSON = [:]
        if let account { request["email"] = account.email; request["code"] = account.code }
        let made = try await hubCall(hub, signKey, "self", "POST", "/v1/vaults", request.merging([
            "name": name, "sign_pub": b64u(signKey.publicRaw), "enc_pub": b64u(encKey.publicRaw), "label": label,
            "umk_wrap": try wrapUmk(umk, encKey),
            "ck_wrap": try aeadSeal(umk, aad: ckLabel + label, ck),
            "recovery_wrap": try aeadSeal(recoveryKek(code), aad: umkLabel, umk),
            "recovery_verifier": b64u(sha256(recoveryToken(code))),
        ]) { $1 })
        let state = PhoneState(hub: hub, name: name, vaultLabel: label, hubVaultId: made["vault_id"] as? String ?? "", deviceId: made["device_id"] as? String ?? "")
        save(state)
        return (Phone(state: state, signKey: signKey, encKey: encKey, save: save), recoveryText(code))
    }

    /// Takes over a vault on a new phone with the recovery code. Computers join again afterwards.
    public static func restore(hub: String, name: String, recovery: String, signKey: SignKey, encKey: EncKey, save: @escaping (PhoneState) -> Void) async throws -> Phone {
        let hub = hub.trimmingCharacters(in: CharacterSet(charactersIn: "/ "))
        let code = try recoveryParse(recovery)
        let got = try await hubCall(hub, signKey, "self", "POST", "/v1/recover", [
            "token": b64u(recoveryToken(code)), "name": name, "sign_pub": b64u(signKey.publicRaw), "enc_pub": b64u(encKey.publicRaw),
        ])
        guard let wrap = got["recovery_wrap"] as? Boxed, let umk = try? aeadOpen(recoveryKek(code), aad: umkLabel, wrap) else {
            throw KitError.message("The recovery code matched, but it does not open this vault's key.")
        }
        let deviceId = got["device_id"] as? String ?? ""
        _ = try await hubCall(hub, signKey, deviceId, "POST", "/v1/wrap", ["umk_wrap": try wrapUmk(umk, encKey)])
        let state = PhoneState(hub: hub, name: name, vaultLabel: got["label"] as? String ?? "", hubVaultId: got["vault_id"] as? String ?? "", deviceId: deviceId)
        save(state)
        return Phone(state: state, signKey: signKey, encKey: encKey, save: save)
    }

    public func call(_ method: String, _ path: String, _ body: JSON? = nil) async throws -> JSON {
        try await hubCall(state.hub, signKey, state.deviceId, method, path, body)
    }

    public func remote() async throws -> JSON { try await call("GET", "/v1/state") }
    public func events(after: Int, wait: Int = 0) async throws -> [JSON] { try await call("GET", "/v1/events?after=\(after)&wait=\(wait)")["events"] as? [JSON] ?? [] }
    public func revoke(_ what: JSON) async throws { _ = try await call("POST", "/v1/revoke", what) }

    /// Opens the key hierarchy. With a Secure Enclave key this asks for the device unlock.
    func vaultKey(_ remote: JSON, using key: EncKey? = nil) throws -> Data {
        let vault = remote["vault"] as? JSON ?? [:]
        guard let wrap = (vault["umk_wraps"] as? JSON)?[state.deviceId] as? Sealed else { throw KitError.message("The hub has no key for this phone.") }
        guard let innerData = try? hpkeOpen(key ?? encKey, info: umkLabel, wrap),
              let inner = try? JSONSerialization.jsonObject(with: innerData) as? JSON,
              let umk = unb64u(inner["umk"] as? String ?? "") else {
            throw KitError.message("This phone's key does not open the vault. Restore with the recovery code.")
        }
        guard let ckWrap = vault["ck_wrap"] as? Boxed, let ck = try? aeadOpen(umk, aad: ckLabel + state.vaultLabel, ckWrap) else {
            throw KitError.message("The vault key does not open.")
        }
        return ck
    }

    // MARK: computers

    public func invite() -> String {
        let invite: JSON = ["hub": state.hub, "vault_id": state.hubVaultId, "phone_sign_pub": signPub, "phone_enc_pub": encPub]
        return "sa1." + b64u(Data(canonicalJson(invite).utf8))
    }

    /// Call after the user compared fingerprints. The keys are pinned here; later the hub's copy is not trusted.
    public func approveDevice(_ device: JSON) async throws {
        guard let id = device["id"] as? String else { return }
        _ = try await call("POST", "/v1/devices/\(id)/approve", [:])
        state.computers[id] = .init(name: device["name"] as? String ?? "", encPub: device["enc_pub"] as? String ?? "", signPub: device["sign_pub"] as? String ?? "")
        save(state)
    }

    /// Reads the code a computer shows (`secret-agent pair`, or the desktop app).
    public func readPairCode(_ text: String) throws -> PairCode {
        let text = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard text.hasPrefix("sa2."), let data = unb64u(String(text.dropFirst(4))),
              let scan = (try? JSONSerialization.jsonObject(with: data)) as? JSON,
              let hub = scan["hub"] as? String, let name = scan["name"] as? String, let signPub = scan["sign_pub"] as? String,
              let encPub = scan["enc_pub"] as? String, let code = scan["code"] as? String,
              ![hub, name, signPub, encPub, code].contains(where: \.isEmpty) else {
            throw KitError.message("That is not a computer's pairing code.")
        }
        func same(_ u: String) -> String {
            var u = u.trimmingCharacters(in: .whitespaces).lowercased()
            while u.hasSuffix("/") { u.removeLast() }
            return u
        }
        guard same(hub) == same(state.hub) else {
            throw KitError.message("That computer points at another hub (\(hub)). Start it with this vault's hub: \(state.hub)")
        }
        return PairCode(name: String(name.prefix(64)), signPub: signPub, encPub: encPub, code: code)
    }

    /// Pairs the computer whose code was scanned. Its keys came from its own
    /// screen, so they are pinned as scanned; the reply is sealed to them.
    public func pairScanned(_ scan: PairCode) async throws {
        let made = try await call("POST", "/v1/devices", ["name": scan.name, "sign_pub": scan.signPub, "enc_pub": scan.encPub])
        guard let id = made["device_id"] as? String else { throw KitError.message("The hub did not register the computer.") }
        state.computers[id] = .init(name: scan.name, encPub: scan.encPub, signPub: scan.signPub)
        save(state)
        let reply: JSON = ["code": scan.code, "device_id": id, "phone_name": state.name, "phone_sign_pub": signPub, "phone_enc_pub": encPub]
        let sealed = try hpkeSeal(to: scan.encPub, info: "secret-agent/pair/v1", Data(canonicalJson(reply).utf8))
        let rid = b64u(sha256(Data("secret-agent/pair/v1\n\(scan.code)".utf8)))
        _ = try await call("POST", "/v1/pair/\(rid)", ["sealed": sealed])
    }

    public func removeDevice(_ id: String) async throws {
        _ = try await call("POST", "/v1/devices/\(id)/remove", [:])
        state.computers[id] = nil
        for i in (state.groups ?? []).indices { state.groups?[i].computers.removeAll { $0 == id } }
        save(state)
        try? await revoke(["all": true])
    }

    /// Deletes the vault on the hub: every key, computer and record goes, the recovery code stops
    /// working, and on a hub with accounts an account goes with its last vault. The caller then
    /// forgets this phone's keys and state.
    public func deleteVault() async throws {
        _ = try await call("POST", "/v1/vault/delete", ["vault_id": state.hubVaultId])
    }

    public func computerName(_ id: String) -> String { state.computers[id]?.name ?? "an unknown computer" }

    public func keyChanged(_ device: JSON) -> Bool {
        guard device["kind"] as? String == "computer", device["status"] as? String == "active", let id = device["id"] as? String else { return false }
        guard let pinned = state.computers[id] else { return true }
        return pinned.encPub != device["enc_pub"] as? String || pinned.signPub != device["sign_pub"] as? String
    }

    // MARK: secrets

    public static func meta(name: String, policy: Policy, value: Data = Data()) throws -> String {
        guard name.range(of: "^[A-Za-z0-9._-]{1,64}$", options: .regularExpression) != nil else {
            throw KitError.message("A name is 1 to 64 letters, digits, dots, dashes or underscores.")
        }
        if let type = policy.type {
            return canonicalJson(["name": name, "type": type, "fields": try itemFields(type, policy.fields, value: value), "modes": [try itemMode(type)], "hosts": [String](),
                                  "header": "Authorization: Bearer {}", "max_lease_secs": max(1, policy.maxSecs)] as JSON)
        }
        let hosts = policy.hosts.map { $0.trimmingCharacters(in: .whitespaces).lowercased() }.filter { !$0.isEmpty }
        // The default keeps the value away from the agent: the daemon sends it, the agent never holds it.
        let modes = policy.modes
        guard policy.header.contains("{}"), policy.header.contains(":") else { throw KitError.message("The header looks like “Authorization: Bearer {}”.") }
        return canonicalJson(["name": name, "modes": modes, "hosts": hosts, "header": policy.header, "max_lease_secs": max(1, policy.maxSecs)] as JSON)
    }

    public func addSecret(name: String, policy: Policy, value: Data) async throws {
        let meta = try Phone.meta(name: name, policy: policy, value: value)
        let ck = try vaultKey(try await remote())
        _ = try await call("POST", "/v1/secrets", ["id": name, "meta": meta, "box": try aeadSeal(ck, aad: secretLabel + meta, value)])
    }

    public func deleteSecret(_ name: String) async throws {
        _ = try await call("POST", "/v1/secrets/\(name)/delete", [:])
        try? await revoke(["secret_id": name])
        // A new key that takes this name later does not join the group by itself.
        setGroup(nil, of: name)
    }

    // MARK: groups

    public var groups: [KeyGroup] { state.groups ?? [] }

    /// Adds or replaces a group. A key is in one group at most, so its keys leave any other.
    public func save(group: KeyGroup) {
        var all = groups
        for i in all.indices { all[i].keys.removeAll { group.keys.contains($0) } }
        if let i = all.firstIndex(where: { $0.id == group.id }) { all[i] = group } else { all.append(group) }
        state.groups = all
        save(state)
    }

    public func setGroup(_ id: String?, of key: String) {
        var all = groups
        for i in all.indices {
            all[i].keys.removeAll { $0 == key }
            if all[i].id == id { all[i].keys.append(key) }
        }
        state.groups = all
        save(state)
    }

    public func deleteGroup(_ id: String) {
        state.groups = groups.filter { $0.id != id }
        save(state)
    }

    /// A key a computer sealed for this phone.
    public func openDeposit(_ deposit: JSON, using key: EncKey? = nil) throws -> Data {
        guard let sealed = deposit["sealed"] as? Sealed, let value = try? hpkeOpen(key ?? encKey, info: depositLabel + (deposit["name"] as? String ?? ""), sealed) else {
            throw KitError.message("This was not sealed for this phone.")
        }
        return value
    }

    /// Asks the hub to notify this phone through Apple. `sandbox` is true for an app signed for development.
    public func subscribePush(token: Data, sandbox: Bool) async throws {
        let hex = token.map { String(format: "%02x", $0) }.joined()
        _ = try await call("POST", "/v1/push/subscribe", ["apns": ["token": hex, "sandbox": sandbox] as JSON])
    }

    public func unsubscribePush() async throws {
        _ = try await call("POST", "/v1/push/unsubscribe", [:])
    }

    /// The use that waits on a key the same computer has just sent.
    public static func pendingUse(of deposit: JSON, in requests: [JSON]) -> JSON? {
        let time = { (row: JSON) in (row["created"] as? NSNumber)?.intValue ?? 0 }
        return requests.filter {
            $0["computer"] as? String == deposit["computer"] as? String && $0["secret_id"] as? String == deposit["name"] as? String && time($0) >= time(deposit)
        }.min { time($0) < time($1) }
    }

    /// Stores a key a computer sent. `use` is a use of this key that was approved on the same
    /// screen, granted under the same device unlock.
    public func storeDeposit(_ deposit: JSON, policy: Policy, granting use: (request: JSON, choice: Choice)? = nil, using key: EncKey? = nil) async throws {
        let key = key ?? encKey.session(), name = deposit["name"] as? String ?? ""
        let value = try openDeposit(deposit, using: key)
        let metaText = try Phone.meta(name: name, policy: policy, value: value)
        if let use {
            // Checked before anything is stored.
            guard use.request["secret_id"] as? String == name, use.request["computer"] as? String == deposit["computer"] as? String else {
                throw KitError.message("That use is for another key.")
            }
            if let why = refusal(use.request, meta: (try? JSONSerialization.jsonObject(with: Data(metaText.utf8))) as? JSON) { throw KitError.message(why) }
        }
        let ck = try vaultKey(try await remote(), using: key)
        let secret: JSON = ["id": name, "meta": metaText, "box": try aeadSeal(ck, aad: secretLabel + metaText, value)]
        _ = try await call("POST", "/v1/secrets", secret)
        _ = try await call("POST", "/v1/deposits/\(deposit["id"] as? String ?? "")/done", [:])
        guard let use else { return }
        do {
            _ = try await grant(use.request, use.choice, secret: secret, ck: ck)
        } catch {
            throw KitError.message("The key was saved, but this use was not allowed: \(error.localizedDescription)")
        }
    }

    /// Asks for the device unlock once. The key it returns does the work of several steps without asking again.
    public func unlock() async throws -> EncKey {
        let key = encKey.session()
        _ = try vaultKey(try await remote(), using: key)
        return key
    }

    /// Discards a key a computer sent. `request` is a use that cannot go on without it.
    public func rejectDeposit(_ deposit: JSON, refusing request: JSON? = nil) async throws {
        _ = try await call("POST", "/v1/deposits/\(deposit["id"] as? String ?? "")/done", [:])
        if let request {
            _ = try await call("POST", "/v1/requests/\(request["id"] as? String ?? "")/decide", ["approve": false, "note": "The key was not accepted on the phone."])
        }
    }

    // MARK: requests

    /// Why policy forbids a request, or nil.
    public func refusal(_ request: JSON, meta: JSON?) -> String? {
        guard let meta else { return "The secret no longer exists." }
        let mode = request["mode"] as? String ?? "", target = request["target"] as? String ?? ""
        if !(meta["modes"] as? [String] ?? []).contains(mode) { return "This secret's policy does not allow \(mode)." }
        // An empty host list is a key with no destination limit.
        let hosts = meta["hosts"] as? [String] ?? []
        if !["run", "ssh", "otp"].contains(mode), !hosts.isEmpty, !hosts.contains(target) { return "This secret's policy does not allow \(target)." }
        if state.computers[request["computer"] as? String ?? ""] == nil { return "This computer was not approved on this phone." }
        return nil
    }

    /// Returns the lease's expiry, or nil when denied.
    @discardableResult
    public func decide(_ request: JSON, _ choice: Choice) async throws -> Int? {
        let path = "/v1/requests/\(request["id"] as? String ?? "")/decide"
        if case .deny = choice {
            _ = try await call("POST", path, ["approve": false])
            return nil
        }
        let remote = try await remote()
        let secretId = request["secret_id"] as? String ?? ""
        let secret = (remote["secrets"] as? [JSON] ?? []).first { $0["id"] as? String == secretId }
        let metaText = secret?["meta"] as? String ?? ""
        let meta = (try? JSONSerialization.jsonObject(with: Data(metaText.utf8))) as? JSON
        if let why = refusal(request, meta: secret == nil ? nil : meta) {
            // Answer the computer now instead of leaving it waiting.
            _ = try? await call("POST", path, ["approve": false, "note": why])
            throw KitError.message(why)
        }
        return try await grant(request, choice, secret: secret!, ck: try vaultKey(remote))
    }

    /// Requests that one command made together, in their order; any other request is alone.
    /// Only what is the same in everything but the key goes together, whatever the computer claims.
    public static func together(_ requests: [JSON]) -> [[JSON]] {
        var rows: [[JSON]] = [], at: [[String]: Int] = [:]
        for request in requests {
            guard let batch = request["batch"] as? String, !batch.isEmpty else { rows.append([request]); continue }
            let key = [batch] + ["computer", "session", "target", "reason"].map { request[$0] as? String ?? "" }
                + ["\(request["once"] as? Bool ?? false)", "\((request["secs"] as? NSNumber)?.intValue ?? 0)"]
            if let i = at[key], !rows[i].contains(where: { $0["secret_id"] as? String == request["secret_id"] as? String }) { rows[i].append(request) } else {
                at[key] = rows.count
                rows.append([request])
            }
        }
        return rows
    }

    /// Answers the requests one command made together, under one unlock. The command needs all of them,
    /// so every one is checked before any is allowed.
    public func decideAll(_ requests: [(request: JSON, choice: Choice)]) async throws {
        let remote = try await remote()
        let secrets = remote["secrets"] as? [JSON] ?? [], waiting = Set((remote["requests"] as? [JSON] ?? []).compactMap { $0["id"] as? String })
        var secretOf: [String: JSON] = [:]
        for (request, _) in requests {
            let id = request["id"] as? String ?? "", name = request["secret_id"] as? String ?? ""
            guard waiting.contains(id) else { throw KitError.message("The request for \(name) is no longer waiting.") }
            let secret = secrets.first { $0["id"] as? String == name }
            let meta = (secret?["meta"] as? String).flatMap { (try? JSONSerialization.jsonObject(with: Data($0.utf8))) as? JSON }
            if let why = refusal(request, meta: meta) { throw KitError.message("\(name): \(why)") }
            secretOf[id] = secret
        }
        let ck = try vaultKey(remote, using: encKey.session())
        for (request, choice) in requests {
            _ = try await grant(request, choice, secret: secretOf[request["id"] as? String ?? ""]!, ck: ck)
        }
    }

    /// Signs and sends the lease for a request that policy allows.
    private func grant(_ request: JSON, _ choice: Choice, secret: JSON, ck: Data) async throws -> Int {
        let metaText = secret["meta"] as? String ?? "", secretId = request["secret_id"] as? String ?? ""
        let meta = (try? JSONSerialization.jsonObject(with: Data(metaText.utf8))) as? JSON
        let computer = request["computer"] as? String ?? "", mode = request["mode"] as? String ?? ""
        guard let pinned = state.computers[computer] else { throw KitError.message("This computer was not approved on this phone.") }
        let maxSecs = (meta?["max_lease_secs"] as? NSNumber)?.intValue ?? 900
        var once = false, wanted = 300
        if case .once = choice { once = true }
        if case .seconds(let s) = choice { wanted = s }
        let issued = Int(Date().timeIntervalSince1970), secs = max(1, min(wanted, maxSecs))
        var lease: JSON = [
            "lease_id": randomId(), "vault_id": state.vaultLabel, "secret_id": secretId, "computer_id": computer,
            "session_id": request["session"] as? String ?? "", "mode": mode, "target": request["target"] as? String ?? "",
            "issued_at": issued, "expires_at": issued + secs, "max_uses": once ? 1 : NSNull(),
            "header": mode == "http" ? (meta?["header"] as? String ?? "Authorization: Bearer {}") : NSNull(),
        ]
        // Signed with the lease, so the computer takes the host and user from here and not from the hub.
        if let item = leaseItem(meta) { lease["item"] = item }
        guard let box = secret["box"] as? Boxed, let value = try? aeadOpen(ck, aad: secretLabel + metaText, box) else {
            throw KitError.message("The stored secret does not open: its policy was changed outside this phone.")
        }
        // Sealed to the key pinned when the computer was approved, with the lease bound in, then signed.
        let delivery = try signedDelivery(lease, value: value, recipient: pinned.encPub, signing: signKey)
        _ = try await call("POST", "/v1/requests/\(request["id"] as? String ?? "")/decide", ["approve": true, "delivery": delivery])
        return issued + secs
    }
}

// MARK: - access opened ahead

extension Phone {
    /// Opens keys to computers before any request, under one device unlock. Every agent there can
    /// then use them for what each key's policy allows. The time is the owner's own choice here, not
    /// an agent's wish, so the key's usual limit does not shorten it.
    /// Access in `current` to the same key on the same computer is replaced.
    public func openAhead(_ names: [String], on computers: [String], secs: Int, replacing current: [LiveLease] = []) async throws {
        let remote = try await remote()
        let stored = remote["secrets"] as? [JSON] ?? []
        let ck = try vaultKey(remote)
        // Everything is sealed before anything is sent, so a key that does not open stops them all.
        var deliveries: [JSON] = []
        for name in names {
            guard let secret = stored.first(where: { $0["id"] as? String == name }), let metaText = secret["meta"] as? String else { throw KitError.message("\(name) no longer exists.") }
            guard let box = secret["box"] as? Boxed, let value = try? aeadOpen(ck, aad: secretLabel + metaText, box),
                  let meta = (try? JSONSerialization.jsonObject(with: Data(metaText.utf8))) as? JSON, meta["name"] as? String == name else {
                throw KitError.message("\(name) does not open: its policy was changed outside this phone.")
            }
            for computer in computers {
                guard let pinned = state.computers[computer] else { throw KitError.message("This computer was not approved on this phone.") }
                for mode in meta["modes"] as? [String] ?? [] where ["http", "run", "ssh", "otp"].contains(mode) {
                    let issued = Int(Date().timeIntervalSince1970)
                    var lease: JSON = [
                        "lease_id": randomId(), "vault_id": state.vaultLabel, "secret_id": name, "computer_id": computer,
                        "session_id": "", "mode": mode, "target": "", "ahead": true,
                        "issued_at": issued, "expires_at": issued + max(1, min(secs, maxAheadSecs)), "max_uses": NSNull(), "header": NSNull(),
                    ]
                    if mode == "http" {
                        lease["header"] = meta["header"] as? String ?? "Authorization: Bearer {}"
                        lease["hosts"] = meta["hosts"] as? [String] ?? []
                    }
                    if let item = leaseItem(meta) { lease["item"] = item }
                    deliveries.append(try signedDelivery(lease, value: value, recipient: pinned.encPub, signing: signKey))
                }
            }
        }
        for (sent, delivery) in deliveries.enumerated() {
            do {
                _ = try await call("POST", "/v1/access", ["delivery": delivery])
            } catch KitError.hub(404, "no such endpoint") {
                throw KitError.message("This hub cannot open keys ahead of time yet. Update the hub first.")
            } catch {
                throw KitError.message(sent == 0 ? error.localizedDescription : "Only some of the access was turned on: \(error.localizedDescription)")
            }
        }
        for old in current where old.ahead && names.contains(old.secret) && computers.contains(old.computer) { try await end(old) }
    }

    public func end(_ lease: LiveLease) async throws {
        for id in lease.ids { try await revoke(["lease_id": id]) }
    }
}

func signedDelivery(_ lease: JSON, value: Data, recipient: String, signing: SignKey) throws -> JSON {
    let info = deliveryLabel + canonicalJson(lease)
    let sealed = try hpkeSeal(to: recipient, info: info, value)
    let digest = sha256(Data("\(sealed["enc"]!).\(sealed["ct"]!)".utf8))
    let signature = b64u(try signing.sign(Data(info.utf8) + Data("\n".utf8) + digest))
    return ["lease": lease, "sealed": sealed, "signature": signature]
}

/// A short description of a value for the user to compare: never the value.
public func valueHint(_ bytes: Data) -> String {
    let s = Array(String(decoding: bytes, as: UTF8.self))
    return "\(s.count) characters" + (s.count > 8 ? ", ends in \(String(s.suffix(4)))" : "")
}

public struct LiveLease: Identifiable {
    public let id: String
    public var secret: String, computer: String, mode: String, target: String, session: String
    public var issuedAt: Int, expiresAt: Int
    public var maxUses: Int?
    public var uses = 0
    public var last = ""
    /// Opened on this phone before any request, for every agent on the computer.
    public var ahead = false
    public var hosts: [String] = []
    /// More than one when a key's uses were opened together.
    public var ids: [String]
}

/// One row for each key opened ahead on a computer, whatever its number of uses. Other leases stay as they are.
public func grouped(_ leases: [LiveLease]) -> [LiveLease] {
    var rows: [LiveLease] = []
    for lease in leases {
        guard lease.ahead, let i = rows.firstIndex(where: { $0.ahead && $0.secret == lease.secret && $0.computer == lease.computer }) else { rows.append(lease); continue }
        rows[i].ids += lease.ids
        rows[i].uses += lease.uses
        rows[i].mode += " / " + lease.mode
        rows[i].hosts += lease.hosts
        // The row lasts as long as any of its access does.
        rows[i].expiresAt = max(rows[i].expiresAt, lease.expiresAt)
        if !lease.last.isEmpty { rows[i].last = lease.last }
    }
    return rows
}

/// The leases that are live now, worked out from the vault's event log.
public func liveLeases(_ events: [JSON], now: Int = Int(Date().timeIntervalSince1970)) -> [LiveLease] {
    var live: [String: LiveLease] = [:], order: [String] = []
    let str = { (e: JSON, k: String) in e[k] as? String ?? "" }
    let int = { (e: JSON, k: String) in (e[k] as? NSNumber)?.intValue }
    for e in events {
        let id = str(e, "lease_id")
        switch str(e, "type") {
        case "request_approved" where !id.isEmpty, "access_opened" where !id.isEmpty:
            live[id] = LiveLease(id: id, secret: str(e, "secret_id"), computer: str(e, "computer"), mode: str(e, "mode"), target: str(e, "target"), session: str(e, "session"),
                                 issuedAt: int(e, "at") ?? 0, expiresAt: int(e, "expires_at") ?? 0, maxUses: int(e, "max_uses"),
                                 ahead: str(e, "type") == "access_opened", hosts: e["hosts"] as? [String] ?? [], ids: [id])
            order.append(id)
        case "lease_used":
            if var l = live[id] {
                l.uses += 1; l.last = str(e, "detail")
                live[id] = (l.maxUses.map { l.uses >= $0 } ?? false) ? nil : l
            }
        case "lease_ended": live[id] = nil
        case "lease_revoked":
            for (k, l) in live where e["all"] as? Bool == true || str(e, "secret_id") == l.secret || (!id.isEmpty && k.hasPrefix(id)) { live[k] = nil }
        case "secret_deleted":
            for (k, l) in live where l.secret == str(e, "secret_id") { live[k] = nil }
        case "device_removed":
            for (k, l) in live where l.computer == str(e, "device") { live[k] = nil }
        default: break
        }
    }
    return order.compactMap { live[$0] }.filter { $0.expiresAt > now }
}
