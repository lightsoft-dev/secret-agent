import AppKit
import CryptoKit
import LocalAuthentication
import SecretAgentKit

/// Decode only inventory fields. Never keep the raw daemon response in view state.
struct KeySummary: Identifiable, Equatable {
    let id: String
    let hosts: [String], modes: [String], seconds: Int

    func matches(_ query: String) -> Bool {
        let term = query.trimmingCharacters(in: .whitespacesAndNewlines)
        return term.isEmpty || id.localizedCaseInsensitiveContains(term)
            || hosts.contains { $0.localizedCaseInsensitiveContains(term) }
    }

    var duration: String {
        if seconds >= 3600 && seconds % 3600 == 0 { return "\(seconds / 3600) h" }
        if seconds >= 60 && seconds % 60 == 0 { return "\(seconds / 60) min" }
        return "\(seconds) s"
    }

    init?(_ item: JSON) {
        guard let name = item["name"] as? String, !name.isEmpty,
              let hosts = item["hosts"] as? [String], let modes = item["modes"] as? [String],
              let seconds = item["max_lease_secs"] as? Int else { return nil }
        id = name
        self.hosts = hosts
        self.modes = modes
        self.seconds = seconds
    }
}

/// The opaque key representations are usable only by this Mac's Secure Enclave.
/// Neither the phone's private keys nor the vault key are persisted here.
private struct MacKeys: Codable {
    let signing, encryption: Data
    let signPub, encPub: String

    static func create(for id: String, context: LAContext) throws -> MacApprovalCode {
        guard SecureEnclave.isAvailable, let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], nil
        ) else { throw KitError.message("Local approval requires a Mac with a Secure Enclave.") }
        let sign = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access, authenticationContext: context)
        let enc = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access, authenticationContext: context)
        let keys = MacKeys(signing: sign.dataRepresentation, encryption: enc.dataRepresentation,
                           signPub: b64u(sign.publicKey.x963Representation), encPub: b64u(enc.publicKey.x963Representation))
        UserDefaults.standard.set(try JSONEncoder().encode(keys), forKey: "mac-approval." + id)
        return MacApprovalCode(computer: id, signing: keys.signPub, encryption: keys.encPub)
    }

    static func load(_ id: String) -> Self? {
        UserDefaults.standard.data(forKey: "mac-approval." + id).flatMap { try? JSONDecoder().decode(Self.self, from: $0) }
    }

    func open(context: LAContext) throws -> (SignKey, EncKey) {
        let sign = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: signing, authenticationContext: context)
        let enc = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: encryption, authenticationContext: context)
        return (EnclaveSignKey(sign), EnclaveEncKey(enc))
    }
}

@MainActor
final class MacVault: ObservableObject {
    @Published private(set) var keys: [KeySummary] = []
    @Published private(set) var unlocked = false
    @Published private(set) var code: MacApprovalCode?
    @Published private(set) var busy = false
    @Published private(set) var message = ""
    @Published private(set) var enabled = false
    @Published private(set) var supported = false
    @Published private(set) var missingKeys = false
    @Published private(set) var requests: [MacRequest] = []

    private var device = "", hub = "", signer = ""
    private static let lockInterval: TimeInterval = 120
    private var expires = Date.distantPast
    private var context: LAContext?
    private var task: Task<Void, Never>?

    private let authenticate: (LAContext, String) async throws -> Bool
    private let inventory: () async -> JSON

    init(authenticate: @escaping (LAContext, String) async throws -> Bool = { context, reason in
        try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
    }, inventory: @escaping () async -> JSON = {
        await Task.detached { Agent.rpc(["op": "ls"]) }.value
    }) {
        self.authenticate = authenticate
        self.inventory = inventory
    }

    func sync(_ status: JSON) {
        let active = status["ok"] as? Bool == true && status["enrollment"] as? String == "active"
        let next = active ? status["device_id"] as? String ?? "" : ""
        let url = status["hub"] as? String ?? ""
        let approval = status["mac_signer"] as? String ?? ""
        if device != next || hub != url || (!signer.isEmpty && signer != approval) {
            lock()
        }
        device = next
        hub = url
        signer = approval
        supported = active && SecureEnclave.isAvailable && status["mac_supported"] as? Bool == true
        enabled = supported && !signer.isEmpty && MacKeys.load(device)?.signPub == signer
        missingKeys = active && !signer.isEmpty && !enabled
        if enabled || !supported { code = nil }
        requests = active ? (status["waiting"] as? [JSON] ?? []).compactMap(MacRequest.init) : []
    }

    func tick(_ now: Date) {
        if unlocked && now >= expires { lock() }
    }

    func remaining(at date: Date) -> TimeInterval {
        // The last timer tick may predate authentication by a fraction of a second.
        unlocked ? min(Self.lockInterval, max(0, expires.timeIntervalSince(date))) : 0
    }

    // Older daemons and requests without a valid local nonce still appear as phone-only.
    func localRequest(for waiting: Waiting) -> MacRequest? {
        guard enabled else { return nil }
        return requests.first {
            $0.id == waiting.id && $0.secret == waiting.secret && $0.mode == waiting.mode
                && $0.target == waiting.target && $0.session == waiting.session
        }
    }

    func lock() {
        task?.cancel()
        task = nil
        context?.invalidate()
        context = nil
        unlocked = false
        code = nil
        keys = []
        busy = false
        message = ""
    }

    private func perform(reason: String, _ work: @escaping (LAContext) async throws -> Void) {
        guard !busy, !device.isEmpty else { return }
        let auth = LAContext()
        auth.touchIDAuthenticationAllowableReuseDuration = 0
        context = auth
        busy = true
        message = ""
        task = Task {
            defer {
                auth.invalidate()
                if context === auth {
                    context = nil
                    busy = false
                    task = nil
                }
            }
            do {
                guard try await authenticate(auth, reason) else {
                    throw KitError.message("Authentication was not completed.")
                }
                try Task.checkCancellation()
                try await work(auth)
            } catch {
                if !Task.isCancelled { message = "Action stopped. " + error.localizedDescription }
            }
        }
    }

    func unlock() {
        perform(reason: "View the key names and access policies for this Mac.") { _ in
            let reply = await self.inventory()
            try Task.checkCancellation()
            guard reply["ok"] as? Bool == true, let rows = reply["secrets"] as? [JSON] else {
                throw KitError.message("Unable to load keys. Check the hub connection.")
            }
            let entries = rows.compactMap(KeySummary.init)
            guard entries.count == rows.count else { throw KitError.message("The hub returned an invalid key policy.") }
            self.keys = entries.sorted { $0.id < $1.id }
            self.expires = Date().addingTimeInterval(Self.lockInterval)
            self.unlocked = true
        }
    }

    func beginSetup() {
        guard unlocked, supported, signer.isEmpty, code == nil else { return }
        perform(reason: "Create keys for local approval on this Mac.") { auth in
            guard self.signer.isEmpty else { throw KitError.message("Check the existing Mac approval on your phone.") }
            self.code = try MacKeys.create(for: self.device, context: auth)
        }
    }

    func decide(_ request: MacRequest, approve: Bool) {
        guard unlocked, enabled, requests.contains(request), let handles = MacKeys.load(device),
              handles.signPub == signer else { return }
        let action = approve ? "Allow one use of" : "Deny access to"
        perform(reason: "\(action) \(request.secret) on this Mac.") { context in
            let packet: JSON?
            if approve {
                let response = await Task.detached {
                    Agent.rpc(["op": "mac-key", "id": request.id, "mac_nonce": request.nonce])
                }.value
                guard response["ok"] as? Bool == true else { throw KitError.message("This request or grant is no longer available.") }
                packet = response
            } else { packet = nil }
            try Task.checkCancellation()
            guard self.unlocked, Date() < self.expires, self.enabled, self.requests.contains(request) else {
                throw KitError.message("This request has expired.")
            }
            let (signing, encryption) = try handles.open(context: context)
            try await request.decide(hub: self.hub, computer: self.device, packet: packet, signing: signing, encryption: encryption)
            try Task.checkCancellation()
            self.requests.removeAll { $0 == request }
            self.message = approve ? "Approved one use." : "Request denied."
        }
    }
}
