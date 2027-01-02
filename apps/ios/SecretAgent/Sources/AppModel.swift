import Foundation
import SecretAgentKit
import SwiftUI

extension SecretAgentKit.Phone: @unchecked Swift.Sendable {}

/// The current route owns the entire stack, including where a native back gesture returns.
enum Route: Hashable {
    case post, access(String), accessAll(String), pairing(String, fromRoster: Bool = false), incoming(String)
    case group(String, adding: String? = nil), keys, newKey, roster, invite(String), journal, settings
    case scan(fromHome: Bool = false), scanned(PairCode, fromHome: Bool = false), macApproval(MacApprovalCode, fromHome: Bool = false)

    var path: [Route] {
        switch self {
        case .post: return []
        case .newKey: return [.keys, self]
        case .invite, .pairing(_, true), .scan(false): return [.roster, self]
        case .scanned(_, let home), .macApproval(_, let home): return Route.scan(fromHome: home).path + [self]
        default: return [self]
        }
    }

    var title: String {
        switch self {
        case .post: return "Secret Agent"
        case .access, .accessAll: return "Access request"
        case .pairing: return "Compare fingerprints"
        case .incoming: return "Incoming key"
        case .group: return "Key group"
        case .keys: return "Key inventory"
        case .newKey: return "New vault key"
        case .roster: return "Device roster"
        case .scan: return "Scan a computer’s code"
        case .scanned: return "Pair this computer?"
        case .macApproval: return "Mac approval"
        case .invite: return "Pair a computer"
        case .journal: return "Event journal"
        case .settings: return "Phone settings"
        }
    }

    // The kit's scan values are Equatable. Keep full equality and hash their identifying fields.
    func hash(into hasher: inout Hasher) {
        hasher.combine(title)
        switch self {
        case .access(let id), .accessAll(let id), .pairing(let id, _), .incoming(let id): hasher.combine(id)
        case .scanned(let code, _): hasher.combine(code.code)
        case .macApproval(let code, _): hasher.combine(code.computer)
        case .group(let id, let key): hasher.combine(id); hasher.combine(key)
        default: break
        }
    }
}

/// A destructive change waits on its own screen until it is confirmed.
struct Confirm {
    let from: Route
    let heading: String, detail: String, label: String, done: String
    let destroys: Bool
    let work: @Sendable (Phone?) async throws -> Void
}

@MainActor
final class AppModel: ObservableObject {
    @Published var phone: Phone?
    @Published var remote: JSON?
    @Published var events: [JSON] = []
    @Published var recovery: String?
    @Published var message = ""
    @Published private(set) var messageOK = false
    @Published private(set) var connectionProblem: String?
    private var dismissMessage: Task<Void, Never>?
    @Published var busy = false
    @Published var now = Date()
    @Published var route: Route = .post
    /// Requests and keys already decided here. They leave home at once, before the hub's next answer.
    @Published private(set) var handled = Set<String>()
    @Published var confirm: Confirm?
    private var following = false

    init() {
        if let state = KeyStore.loadState(), let (sign, enc) = try? KeyStore.keys() {
            phone = Phone(state: state, signKey: sign, encKey: enc, save: KeyStore.saveState)
        }
        // Arguments for UI tests and screenshots only: a fresh start, and a prefilled hub address.
        if CommandLine.arguments.contains("-reset") { KeyStore.wipe(); phone = nil }
    }

    var presetHub: String {
        guard let i = CommandLine.arguments.firstIndex(of: "-hub"), CommandLine.arguments.count > i + 1 else { return "" }
        return CommandLine.arguments[i + 1]
    }

    func list(_ key: String) -> [JSON] { remote?[key] as? [JSON] ?? [] }
    var pendingDevices: [JSON] { list("devices").filter { $0["status"] as? String == "pending" } }
    var waitingCount: Int { pendingDevices.count + list("deposits").count + list("requests").count }

    func start() {
        Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in Task { @MainActor in self?.now = Date() } }
        Task {
            await refresh(); follow()
            #if DEBUG
            await debugScript()
            #endif
        }
    }

    #if DEBUG
    /// Launch arguments that stand in for taps when the Simulator is driven from a script:
    /// `-autosetup` creates a vault on the `-hub` address, `-decide` accepts the oldest waiting item,
    /// `-open post|review|keys|roster|journal|settings|delete` picks the first screen (`delete`: the confirmation),
    /// `-deletevault` deletes the vault the way the confirmation button does.
    private func debugScript() async {
        let args = CommandLine.arguments
        if args.contains("-autosetup"), phone == nil {
            setUp(hub: presetHub, name: "Test phone", recoveryCode: nil)
            while phone == nil || busy { try? await Task.sleep(nanoseconds: 200_000_000) }
            if let invite = phone?.invite() { print("INVITE \(invite)") }
        }
        if args.contains("-skiprecovery") { recovery = nil }
        if args.contains("-decide"), let phone, let next = queue.first {
            switch next.route {
            case .pairing(let id, _): if let d = pendingDevices.first(where: { $0["id"] as? String == id }) { try? await phone.approveDevice(d) }
            case .access(let id): if let r = list("requests").first(where: { $0["id"] as? String == id }) { _ = try? await phone.decide(r, .seconds(900)) }
            case .accessAll: try? await phone.decideAll(next.requests.map { ($0, .seconds(900)) })
            case .incoming(let id):
                if let d = list("deposits").first(where: { $0["id"] as? String == id }) {
                    let suggested = d["suggested"] as? JSON ?? [:]
                    let policy = (suggested["type"] as? String).map { Policy(type: $0, fields: suggested["fields"] as? [String: String] ?? [:]) }
                        ?? Policy(hosts: suggested["hosts"] as? [String] ?? [])
                    try? await phone.storeDeposit(d, policy: policy)
                }
            default: break
            }
            await refresh()
            print("DECIDED")
        }
        if let i = args.firstIndex(of: "-paircode"), args.count > i + 1, let phone, let code = try? phone.readPairCode(args[i + 1]) {
            route = .scanned(code)
            if args.contains("-decide") { try? await phone.pairScanned(code); await refresh(); route = .roster; print("PAIRED") }
            return
        }
        if args.contains("-deletevault"), phone != nil {
            askDeleteVault()
            if let confirm { act(done: confirm.done, then: confirm.from, confirm.work) }
            while busy || phone != nil { try? await Task.sleep(nanoseconds: 200_000_000) }
            print("DELETED")
            return
        }
        if let i = args.firstIndex(of: "-open"), args.count > i + 1 {
            switch args[i + 1] {
            case "review": if let next = queue.first { route = next.route }
            case "group": route = .group("")
            case "keys": route = .keys
            case "roster": route = .roster
            case "scan": route = .scan()
            case "journal": route = .journal
            case "settings": route = .settings
            case "delete": route = .settings; askDeleteVault()
            default: route = .post
            }
        }
    }
    #endif

    func refresh() async {
        guard let phone else { return }
        do {
            async let r = phone.remote()
            async let e = newEvents(phone)
            let (state, new) = try await (r, e)
            guard self.phone === phone else { return }
            remote = state
            // Another refresh may have added some of these meanwhile.
            let last = events.last.map(sequence) ?? 0
            events += new.filter { sequence($0) > last }
            connectionProblem = nil
        } catch {
            if remote == nil { connectionProblem = error.localizedDescription }
            else { notify(error.localizedDescription) }
        }
    }

    private func sequence(_ event: JSON) -> Int { (event["seq"] as? NSNumber)?.intValue ?? 0 }

    /// What the hub recorded since the last refresh. It answers with 500 events at most.
    private func newEvents(_ phone: Phone) async throws -> [JSON] {
        var new: [JSON] = [], after = events.last.map(sequence) ?? 0
        while true {
            let page = try await phone.events(after: after)
            new += page
            guard page.count >= 500, let last = page.last else { return new }
            after = sequence(last)
        }
    }

    func changeGroups(_ change: (Phone) -> Void) {
        guard let phone else { return }
        objectWillChange.send()
        change(phone)
    }

    /// The computers that can be given access: paired here, active, and with the keys pinned here.
    var computers: [JSON] {
        list("devices").filter {
            $0["kind"] as? String == "computer" && $0["status"] as? String == "active" && $0["admitted"] as? Bool != false
                && phone?.state.computers[$0["id"] as? String ?? ""] != nil && phone?.keyChanged($0) == false
        }
    }

    func notify(_ text: String, success: Bool = false) {
        dismissMessage?.cancel()
        messageOK = success
        message = text
        guard !text.isEmpty else { return }
        UIAccessibility.post(notification: .announcement, argument: text)
        if success {
            dismissMessage = Task { [weak self] in
                guard (try? await Task.sleep(for: .seconds(4))) != nil else { return }
                self?.message = ""
            }
        }
    }

    /// An alert was tapped: shows the oldest waiting item, or the journal for a key's use, unless a decision is already on screen.
    func openFromAlert() {
        Task {
            await refresh()
            Alerts.shared.tapped = false
            guard route == .post, confirm == nil, recovery == nil else { return }
            if Alerts.shared.tappedUse { route = .journal } else if let next = queue.first { route = next.route }
        }
    }

    private func follow() {
        guard !following, phone != nil else { return }
        following = true
        Task {
            var after = (events.last?["seq"] as? NSNumber)?.intValue ?? 0
            while let phone {
                do {
                    let new = try await phone.events(after: after, wait: 25)
                    if let last = (new.last?["seq"] as? NSNumber)?.intValue {
                        after = last
                        if !busy { await refresh() }
                    }
                } catch {
                    try? await Task.sleep(nanoseconds: 4_000_000_000)
                }
            }
            following = false
        }
    }

    /// Runs an action off the main thread (the device unlock blocks while it is on screen), then refreshes.
    func act(done: String = "", then: Route? = nil, feedback: UINotificationFeedbackGenerator.FeedbackType? = nil, handling: [String] = [], _ work: @escaping @Sendable (Phone?) async throws -> Void) {
        guard !busy else { return }
        busy = true
        message = ""
        let phone = phone
        Task.detached {
            var text = done, ok = true
            do { try await work(phone) } catch { text = error.localizedDescription; ok = false }
            await MainActor.run { [text, ok] in
                if ok { self.handled.formUnion(handling) }
                self.busy = false
                self.notify(text, success: ok)
                if ok, let feedback { UINotificationFeedbackGenerator().notificationOccurred(feedback) }
                if ok, let then { self.confirm = nil; self.route = then }
            }
            await self.refresh()
            await MainActor.run { self.follow() }
        }
    }

    /// Asks to delete the vault. Once confirmed, the hub erases it, then this phone forgets its keys
    /// and state and starts over at setup.
    func askDeleteVault() {
        ask("Delete this vault?",
            "Every key, paired computer, lease and event of this vault is erased from the hub and from this phone, and every computer " +
            "loses access at once. The recovery code will not bring it back.",
            "Delete the vault for good", done: "The vault was deleted from the hub and from this phone.", from: .post) { [weak self] phone in
            try await phone?.deleteVault()
            KeyStore.wipe()
            await self?.forgetVault()
        }
    }

    private func forgetVault() {
        Alerts.shared.forget()
        phone = nil
        remote = nil
        connectionProblem = nil
        events = []
        recovery = nil
    }

    func setUp(hub: String, name: String, recoveryCode: String?, account: (email: String, code: String)? = nil) {
        act { _ in
            guard hub.hasPrefix("http://") || hub.hasPrefix("https://") else { throw KitError.message("The hub address starts with https://") }
            let (sign, enc) = try KeyStore.keys()
            if let recoveryCode {
                let phone = try await Phone.restore(hub: hub, name: name, recovery: recoveryCode, signKey: sign, encKey: enc, save: KeyStore.saveState)
                await MainActor.run { self.phone = phone }
            } else {
                let (phone, code) = try await Phone.create(hub: hub, name: name, account: account, signKey: sign, encKey: enc, save: KeyStore.saveState)
                await MainActor.run { self.phone = phone; self.recovery = code }
            }
        }
    }
}
