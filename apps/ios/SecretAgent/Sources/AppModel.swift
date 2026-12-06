import Foundation
import SecretAgentKit
import SwiftUI

extension Phone: @unchecked Sendable {}

@MainActor
final class AppModel: ObservableObject {
    @Published var phone: Phone?
    @Published var remote: JSON?
    @Published var events: [JSON] = []
    @Published var recovery: String?
    @Published var message = ""
    @Published var messageOK = false
    @Published var busy = false
    @Published var now = Date()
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
        Task { await refresh(); follow() }
    }

    func refresh() async {
        guard let phone else { return }
        do {
            async let r = phone.remote()
            async let e = phone.events(after: 0)
            (remote, events) = try await (r, e)
        } catch {
            message = error.localizedDescription
            messageOK = false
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
    func act(done: String = "", _ work: @escaping @Sendable (Phone?) async throws -> Void) {
        guard !busy else { return }
        busy = true
        message = ""
        let phone = phone
        Task.detached {
            var text = done, ok = true
            do { try await work(phone) } catch { text = error.localizedDescription; ok = false }
            await MainActor.run {
                self.busy = false
                self.message = text
                self.messageOK = ok
            }
            await self.refresh()
            await MainActor.run { self.follow() }
        }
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
