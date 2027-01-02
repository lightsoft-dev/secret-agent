import Foundation
import ServiceManagement

/// Talks to the bundled daemon. Approval keys stay separate in MacVault.
enum Agent {
    static var binary: URL? {
        if let override = ProcessInfo.processInfo.environment["SECRET_AGENT_BIN"] { return URL(fileURLWithPath: override) }
        if let bundled = Bundle.main.url(forAuxiliaryExecutable: "secret-agent") { return bundled }
        return nil
    }

    /// Runs the binary and returns (exit code, stdout, stderr).
    static func run(_ arguments: [String], input: String? = nil) -> (Int32, String, String) {
        guard let binary else { return (127, "", "The secret-agent binary is missing from the app.") }
        let process = Process()
        process.executableURL = binary
        process.arguments = arguments
        let (out, err, inPipe) = (Pipe(), Pipe(), Pipe())
        process.standardOutput = out
        process.standardError = err
        process.standardInput = inPipe
        do { try process.run() } catch { return (127, "", error.localizedDescription) }
        if let input { inPipe.fileHandleForWriting.write(Data(input.utf8)) }
        try? inPipe.fileHandleForWriting.close()
        let stdout = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        let stderr = String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()
        return (process.terminationStatus, stdout, stderr)
    }

    static func rpc(_ request: [String: Any]) -> [String: Any] {
        guard let body = try? JSONSerialization.data(withJSONObject: request) else { return ["ok": false, "error": "bad request"] }
        let (_, stdout, stderr) = run(["rpc"], input: String(decoding: body, as: UTF8.self))
        guard let reply = try? JSONSerialization.jsonObject(with: Data(stdout.utf8)) as? [String: Any] else {
            return ["ok": false, "error": stderr.isEmpty ? "The daemon did not answer." : stderr.trimmingCharacters(in: .whitespacesAndNewlines)]
        }
        return reply
    }
}

struct Lease: Identifiable {
    let id: String
    let secret: String, mode: String, target: String, session: String
    let issuedAt: Double, expiresAt: Double
    let uses: Int
    let maxUses: Int?

    /// What a lease reaches. One opened ahead on the phone has no single target.
    static func target(_ row: [String: Any]) -> String {
        guard row["ahead"] as? Bool == true else { return row["target"] as? String ?? "" }
        guard row["mode"] as? String == "http" else { return "Any command" }
        let hosts = row["hosts"] as? [String] ?? []
        return hosts.isEmpty ? "Any host" : hosts.joined(separator: ", ")
    }

    func active(at date: Date) -> Bool {
        expiresAt > date.timeIntervalSince1970 && (maxUses.map { uses < $0 } ?? true)
    }

    func fractionLeft(at date: Date) -> Double {
        min(1, max(0, (expiresAt - date.timeIntervalSince1970) / max(1, expiresAt - issuedAt)))
    }
}

struct Waiting: Identifiable {
    let id: String
    let secret: String, mode: String, target: String, session: String
    let asksFor: String
    var reason = ""
}

enum Pairing: Equatable {
    case idle, starting, showing(String, until: Date), expired

    func remaining(at date: Date) -> TimeInterval {
        guard case let .showing(_, until) = self else { return 0 }
        return max(0, until.timeIntervalSince(date))
    }
}

@MainActor
final class Model: ObservableObject {
    enum Enrollment: Equatable { case unknown, notEnrolled, pending, awaitingHost, active, removed, unreachable }

    @Published var enrollment: Enrollment = .unknown
    @Published var computer = ""
    @Published var deviceId = ""
    // Keep the form and deadline across menu closings. A retry must use the same hub.
    static let defaultHub = "https://secret-agent.dev"
    @Published var pairingName = Host.current().localizedName ?? "Mac"
    @Published var pairingHub = Model.defaultHub
    @Published var pairState: Pairing = .idle
    var pairCode: String {
        if case let .showing(code, _) = pairState { return code }
        return ""
    }
    private var pairing: Process?
    @Published var hub = ""
    @Published var leases: [Lease] = []
    var activeLeases: [Lease] { leases.filter { $0.active(at: now) } }
    @Published var waiting: [Waiting] = []
    @Published var message = ""
    @Published var messageIsError = false
    @Published var busy = false
    @Published var now = Date()
    @Published var fingerprint = UserDefaults.standard.string(forKey: "fingerprint") ?? ""
    @Published var launchAtLogin = SMAppService.mainApp.status == .enabled

    let vault = MacVault()
    private var timer: Timer?
    private var refreshing = false

    func start() {
        refresh()
        guard timer == nil else { return }
        let ticker = Timer(timeInterval: 1, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.tick(Date())
                if Int(self.now.timeIntervalSince1970) % 2 == 0 { self.refresh() }
            }
        }
        // Keep the display lock running while menus or scrollbars are tracking.
        RunLoop.main.add(ticker, forMode: .common)
        timer = ticker
    }

    func tick(_ date: Date) {
        now = date
        vault.tick(date)
        if case .showing = pairState, pairState.remaining(at: date) == 0 {
            cancelPairing()
            pairState = .expired
        }
    }

    func refresh() {
        guard !refreshing else { return }
        refreshing = true
        Task.detached {
            let reply = Agent.rpc(["op": "status"])
            await MainActor.run { self.apply(reply) }
        }
    }

    private func apply(_ reply: [String: Any]) {
        refreshing = false
        vault.sync(reply)
        guard reply["ok"] as? Bool == true else {
            let code = reply["code"] as? Int
            enrollment = code == 78 ? .notEnrolled : .unreachable
            leases = []
            waiting = []
            return
        }
        computer = reply["computer"] as? String ?? ""
        deviceId = reply["device_id"] as? String ?? ""
        hub = reply["hub"] as? String ?? ""
        if let print = reply["fingerprint"] as? String { fingerprint = print }
        switch reply["enrollment"] as? String {
        case "active": enrollment = .active
        case "pending": enrollment = .pending
        case "waiting for the hub's host": enrollment = .awaitingHost
        case "not enrolled": enrollment = .removed
        default: enrollment = .unreachable
        }
        leases = (reply["leases"] as? [[String: Any]] ?? []).map {
            Lease(id: $0["lease_id"] as? String ?? UUID().uuidString, secret: $0["secret"] as? String ?? "", mode: $0["mode"] as? String ?? "",
                  target: Lease.target($0), session: $0["ahead"] as? Bool == true ? "Any agent, opened ahead on the phone" : $0["session"] as? String ?? "",
                  issuedAt: ($0["issued_at"] as? NSNumber)?.doubleValue ?? 0, expiresAt: ($0["expires_at"] as? NSNumber)?.doubleValue ?? 0,
                  uses: ($0["uses"] as? NSNumber)?.intValue ?? 0, maxUses: ($0["max_uses"] as? NSNumber)?.intValue)
        }
        waiting = (reply["waiting"] as? [[String: Any]] ?? []).map {
            let once = $0["once"] as? Bool ?? true
            let secs = ($0["secs"] as? NSNumber)?.intValue ?? 0
            return Waiting(id: $0["id"] as? String ?? UUID().uuidString, secret: $0["secret"] as? String ?? "", mode: $0["mode"] as? String ?? "",
                           target: $0["target"] as? String ?? "", session: $0["session"] as? String ?? "",
                           asksFor: once ? "One use" : "\(max(1, secs / 60)) min",
                           reason: ($0["reason"] as? String ?? "").split(whereSeparator: \.isWhitespace).joined(separator: " "))
        }
    }

    private func perform(_ work: @escaping @Sendable () -> (ok: Bool, text: String)) {
        guard !busy else { return }
        busy = true
        message = ""
        Task.detached {
            let result = work()
            await MainActor.run {
                self.busy = false
                self.message = result.text
                self.messageIsError = !result.ok
                self.refresh()
            }
        }
    }

    /// Pairing by scan: the bundled binary makes this Mac's keys and prints a
    /// code; the app draws it and waits for the phone that scans it.
    func showPairCode(binary: URL? = Agent.binary) {
        guard pairing == nil, !busy else { return }
        pairState = .idle
        guard let binary else {
            message = "The secret-agent binary is missing from the app."
            messageIsError = true
            return
        }
        let process = Process(), out = Pipe(), err = Pipe()
        process.executableURL = binary
        process.arguments = ["pair", "--code-only", "--hub", pairingHub.trimmingCharacters(in: .whitespaces),
                             "--name", pairingName.trimmingCharacters(in: .whitespaces)]
        process.standardOutput = out
        process.standardError = err
        process.standardInput = FileHandle.nullDevice
        message = ""
        do { try process.run() } catch { message = error.localizedDescription; messageIsError = true; return }
        pairing = process
        pairState = .starting
        Task.detached {
            // The first line is the code; the rest arrives when the phone has answered.
            let first = String(decoding: out.fileHandleForReading.availableData, as: UTF8.self).split(separator: "\n").first.map(String.init) ?? ""
            // Match the bundled CLI's ten-minute wait, starting when it emits the code.
            let issued = Date()
            await MainActor.run {
                guard self.pairing === process, !first.isEmpty else { return }
                self.now = issued
                self.pairState = .showing(first, until: issued.addingTimeInterval(600))
            }
            process.waitUntilExit()
            let rest = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            let problem = String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            await MainActor.run {
                guard self.pairing === process else { return }
                self.pairing = nil
                self.pairState = .idle
                if process.terminationStatus == 0 {
                    self.message = rest.trimmingCharacters(in: .whitespacesAndNewlines)
                    self.messageIsError = false
                } else if process.terminationStatus == 75 {
                    self.pairState = .expired
                } else {
                    self.message = problem.replacingOccurrences(of: "secret-agent: ", with: "").trimmingCharacters(in: .whitespacesAndNewlines)
                    self.messageIsError = true
                }
                self.refresh()
            }
        }
    }

    func cancelPairing() {
        let process = pairing
        pairing = nil
        pairState = .idle
        if let process, process.isRunning { process.terminate() }
    }

    func join(invite: String, name: String) {
        let invite = invite.trimmingCharacters(in: .whitespacesAndNewlines).replacingOccurrences(of: "secret-agent join ", with: "")
        perform {
            let (code, out, err) = Agent.run(["join", invite, "--name", name])
            guard code == 0 else { return (false, err.replacingOccurrences(of: "secret-agent: ", with: "").trimmingCharacters(in: .whitespacesAndNewlines)) }
            if let range = out.range(of: #"([0-9A-F]{4} ){3}[0-9A-F]{4}"#, options: .regularExpression) {
                let print = String(out[range])
                UserDefaults.standard.set(print, forKey: "fingerprint")
                Task { @MainActor in self.fingerprint = print }
            }
            return (true, "")
        }
    }

    func revokeAll() {
        perform {
            let reply = Agent.rpc(["op": "revoke"])
            return reply["ok"] as? Bool == true ? (true, "Every lease on this Mac is ended.") : (false, reply["error"] as? String ?? "Could not revoke.")
        }
    }

    func revoke(secret: String) {
        perform {
            let reply = Agent.rpc(["op": "revoke", "secret": secret])
            return reply["ok"] as? Bool == true ? (true, "\(secret): ended.") : (false, reply["error"] as? String ?? "Could not revoke.")
        }
    }

    /// Seals the value on this Mac for the phone. It is stored only when the phone confirms it.
    func addKey(name: String, value: String, hosts: String, done: @escaping @MainActor () -> Void) {
        let hostList = hosts.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        perform {
            let encoded = Data(value.utf8).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
            let reply = Agent.rpc(["op": "deposit", "name": name, "value": encoded, "suggested": ["hosts": hostList, "modes": [String](), "header": NSNull()] as [String: Any]])
            guard reply["ok"] as? Bool == true else { return (false, reply["error"] as? String ?? "Could not send the key.") }
            Task { @MainActor in done() }
            return (true, "\(name) is sealed and waiting on your phone.")
        }
    }

    func setLaunchAtLogin(_ on: Bool) {
        do {
            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
        } catch {
            message = "Could not change the login item: \(error.localizedDescription)"
            messageIsError = true
        }
        launchAtLogin = SMAppService.mainApp.status == .enabled
    }

    var mcpCommand: String { "claude mcp add secret-agent -- \"\(Agent.binary?.path ?? "secret-agent")\" mcp" }
    static let skillCommand = "npx skills add lightsoft-dev/secret-agent -g"
    var cliPath: String { Agent.binary?.path ?? "" }
}
