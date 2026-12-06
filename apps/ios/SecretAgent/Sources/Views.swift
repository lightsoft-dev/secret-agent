import SecretAgentKit
import SwiftUI

private extension Dictionary where Key == String, Value == Any {
    func s(_ key: String) -> String { self[key] as? String ?? "" }
    func i(_ key: String) -> Int { (self[key] as? NSNumber)?.intValue ?? 0 }
}

private func oneLine(_ s: String, _ limit: Int = 240) -> String {
    String(s.map { $0.isNewline || $0 == "\t" ? " " : $0 }.prefix(limit))
}

// MARK: - building blocks

struct Card<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 10) { content }
            .padding(14).frame(maxWidth: .infinity, alignment: .leading)
            .background(Palette.paper).overlay(RoundedRectangle(cornerRadius: 14).stroke(Palette.rule))
            .clipShape(RoundedRectangle(cornerRadius: 14))
    }
}

struct PrimaryButton: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.body.weight(.semibold)).frame(maxWidth: .infinity, minHeight: 46)
            .background(Palette.button.opacity(configuration.isPressed ? 0.7 : 1)).foregroundStyle(Palette.onButton)
            .clipShape(RoundedRectangle(cornerRadius: 9))
    }
}

struct PlainButton: ButtonStyle {
    var color: Color = Palette.ink
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.frame(maxWidth: .infinity, minHeight: 46).foregroundStyle(color)
            .overlay(RoundedRectangle(cornerRadius: 9).stroke(Palette.rule)).opacity(configuration.isPressed ? 0.6 : 1)
    }
}

struct Row: View {
    let label: String, value: String
    var mono = false
    var body: some View {
        HStack(alignment: .top) {
            Text(label).foregroundStyle(Palette.muted).frame(width: 84, alignment: .leading)
            Text(value).font(mono ? .system(.subheadline, design: .monospaced) : .subheadline)
        }.font(.subheadline)
    }
}

struct MessageLine: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        if !model.message.isEmpty {
            Text(model.message).font(.callout).foregroundStyle(model.messageOK ? Palette.active : Palette.danger)
                .frame(maxWidth: .infinity, alignment: .leading).accessibilityIdentifier("message")
        }
    }
}

struct Screen<Content: View>: View {
    let title: String
    @ViewBuilder var content: Content
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text(title).font(.system(size: 28, weight: .bold)).frame(maxWidth: .infinity, alignment: .leading)
                MessageLine()
                content
            }.padding(16)
        }
        .background(Palette.bg).foregroundStyle(Palette.ink).scrollDismissesKeyboard(.interactively)
    }
}

struct PolicyFields: View {
    @Binding var hosts: String
    @Binding var header: String
    @Binding var maxSecs: Int
    @Binding var allowRun: Bool
    var body: some View {
        Group {
            Text("Hosts it may be sent to (comma separated)").font(.footnote).foregroundStyle(Palette.muted)
            TextField("api.example.com", text: $hosts).textFieldStyle(.roundedBorder).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
            Text("Header it goes in").font(.footnote).foregroundStyle(Palette.muted)
            TextField("Authorization: Bearer {}", text: $header).textFieldStyle(.roundedBorder).font(.system(.body, design: .monospaced)).textInputAutocapitalization(.never).autocorrectionDisabled()
            Picker("Longest lease", selection: $maxSecs) {
                Text("15 minutes").tag(900); Text("1 hour").tag(3600); Text("8 hours").tag(28800)
            }
            Toggle("Also allow handing the value to a command", isOn: $allowRun).font(.subheadline)
        }
    }
    static func hostList(_ text: String) -> [String] { text.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty } }
}

// MARK: - root

struct RootView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        if model.phone == nil {
            SetupView()
        } else if let code = model.recovery {
            Screen(title: "Save your recovery code") {
                Text("Write it on paper. It is the only way back if this phone is lost, and it is not shown again.").foregroundStyle(Palette.muted)
                Card { Text(code.replacingOccurrences(of: "-", with: " ")).font(.system(size: 18, design: .monospaced)).lineSpacing(8).accessibilityIdentifier("recovery") }
                Button("I wrote it down") { model.recovery = nil }.buttonStyle(PrimaryButton())
            }
        } else {
            TabView {
                RequestsTab().tabItem { Label("Requests", systemImage: "tray.and.arrow.down") }.badge(model.waitingCount)
                LeasesTab().tabItem { Label("Leases", systemImage: "timer") }
                KeysTab().tabItem { Label("Keys", systemImage: "key") }
                DevicesTab().tabItem { Label("Devices", systemImage: "laptopcomputer") }
                ActivityTab().tabItem { Label("Activity", systemImage: "list.bullet") }
            }
        }
    }
}

struct SetupView: View {
    @EnvironmentObject var model: AppModel
    @State private var hub = "https://secret-agent.dev"
    @State private var advanced = false
    @State private var name = UIDevice.current.name
    @State private var restoring = false
    @State private var code = ""
    @State private var accountRequired = false
    @State private var email = ""
    @State private var emailCode = ""
    @State private var codeSent = false

    private var needsAccount: Bool { accountRequired && !restoring }

    var body: some View {
        Screen(title: restoring ? "Restore your vault" : "Create your vault") {
            Text(restoring ? "Enter the recovery code. This phone takes over the vault, and each computer joins again."
                           : "This phone creates the vault's key and keeps it. Computers ask; you decide here.").foregroundStyle(Palette.muted)
            if !KeyStore.hardware {
                Text("No Secure Enclave here (Simulator): the keys are software keys.").font(.footnote).padding(8).background(Palette.warm).foregroundStyle(Palette.warn).clipShape(RoundedRectangle(cornerRadius: 6))
            }
            Text("This phone's name").font(.footnote).foregroundStyle(Palette.muted)
            TextField("My phone", text: $name).textFieldStyle(.roundedBorder)
            if restoring {
                Text("Recovery code").font(.footnote).foregroundStyle(Palette.muted)
                TextEditor(text: $code).font(.system(.body, design: .monospaced)).frame(height: 96).textInputAutocapitalization(.characters).autocorrectionDisabled()
                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(Palette.rule))
            }
            if needsAccount {
                Text("Your email").font(.footnote).foregroundStyle(Palette.muted)
                TextField("you@example.com", text: $email).textFieldStyle(.roundedBorder).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.emailAddress).textContentType(.emailAddress)
                if codeSent {
                    Text("Code from the email").font(.footnote).foregroundStyle(Palette.muted)
                    TextField("000000", text: $emailCode).textFieldStyle(.roundedBorder).font(.system(.body, design: .monospaced)).keyboardType(.numberPad).textContentType(.oneTimeCode)
                    Text("The account is only for this hub: it counts your vaults. Your keys stay on this phone.").font(.footnote).foregroundStyle(Palette.muted)
                } else {
                    Text("This hub keeps vaults under an account. It sends a code to check the address; there is no password.").font(.footnote).foregroundStyle(Palette.muted)
                }
            }
            if needsAccount && !codeSent {
                Button("Send code") {
                    let (hub, email) = (hub, email.trimmingCharacters(in: .whitespaces))
                    model.act(done: "Check your email for the code.") { _ in
                        let dev = try await Phone.sendCode(hub: hub, email: email)
                        await MainActor.run { codeSent = true; if let dev { emailCode = dev } }
                    }
                }.buttonStyle(PrimaryButton()).disabled(model.busy || !email.contains("@"))
            } else {
                Button(restoring ? "Restore vault" : "Create vault") {
                    model.setUp(hub: hub, name: name, recoveryCode: restoring ? code : nil,
                                account: needsAccount ? (email.trimmingCharacters(in: .whitespaces), emailCode.trimmingCharacters(in: .whitespaces)) : nil)
                }.buttonStyle(PrimaryButton()).disabled(model.busy)
                if needsAccount { Button("Send a new code") { codeSent = false; emailCode = ""; model.message = "" }.buttonStyle(PlainButton()) }
            }
            Button(restoring ? "Create a new vault instead" : "I have a recovery code") { restoring.toggle(); model.message = "" }.buttonStyle(PlainButton())
            // Only someone running their own hub needs this.
            DisclosureGroup("Self-hosted hub", isExpanded: $advanced) {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Leave this as it is unless you run your own hub.").font(.footnote).foregroundStyle(Palette.muted)
                    TextField("https://secret-agent.dev", text: $hub).textFieldStyle(.roundedBorder).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL).accessibilityIdentifier("hub")
                }.padding(.top, 6)
            }.font(.subheadline).tint(Palette.muted).padding(.top, 8)
        }
        .onAppear { if !model.presetHub.isEmpty { hub = model.presetHub; advanced = true } }
        // Ask the hub whether a new vault needs an account, again whenever the address changes.
        .task(id: hub) { accountRequired = await Phone.accountRequired(hub: hub) }
    }
}

// MARK: - requests

struct RequestsTab: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Screen(title: model.waitingCount > 0 ? "Approve access?" : "Nothing is waiting") {
            ForEach(model.list("requests"), id: \.requestId) { RequestCard(request: $0) }
            ForEach(model.pendingDevices, id: \.requestId) { DeviceCard(device: $0) }
            ForEach(model.list("deposits"), id: \.requestId) { DepositCard(deposit: $0) }
            if model.waitingCount == 0 {
                Text("Requests from your computers appear here.").foregroundStyle(Palette.muted).frame(maxWidth: .infinity).padding(.top, 40)
            }
        }
    }
}

private extension Dictionary where Key == String, Value == Any {
    var requestId: String { s("id") }
}

struct RequestCard: View {
    @EnvironmentObject var model: AppModel
    let request: JSON
    @State private var pick: Int? = nil  // nil until chosen; 0 means once

    private var meta: JSON? {
        guard let secret = model.list("secrets").first(where: { $0.s("id") == request.s("secret_id") }) else { return nil }
        return (try? JSONSerialization.jsonObject(with: Data(secret.s("meta").utf8))) as? JSON
    }

    var body: some View {
        let maxSecs = meta?.i("max_lease_secs") ?? 0
        let options = Array(Set([0, 900, 3600, maxSecs])).sorted()
        let asked = request["once"] as? Bool == true ? 0 : (options.first { $0 >= min(request.i("secs"), maxSecs) && $0 <= maxSecs } ?? maxSecs)
        let chosen = pick ?? asked
        let refusal = model.phone?.refusal(request, meta: meta)
        let mode = request.s("mode")
        Card {
            Text(request.s("secret_id")).font(.system(.title3, design: .monospaced).weight(.semibold))
            Text(mode == "run" ? "Run a command" : "\(mode == "http" ? "HTTP request" : mode.uppercased()) to \(request.s("target"))").font(.subheadline).foregroundStyle(Palette.muted)
            if mode == "run" { Text(oneLine(request.s("target"))).font(.system(.footnote, design: .monospaced)) }
            Row(label: "Computer", value: model.phone?.computerName(request.s("computer")) ?? "")
            Row(label: "Session", value: oneLine(request.s("session")), mono: true)
            Row(label: "Asks for", value: request["once"] as? Bool == true ? "one use" : "\(max(1, request.i("secs") / 60)) minutes")
            VStack(alignment: .leading, spacing: 3) {
                Text("REASON WRITTEN BY THE AGENT").font(.caption2.weight(.semibold)).kerning(1).foregroundStyle(Palette.warn)
                Text("“\(oneLine(request.s("reason")))”").font(.subheadline)
            }
            .padding(10).frame(maxWidth: .infinity, alignment: .leading).background(Palette.warm)
            .overlay(alignment: .leading) { Rectangle().fill(Palette.warn).frame(width: 3) }.clipShape(RoundedRectangle(cornerRadius: 6))
            if let refusal {
                Text(refusal).foregroundStyle(Palette.danger).font(.callout)
            } else {
                Text("Allow access for").font(.footnote).foregroundStyle(Palette.muted)
                HStack(spacing: 6) {
                    ForEach(options, id: \.self) { secs in
                        Button(secs == 0 ? "Once" : secs % 3600 == 0 ? "\(secs / 3600) h" : "\(secs / 60) min") { pick = secs }
                            .frame(maxWidth: .infinity, minHeight: 42)
                            .foregroundStyle(chosen == secs ? Palette.active : Palette.ink)
                            .background(chosen == secs ? Palette.active.opacity(0.14) : .clear)
                            .overlay(RoundedRectangle(cornerRadius: 8).stroke(chosen == secs ? Palette.active : Palette.rule))
                            .disabled(secs > maxSecs).opacity(secs > maxSecs ? 0.4 : 1)
                    }
                }
                Button("Approve") {
                    let request = SendableJSON(request)
                    model.act(done: "\(request.value.s("secret_id")): approved.") { try await $0?.decide(request.value, chosen == 0 ? .once : .seconds(chosen)) }
                }.buttonStyle(PrimaryButton()).disabled(model.busy).accessibilityIdentifier("approve")
            }
            Button("Deny") {
                let request = SendableJSON(request)
                model.act(done: "\(request.value.s("secret_id")): denied.") { try await $0?.decide(request.value, .deny) }
            }.buttonStyle(PlainButton()).disabled(model.busy)
        }
    }
}

/// JSON values cross to the background task that talks to the hub.
struct SendableJSON: @unchecked Sendable {
    let value: JSON
    init(_ value: JSON) { self.value = value }
}

struct DeviceCard: View {
    @EnvironmentObject var model: AppModel
    let device: JSON
    var body: some View {
        Card {
            Text("A computer wants to join").font(.footnote).foregroundStyle(Palette.muted)
            Text(device.s("name")).font(.title3.weight(.semibold))
            Text("Approve only if the computer shows this same fingerprint.").font(.footnote).foregroundStyle(Palette.muted)
            Text(fingerprint(signPub: device.s("sign_pub"), encPub: device.s("enc_pub"))).font(.system(size: 19, design: .monospaced)).accessibilityIdentifier("fingerprint")
            Button("Allow this computer") {
                let device = SendableJSON(device)
                model.act(done: "\(device.value.s("name")) can now ask for secrets.") { try await $0?.approveDevice(device.value) }
            }.buttonStyle(PrimaryButton()).disabled(model.busy)
            Button("Refuse") {
                let id = device.s("id")
                model.act(done: "Refused.") { try await $0?.removeDevice(id) }
            }.buttonStyle(PlainButton()).disabled(model.busy)
        }
    }
}

struct DepositCard: View {
    @EnvironmentObject var model: AppModel
    let deposit: JSON
    @State private var hosts = ""
    @State private var header = "Authorization: Bearer {}"
    @State private var maxSecs = 3600
    @State private var allowRun = false
    @State private var hint = "…"
    @State private var loaded = false

    var body: some View {
        Card {
            Text("New key from a computer").font(.footnote).foregroundStyle(Palette.muted)
            Text(deposit.s("name")).font(.system(.title3, design: .monospaced).weight(.semibold))
            Row(label: "Sent from", value: model.phone?.computerName(deposit.s("computer")) ?? "")
            Row(label: "Value", value: hint, mono: true)
            if loaded {
                Text("Compare the ending with the key you created. Tighten the policy before storing.").font(.footnote).foregroundStyle(Palette.muted)
                PolicyFields(hosts: $hosts, header: $header, maxSecs: $maxSecs, allowRun: $allowRun)
                Button("Store") {
                    let (deposit, policy) = (SendableJSON(deposit), Policy(hosts: PolicyFields.hostList(hosts), allowRun: allowRun, header: header, maxSecs: maxSecs))
                    model.act(done: "\(deposit.value.s("name")) stored.") { try await $0?.storeDeposit(deposit.value, policy: policy) }
                }.buttonStyle(PrimaryButton()).disabled(model.busy)
            } else {
                // Opening it uses the vault's device key, so it asks for the device unlock.
                Button("Show what was sent") {
                    let suggested = deposit["suggested"] as? JSON ?? [:]
                    hosts = (suggested["hosts"] as? [String] ?? []).joined(separator: ", ")
                    allowRun = (suggested["modes"] as? [String] ?? []).contains("run")
                    if let h = suggested["header"] as? String { header = h }
                    let (deposit, phone) = (SendableJSON(deposit), model.phone)
                    Task.detached {
                        let text = (try? phone?.openDeposit(deposit.value)).map { valueHint($0) } ?? "This was not sealed for this phone."
                        await MainActor.run { hint = text; loaded = true }
                    }
                }.buttonStyle(PrimaryButton())
            }
            Button("Discard") {
                let deposit = SendableJSON(deposit)
                model.act(done: "Discarded.") { try await $0?.rejectDeposit(deposit.value) }
            }.buttonStyle(PlainButton()).disabled(model.busy)
        }
    }
}

// MARK: - leases

struct LeasesTab: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        let leases = liveLeases(model.events, now: Int(model.now.timeIntervalSince1970))
        Screen(title: "Active leases") {
            if leases.isEmpty {
                Text("No computer holds a secret right now.").foregroundStyle(Palette.muted).frame(maxWidth: .infinity).padding(.top, 40)
            } else {
                Button("Revoke all") { model.act(done: "Every lease is revoked.") { try await $0?.revoke(["all": true]) } }.buttonStyle(PlainButton(color: Palette.danger)).disabled(model.busy)
                Card {
                    ForEach(leases) { lease in
                        HStack(spacing: 12) {
                            let left = Double(lease.expiresAt) - model.now.timeIntervalSince1970
                            ZStack {
                                Circle().stroke(Palette.rule, lineWidth: 3)
                                Circle().trim(from: 0, to: max(0, min(1, left / Double(max(1, lease.expiresAt - lease.issuedAt)))))
                                    .stroke(Palette.active, style: StrokeStyle(lineWidth: 3, lineCap: .round)).rotationEffect(.degrees(-90))
                                Text(String(format: "%d:%02d", max(0, Int(left)) / 60, max(0, Int(left)) % 60)).font(.system(size: 12, design: .monospaced))
                            }.frame(width: 58, height: 58)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(lease.secret).font(.system(.headline, design: .monospaced))
                                Text("\(model.phone?.computerName(lease.computer) ?? "") · \(oneLine(lease.session, 40))").font(.caption).foregroundStyle(Palette.muted)
                                Text("\(lease.uses) use\(lease.uses == 1 ? "" : "s")\(lease.maxUses.map { " of \($0)" } ?? "")\(lease.last.isEmpty ? "" : " · " + oneLine(lease.last, 50))").font(.caption).foregroundStyle(Palette.muted)
                            }
                            Spacer()
                            Button("Revoke") {
                                let id = lease.id
                                model.act(done: "Revoked.") { try await $0?.revoke(["lease_id": id]) }
                            }.buttonStyle(.bordered).disabled(model.busy)
                        }
                    }
                }
            }
        }
    }
}

// MARK: - keys

struct KeysTab: View {
    @EnvironmentObject var model: AppModel
    @State private var adding = false
    @State private var name = ""
    @State private var value = ""
    @State private var hosts = ""
    @State private var header = "Authorization: Bearer {}"
    @State private var maxSecs = 3600
    @State private var allowRun = false

    var body: some View {
        Screen(title: "Keys") {
            let secrets = model.list("secrets")
            if secrets.isEmpty {
                Text("No keys yet. Add one here, or run “secret-agent add NAME” on a computer.").foregroundStyle(Palette.muted)
            } else {
                Card {
                    ForEach(secrets, id: \.requestId) { secret in
                        let meta = ((try? JSONSerialization.jsonObject(with: Data(secret.s("meta").utf8))) as? JSON) ?? [:]
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(secret.s("id")).font(.system(.headline, design: .monospaced))
                                Text(((meta["modes"] as? [String] ?? []) + (meta["hosts"] as? [String] ?? [])).joined(separator: " · ")).font(.caption).foregroundStyle(Palette.muted)
                            }
                            Spacer()
                            Button("Delete", role: .destructive) {
                                let id = secret.s("id")
                                model.act(done: "\(id) deleted.") { try await $0?.deleteSecret(id) }
                            }.buttonStyle(.bordered).disabled(model.busy)
                        }
                    }
                }
            }
            if adding {
                Card {
                    TextField("Name, for example stripe.prod", text: $name).textFieldStyle(.roundedBorder).font(.system(.body, design: .monospaced)).textInputAutocapitalization(.never).autocorrectionDisabled()
                    SecureField("Value", text: $value).textFieldStyle(.roundedBorder)
                    PolicyFields(hosts: $hosts, header: $header, maxSecs: $maxSecs, allowRun: $allowRun)
                    Button("Store") {
                        let (n, v, policy) = (name.trimmingCharacters(in: .whitespaces), Data(value.utf8), Policy(hosts: PolicyFields.hostList(hosts), allowRun: allowRun, header: header, maxSecs: maxSecs))
                        model.act(done: "Stored.") { phone in
                            guard !v.isEmpty else { throw KitError.message("The value is empty.") }
                            try await phone?.addSecret(name: n, policy: policy, value: v)
                            await MainActor.run { adding = false; name = ""; value = ""; hosts = "" }
                        }
                    }.buttonStyle(PrimaryButton()).disabled(model.busy)
                    Button("Cancel") { adding = false; value = "" }.buttonStyle(PlainButton())
                }
            } else {
                Button("Add a key on this phone") { adding = true }.buttonStyle(PlainButton())
            }
        }
    }
}

// MARK: - devices

struct DevicesTab: View {
    @EnvironmentObject var model: AppModel
    @State private var invite: String?
    var body: some View {
        Screen(title: "Devices") {
            if !KeyStore.hardware {
                Text("Software keys (Simulator).").font(.footnote).foregroundStyle(Palette.warn)
            }
            Card {
                ForEach(model.list("devices"), id: \.requestId) { device in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(device.s("name")).font(.headline)
                            Text(device.s("kind") == "phone" ? "This phone · holds the key" : device.s("status") == "pending" ? "Waiting for your approval" : "Computer").font(.caption).foregroundStyle(Palette.muted)
                            if model.phone?.keyChanged(device) == true { Text("Its key is not the one you approved").font(.caption).foregroundStyle(Palette.warn) }
                        }
                        Spacer()
                        if device.s("kind") != "phone" {
                            Button("Remove", role: .destructive) {
                                let (id, name) = (device.s("id"), device.s("name"))
                                model.act(done: "\(name) removed.") { try await $0?.removeDevice(id) }
                            }.buttonStyle(.bordered).disabled(model.busy)
                        }
                    }
                }
            }
            Text("ADD A COMPUTER").font(.caption.weight(.semibold)).kerning(1).foregroundStyle(Palette.muted).padding(.top, 8)
            if let invite {
                Card {
                    Text("Run this on the computer. It shows a fingerprint; approve it here once the two match.").font(.footnote).foregroundStyle(Palette.muted)
                    Text("secret-agent join \(invite)").font(.system(size: 11, design: .monospaced)).lineLimit(6).textSelection(.enabled).accessibilityIdentifier("invite")
                    Button("Copy") { UIPasteboard.general.string = "secret-agent join \(invite)"; model.message = "Copied."; model.messageOK = true }.buttonStyle(PlainButton())
                }
            } else {
                Button("Show the invite") { invite = model.phone?.invite() }.buttonStyle(PlainButton())
            }
        }
    }
}

// MARK: - activity

struct ActivityTab: View {
    @EnvironmentObject var model: AppModel
    private func line(_ e: JSON) -> String {
        switch e.s("type") {
        case "request_created": return "Request · \(e.s("secret_id")) · \(e.s("mode")) \(oneLine(e.s("target"), 40))"
        case "request_approved": return "Approved · \(e.s("secret_id"))"
        case "request_denied": return "Denied · \(e.s("secret_id"))"
        case "request_cancelled": return "Timed out · \(e.s("secret_id"))"
        case "lease_used": return "Used · \(e.s("secret_id")) · \(oneLine(e.s("detail"), 60))"
        case "lease_ended": return "Ended · \(e.s("secret_id")) · \(oneLine(e.s("detail")))"
        case "lease_revoked": return "Revoked · \(e["all"] as? Bool == true ? "every lease" : e.s("secret_id").isEmpty ? "a lease" : e.s("secret_id"))"
        case "secret_saved": return "Key stored · \(e.s("secret_id"))"
        case "secret_deleted": return "Key deleted · \(e.s("secret_id"))"
        case "deposit_created": return "Key sent from a computer · \(e.s("name"))"
        case "device_pending": return "\(e.s("name")) asked to join"
        case "device_approved": return "\(e.s("name")) approved"
        case "device_removed": return "\(e.s("name")) removed"
        case "vault_created": return "Vault created"
        case "vault_recovered": return "Vault restored on a new phone"
        default: return e.s("type")
        }
    }
    var body: some View {
        Screen(title: "Activity") {
            let recent = Array(model.events.suffix(80).reversed())
            if recent.isEmpty { Text("Nothing yet.").foregroundStyle(Palette.muted) } else {
                Card {
                    ForEach(Array(recent.enumerated()), id: \.offset) { _, e in
                        HStack(alignment: .top, spacing: 10) {
                            Text(Date(timeIntervalSince1970: TimeInterval(e.i("at"))), style: .time).font(.caption).foregroundStyle(Palette.muted).frame(width: 64, alignment: .leading)
                            Text(line(e)).font(.subheadline)
                        }
                    }
                }
            }
        }
    }
}
