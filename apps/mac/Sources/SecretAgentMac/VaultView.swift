import SwiftUI
import SecretAgentKit

struct VaultView: View {
    @ObservedObject var model: Model
    @ObservedObject var vault: MacVault
    @State private var query = ""

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Image(systemName: vault.unlocked ? "lock.open.fill" : "lock.fill")
                    .font(.title2).foregroundStyle(Color.signal)
                    .frame(width: 40, height: 40).background(Color.terminal, in: RoundedRectangle(cornerRadius: 12))
                VStack(alignment: .leading, spacing: 3) {
                    Legend(model.computer.isEmpty ? "Secret Agent" : model.computer, color: .panelDim)
                    Text(vault.unlocked ? "Vault" : "Vault locked").font(.title2.bold()).foregroundStyle(Color.panelInk)
                }
                Spacer()
                if vault.busy { ProgressView().controlSize(.small) }
                if vault.unlocked || vault.busy {
                    Button(vault.unlocked ? "Lock now" : "Cancel") { vault.lock() }
                        .buttonStyle(LinkButton(color: .signal))
                }
            }.padding(20).background(Color.panel)
            if !vault.message.isEmpty {
                Text(vault.message).font(.callout).padding(12).frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.actionTint)
            }
            if vault.unlocked {
                ScrollView {
                    VStack(alignment: .leading, spacing: 16) {
                        approvals
                        inventory
                        Text("Locks after two minutes. Approving a request always requires fresh authentication.")
                            .font(.callout).foregroundStyle(Color.muted)
                    }.padding(20).disabled(vault.busy)
                }
            } else {
                Spacer()
                VStack(spacing: 14) {
                    Image(systemName: "touchid").font(.system(size: 52)).foregroundStyle(Color.action)
                    Text("Open your vault").font(.title.bold())
                    Text(model.enrollment == .active
                         ? "Use Touch ID or your Mac password to see key names and policies. Secret values stay hidden."
                         : "Pair this Mac and connect to the hub to view keys.")
                        .multilineTextAlignment(.center).foregroundStyle(Color.muted).fixedSize(horizontal: false, vertical: true)
                    Button("Unlock vault") { vault.unlock() }.buttonStyle(SolidButton())
                        .disabled(vault.busy || model.enrollment != .active)
                }.frame(maxWidth: 315).padding(24)
                Spacer()
            }
        }
        .frame(minWidth: 460, minHeight: 465)
        .background(Color.ground).foregroundStyle(Color.ink)
        .onDisappear { vault.lock() }
        .onChange(of: vault.unlocked) { _ in query = "" }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.willSleepNotification)) { _ in vault.lock() }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.sessionDidResignActiveNotification)) { _ in vault.lock() }
        .onReceive(DistributedNotificationCenter.default().publisher(for: .init("com.apple.screenIsLocked"))) { _ in vault.lock() }
    }

    private var approvals: some View {
        VStack(alignment: .leading, spacing: 12) {
            SectionHead(title: "Approve on this Mac", icon: "laptopcomputer") {
                Legend(vault.enabled ? "Enabled" : "Phone only", color: vault.enabled ? .action : .muted)
            }
            if vault.enabled {
                if vault.requests.isEmpty {
                    Text("No requests waiting. Turn off Mac approval in your phone’s Device roster.").foregroundStyle(Color.muted)
                }
                ForEach(vault.requests, id: \.id) { request in
                    Rule()
                    Text(request.secret).font(.system(.headline, design: .monospaced))
                    Text(request.mode == "run" ? "Pass the value to this command" : "Send an HTTP header to this host")
                    Text(verbatim: request.target).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                    Text("Session · \(request.session)").font(.callout).foregroundStyle(Color.muted)
                    if !request.reason.isEmpty { Text("Agent’s reason · \(request.reason)").foregroundStyle(Color.muted) }
                    HStack(spacing: 16) {
                        Button("Deny") { vault.decide(request, approve: false) }
                            .buttonStyle(LinkButton(color: .danger, outlined: true))
                        Button("Allow once") { vault.decide(request, approve: true) }.buttonStyle(SolidButton())
                    }
                }
            } else if vault.missingKeys {
                Text("The approval keys are unavailable. Turn off Mac approval on your phone before setting it up again.")
            } else if !vault.supported {
                Text("Local approval needs a Secure Enclave and an updated app, daemon and hub. Use your phone for now.")
                    .foregroundStyle(Color.muted)
            } else if let code = vault.code {
                Text("On your phone, open Device roster → Scan a computer’s code. Check all four groups before allowing this Mac.")
                CodeImage(text: code.text).frame(maxWidth: .infinity)
                Text(code.fingerprint).font(.system(.title3, design: .monospaced).bold())
                    .frame(maxWidth: .infinity).foregroundStyle(Color.action)
                Text("The code is for this Mac only. Keep it private.").font(.callout).foregroundStyle(Color.muted)
            } else {
                Text("Allow one use at a time without your phone. First, use your phone to trust this Mac with the vault key.")
                    .foregroundStyle(Color.muted)
                Button("Set up Mac approval") { vault.beginSetup() }.buttonStyle(LinkButton(outlined: true))
            }
        }.padding(16).surface()
    }

    private var inventory: some View {
        let matches = vault.keys.filter { query.isEmpty || $0.id.localizedCaseInsensitiveContains(query) || $0.hosts.contains { $0.localizedCaseInsensitiveContains(query) } }
        return VStack(alignment: .leading, spacing: 12) {
            SectionHead(title: "Keys · \(vault.keys.count)", icon: "key") {
                Button("Refresh") { vault.unlock() }.buttonStyle(LinkButton())
            }
            if !vault.keys.isEmpty {
                TextField("Find a key or host", text: $query).textFieldStyle(.roundedBorder)
            }
            if matches.isEmpty {
                Text(vault.keys.isEmpty ? "No keys in this vault." : "No matching keys.").foregroundStyle(Color.muted)
            }
            ForEach(matches) { key in
                Rule()
                VStack(alignment: .leading, spacing: 5) {
                    Text(verbatim: key.id).font(.system(.headline, design: .monospaced)).textSelection(.enabled)
                    Text(key.hosts.isEmpty ? "Any host" : key.hosts.joined(separator: ", "))
                        .foregroundStyle(key.hosts.isEmpty ? Color.danger : .muted)
                    Text("\(key.modes.joined(separator: " · ").uppercased())   /   Max \(key.duration)")
                        .font(.system(.caption, design: .monospaced)).foregroundStyle(Color.muted)
                }
            }
        }.padding(16).surface()
    }
}
