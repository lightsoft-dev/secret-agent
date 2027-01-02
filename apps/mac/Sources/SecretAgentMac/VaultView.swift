import SwiftUI
import SecretAgentKit

struct VaultView: View {
    @ObservedObject var model: Model
    @ObservedObject var vault: MacVault
    @State private var query = ""
    @State private var selection: MacRequest?
    @FocusState private var searching: Bool

    var body: some View {
        VStack(spacing: 0) {
            if vault.unlocked || vault.busy {
                toolbar
                Rule()
            }
            if !vault.message.isEmpty {
                Text(verbatim: vault.message).font(.callout).padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading).background(Color.actionTint)
            }
            if vault.unlocked {
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        if let request = selection, vault.enabled, vault.requests.contains(request) {
                            RequestReview(request: request) { vault.decide(request, approve: $0) }
                        } else {
                            dashboard
                        }
                    }
                    .padding(.horizontal, 22).padding(.vertical, 18)
                    .disabled(vault.busy)
                }
                .id(selection?.id)
            } else {
                locked
            }
        }
        .frame(minWidth: 460, minHeight: 465)
        .background(Color.paper).foregroundStyle(Color.ink).tint(Color.action)
        .onDisappear { vault.lock() }
        .onChange(of: vault.unlocked) { _ in
            query = ""
            selection = nil
        }
        .onChange(of: vault.requests) { requests in
            // Don't silently replace the request under the user's pointer.
            if let selection, !requests.contains(selection) { self.selection = nil }
        }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.willSleepNotification)) { _ in vault.lock() }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.sessionDidResignActiveNotification)) { _ in vault.lock() }
        .onReceive(DistributedNotificationCenter.default().publisher(for: .init("com.apple.screenIsLocked"))) { _ in vault.lock() }
    }

    private var toolbar: some View {
        HStack(spacing: 14) {
            if selection != nil {
                Button { selection = nil } label: {
                    Label("Vault", systemImage: "chevron.left")
                }.buttonStyle(LinkButton()).disabled(vault.busy)
            } else {
                Label(model.computer.isEmpty ? "This Mac" : model.computer, systemImage: "laptopcomputer")
                    .lineLimit(1).truncationMode(.middle)
            }
            Spacer(minLength: 0)
            if vault.busy { ProgressView().controlSize(.small) }
            if vault.unlocked {
                Label("Locks in \(clock(vault.remaining(at: model.now)))", systemImage: "clock")
                    .monospacedDigit().fixedSize()
            }
            Button { vault.lock() } label: {
                Label(vault.unlocked ? "Lock now" : "Cancel", systemImage: vault.unlocked ? "lock" : "xmark")
            }.buttonStyle(LinkButton()).fixedSize()
        }
        .font(.callout).foregroundStyle(Color.muted)
        .padding(.horizontal, 22).frame(height: 48).background(Color.ground)
    }

    private var locked: some View {
        VStack(spacing: 14) {
            Image(systemName: "touchid").font(.system(size: 48)).foregroundStyle(Color.action)
                .frame(width: 84, height: 84).background(Color.panel, in: RoundedRectangle(cornerRadius: 24))
            Text("Vault locked").font(.brandTitle).kerning(-0.6)
            Text(model.enrollment == .active
                 ? "Use Touch ID or your Mac password to see key names and policies. Secret values stay hidden."
                 : "Pair this Mac and connect to the hub to view keys.")
                .multilineTextAlignment(.center).foregroundStyle(Color.muted).fixedSize(horizontal: false, vertical: true)
            Button { vault.unlock() } label: {
                Label("Unlock vault", systemImage: "lock.open")
            }.buttonStyle(SolidButton()).frame(width: 186)
                .disabled(vault.busy || model.enrollment != .active)
        }.frame(maxWidth: 308).padding(24).frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    @ViewBuilder private var dashboard: some View {
        HStack {
            Text("Vault").font(.brandTitle).kerning(-0.6)
            Spacer()
            Label(vault.enabled ? "Mac approval enabled" : "Phone approval", systemImage: vault.enabled ? "laptopcomputer" : "iphone")
                .font(.callout.weight(.semibold)).foregroundStyle(Color.action)
        }
        if model.waiting.isEmpty {
            Label("No requests waiting", systemImage: "checkmark.circle").foregroundStyle(Color.muted)
        }
        ForEach(model.waiting) { item in
            RequestCard(item: item, vault: vault) { selection = $0 }
        }
        inventory
        if !model.activeLeases.isEmpty {
            Rule()
            ActiveAccess(model: model)
            if !model.message.isEmpty {
                Text(verbatim: model.message).font(.callout).foregroundStyle(model.messageIsError ? Color.danger : Color.action)
            }
        }
        Rule()
        approvals
    }

    private var approvals: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Mac approval").font(.headline)
            if vault.enabled {
                Text("Allow one use at a time here, or review on your phone. Turn off Mac approval in your phone’s Device roster.")
            } else if vault.missingKeys {
                Text("The approval keys are unavailable. Turn off Mac approval on your phone before setting it up again.")
            } else if !vault.supported {
                Text("Local approval needs a Secure Enclave and an updated app, daemon and hub. Use your phone for now.")
            } else if let code = vault.code {
                Text("On your phone, open Device roster → Scan a computer’s code. Check all four groups before allowing this Mac.")
                CodeImage(text: code.text).frame(maxWidth: .infinity)
                Text(code.fingerprint).font(.system(.title3, design: .monospaced).bold())
                    .frame(maxWidth: .infinity).foregroundStyle(Color.action)
                Text("The code is for this Mac only. Keep it private.")
            } else {
                Text("Your phone handles approvals. To allow a single use here, first use your phone to trust this Mac with the vault key.")
                Button("Set up Mac approval") { vault.beginSetup() }.buttonStyle(LinkButton(outlined: true))
            }
        }
        .foregroundStyle(Color.muted).fixedSize(horizontal: false, vertical: true)
    }

    @ViewBuilder private var inventory: some View {
        let matches = vault.keys.filter { $0.matches(query) }
        SectionHead(title: "Keys · \(matches.count)") {
            Button { vault.unlock() } label: {
                Label("Refresh", systemImage: "arrow.counterclockwise")
            }.buttonStyle(LinkButton())
        }
        if !vault.keys.isEmpty {
            HStack(spacing: 8) {
                Image(systemName: "magnifyingglass").foregroundStyle(Color.muted)
                TextField("Find a key or host", text: $query, prompt: Text("Find a key or host").foregroundColor(.muted))
                    .textFieldStyle(.plain).focused($searching)
                if !query.isEmpty {
                    Button { query = "" } label: { Image(systemName: "xmark.circle.fill") }
                        .buttonStyle(.plain).foregroundStyle(Color.muted).accessibilityLabel("Clear search")
                }
            }
            .padding(.horizontal, 11).frame(height: 38)
            .background(Color.ground, in: RoundedRectangle(cornerRadius: 9))
            .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(searching ? Color.action : Color.line))
        }
        if matches.isEmpty {
            Text(vault.keys.isEmpty ? "No keys in this vault." : "No matching keys.").foregroundStyle(Color.muted)
        } else {
            VStack(spacing: 0) {
                Rule()
                ForEach(matches) { key in
                    KeyRow(key: key, inUse: model.activeLeases.contains { $0.secret == key.id })
                    Rule()
                }
            }
            Text("Times show maximum access per key. Secret values stay hidden.").font(.callout).foregroundStyle(Color.muted)
        }
    }
}

private struct KeyRow: View {
    let key: KeySummary
    let inUse: Bool

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "key").font(.title3).foregroundStyle(Color.action)
                .frame(width: 32, height: 32).background(Color.actionTint, in: RoundedRectangle(cornerRadius: 9))
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: key.id).font(.keyName).textSelection(.enabled)
                Text(key.hosts.isEmpty ? "Any host" : key.hosts.joined(separator: ", "))
                    .font(.callout).foregroundStyle(key.hosts.isEmpty ? Color.danger : .muted)
                if inUse {
                    Label("In use", systemImage: "clock").font(.caption.bold()).foregroundStyle(Color.action)
                }
            }.frame(maxWidth: .infinity, alignment: .leading)
            Text(key.modes.joined(separator: " · ").uppercased())
                .font(.system(size: 11, design: .monospaced)).foregroundStyle(Color.muted)
                .frame(maxWidth: 100, alignment: .trailing)
            Text(key.duration).font(.system(.callout, design: .monospaced).weight(.semibold))
                .fixedSize().frame(minWidth: 48, alignment: .trailing)
        }.fixedSize(horizontal: false, vertical: true).padding(.vertical, 12)
    }
}

private struct RequestReview: View {
    let request: MacRequest
    let decide: (Bool) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            Text("Review request").font(.brandTitle).kerning(-0.6)
            Text(request.mode == "run" ? "Pass the value to this command." : "Send requests to this API. The agent never sees the key.")
                .foregroundStyle(Color.muted)
        }
        Rule()
        VStack(spacing: 16) {
            field("Key", request.secret)
            field(request.mode == "run" ? "Command" : "Target", request.target)
            field("Session", request.session)
            field("Mac access", "One use")
        }.padding(.horizontal, 12).padding(.vertical, 8)
        Rule()
        VStack(alignment: .leading, spacing: 6) {
            Text("Agent’s words").font(.callout).foregroundStyle(Color.muted)
            Text(verbatim: request.reason.isEmpty ? "No reason provided." : request.reason)
                .font(.system(size: 15)).fixedSize(horizontal: false, vertical: true)
        }
        .padding(.horizontal, 14).padding(.vertical, 6)
        .overlay(alignment: .leading) { Rectangle().fill(Color.edge).frame(width: 3) }
        Text("Each decision requires Mac authentication. Use your phone for longer access.").foregroundStyle(Color.muted)
        HStack {
            Button("Deny") { decide(false) }.buttonStyle(LinkButton(color: .danger, outlined: true))
            Button { decide(true) } label: {
                Label("Allow once", systemImage: "touchid")
            }.buttonStyle(SolidButton())
        }
    }

    private func field(_ label: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 16) {
            Text(label).foregroundStyle(Color.muted).fixedSize()
            Spacer(minLength: 0)
            Text(verbatim: value).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}
