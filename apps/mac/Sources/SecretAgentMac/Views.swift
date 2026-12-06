import SwiftUI

extension Color {
    init(light: UInt32, dark: UInt32) {
        self.init(nsColor: NSColor(name: nil) { appearance in
            let hex = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? dark : light
            return NSColor(red: CGFloat((hex >> 16) & 255) / 255, green: CGFloat((hex >> 8) & 255) / 255, blue: CGFloat(hex & 255) / 255, alpha: 1)
        })
    }
    static let paper = Color(light: 0xfffffb, dark: 0x1b261e)
    static let ink = Color(light: 0x192820, dark: 0xf0f4e9)
    static let muted = Color(light: 0x556459, dark: 0xb1c1b3)
    static let rule = Color(light: 0xcbd2c8, dark: 0x3b4b40)
    static let active = Color(light: 0x136649, dark: 0xa6f2c3)
    static let warn = Color(light: 0x8a4b13, dark: 0xf5be81)
    static let warm = Color(light: 0xfff0d9, dark: 0x382c1e)
    static let danger = Color(light: 0xa1321f, dark: 0xff9d8a)
}

private func clock(_ seconds: Double) -> String {
    let s = max(0, Int(seconds))
    return String(format: "%d:%02d", s / 60, s % 60)
}

struct PopoverView: View {
    @ObservedObject var model: Model

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            header
            Divider().overlay(Color.rule)
            switch model.enrollment {
            case .unknown: Text("Starting…").foregroundStyle(Color.muted)
            case .notEnrolled, .removed: JoinView(model: model, removed: model.enrollment == .removed)
            case .pending: pendingApproval
            case .active, .unreachable: main
            }
            if !model.message.isEmpty {
                Text(model.message).font(.callout).foregroundStyle(model.messageIsError ? Color.danger : Color.active).fixedSize(horizontal: false, vertical: true)
            }
            Divider().overlay(Color.rule)
            footer
        }
        .padding(16)
        .frame(width: 360)
        .background(Color.paper)
        .foregroundStyle(Color.ink)
    }

    private var header: some View {
        HStack {
            Text("secret-agent").font(.system(size: 15, weight: .semibold))
            Spacer()
            let (label, color): (String, Color) = switch model.enrollment {
            case .active: ("Connected", .active)
            case .pending: ("Waiting for your phone", .warn)
            case .unreachable: ("Hub unreachable", .danger)
            case .removed: ("Removed", .danger)
            default: ("Not set up", .muted)
            }
            HStack(spacing: 5) {
                Circle().fill(color).frame(width: 7, height: 7)
                Text(label).font(.caption).foregroundStyle(color)
            }
        }
    }

    private var pendingApproval: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Allow this Mac on your phone").font(.headline)
            Text("Check that your phone shows this same fingerprint, then allow it there.").font(.callout).foregroundStyle(Color.muted).fixedSize(horizontal: false, vertical: true)
            Text(model.fingerprint.isEmpty ? "—" : model.fingerprint).font(.system(size: 18, design: .monospaced)).textSelection(.enabled)
        }
    }

    @ViewBuilder private var main: some View {
        HStack {
            Text("Active leases").font(.headline)
            Spacer()
            if !model.leases.isEmpty {
                Button("Revoke all") { model.revokeAll() }.disabled(model.busy)
            }
        }
        if model.leases.isEmpty {
            Text("No agent holds a secret right now.").font(.callout).foregroundStyle(Color.muted)
        }
        ForEach(model.leases) { lease in LeaseRow(lease: lease, now: model.now) { model.revoke(secret: lease.secret) } }

        if !model.waiting.isEmpty {
            Text("Waiting for your phone").font(.headline).padding(.top, 2)
            ForEach(model.waiting) { w in
                VStack(alignment: .leading, spacing: 3) {
                    Text(w.secret).font(.system(.body, design: .monospaced).weight(.semibold))
                    Text("\(w.mode) · \(w.target)").font(.caption).lineLimit(2)
                    Text("\(w.session) · asks for \(w.asksFor)").font(.caption).foregroundStyle(Color.muted)
                    Text("Approve on your phone").font(.caption.weight(.semibold)).foregroundStyle(Color.warn)
                }
                .padding(10).frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.warm).overlay(alignment: .leading) { Rectangle().fill(Color.warn).frame(width: 3) }
                .clipShape(RoundedRectangle(cornerRadius: 6))
            }
        }
        AddKeyView(model: model)
    }

    private var footer: some View {
        VStack(alignment: .leading, spacing: 8) {
            if model.enrollment == .active || model.enrollment == .unreachable {
                HStack {
                    Button("Copy MCP setup command") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(model.mcpCommand, forType: .string)
                        model.message = "Copied. Run it in a terminal to give Claude Code the tools."
                        model.messageIsError = false
                    }
                    Spacer()
                }
                Text("\(model.computer) · \(model.hub)").font(.caption).foregroundStyle(Color.muted).lineLimit(1).truncationMode(.middle)
            }
            HStack {
                Toggle("Open at login", isOn: Binding(get: { model.launchAtLogin }, set: { model.setLaunchAtLogin($0) })).toggleStyle(.checkbox).font(.callout)
                Spacer()
                Button("Quit") { NSApp.terminate(nil) }
            }
        }
    }
}

struct LeaseRow: View {
    let lease: Lease
    let now: Date
    let revoke: () -> Void

    var body: some View {
        let left = lease.expiresAt - now.timeIntervalSince1970
        let total = max(1, lease.expiresAt - lease.issuedAt)
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(lease.secret).font(.system(.body, design: .monospaced).weight(.semibold))
                Spacer()
                Text(clock(left)).font(.system(.body, design: .monospaced)).foregroundStyle(Color.active)
            }
            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Capsule().fill(Color.rule)
                    Capsule().fill(Color.active).frame(width: geo.size.width * min(1, max(0, left / total)))
                }
            }.frame(height: 4)
            HStack {
                Text("\(lease.mode) · \(lease.target)").lineLimit(1).truncationMode(.middle)
                Spacer()
                Button("Revoke", action: revoke).controlSize(.small)
            }.font(.caption)
            Text("\(lease.session) · \(lease.uses) use\(lease.uses == 1 ? "" : "s")\(lease.maxUses.map { " of \($0)" } ?? "")").font(.caption).foregroundStyle(Color.muted)
        }
    }
}

struct JoinView: View {
    @ObservedObject var model: Model
    let removed: Bool
    @State private var invite = ""
    @State private var name = Host.current().localizedName ?? "Mac"

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(removed ? "This Mac was removed from the vault" : "Connect this Mac to your vault").font(.headline)
            Text(removed
                 ? "To use it again, delete ~/.secret-agent/device.json and join with a new invite."
                 : "In the phone app, open Devices and show the invite. Paste it here.")
                .font(.callout).foregroundStyle(Color.muted).fixedSize(horizontal: false, vertical: true)
            if !removed {
                TextField("sa1.…", text: $invite).textFieldStyle(.roundedBorder).font(.system(.body, design: .monospaced))
                TextField("This Mac's name", text: $name).textFieldStyle(.roundedBorder)
                Button("Join") { model.join(invite: invite, name: name) }
                    .keyboardShortcut(.defaultAction)
                    .disabled(model.busy || !invite.contains("sa1.") || name.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
    }
}

struct AddKeyView: View {
    @ObservedObject var model: Model
    @State private var open = false
    @State private var name = ""
    @State private var value = ""
    @State private var hosts = ""

    var body: some View {
        DisclosureGroup("Add a key", isExpanded: $open) {
            VStack(alignment: .leading, spacing: 8) {
                Text("The key is sealed for your phone on this Mac and stored only when you confirm it there. Nothing on this Mac can read it back.")
                    .font(.caption).foregroundStyle(Color.muted).fixedSize(horizontal: false, vertical: true)
                TextField("Name, for example stripe.prod", text: $name).textFieldStyle(.roundedBorder).font(.system(.body, design: .monospaced))
                // A secure field: the value is not shown, and other apps cannot read the keystrokes.
                SecureField("Value", text: $value).textFieldStyle(.roundedBorder)
                TextField("Hosts it may be sent to, for example api.stripe.com", text: $hosts).textFieldStyle(.roundedBorder)
                Button("Seal and send to phone") {
                    model.addKey(name: name.trimmingCharacters(in: .whitespaces), value: value, hosts: hosts) {
                        name = ""; value = ""; hosts = ""; open = false
                    }
                }.disabled(model.busy || name.trimmingCharacters(in: .whitespaces).isEmpty || value.isEmpty)
            }.padding(.top, 6)
        }.font(.headline)
    }
}
