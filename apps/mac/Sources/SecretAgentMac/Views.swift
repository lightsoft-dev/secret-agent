import SwiftUI

// Guard post tokens: the same values as the phone (design/NOTES-v2.md).
extension Color {
    init(light: UInt32, dark: UInt32) {
        self.init(nsColor: NSColor(name: nil) { appearance in
            let hex = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? dark : light
            return NSColor(red: CGFloat((hex >> 16) & 255) / 255, green: CGFloat((hex >> 8) & 255) / 255, blue: CGFloat(hex & 255) / 255, alpha: 1)
        })
    }
    static let ground = Color(light: 0xf3f2ed, dark: 0x181b1c)
    static let field = Color(light: 0xfdfcf8, dark: 0x222728)
    static let ink = Color(light: 0x222627, dark: 0xf2f2ed)
    static let muted = Color(light: 0x555e60, dark: 0xb0b6b6)
    static let line = Color(light: 0xc2c6c2, dark: 0x464d4e)
    static let panel = Color(light: 0x252b2c, dark: 0x292f30)
    static let panelInk = Color(light: 0xfaf9f2, dark: 0xfaf9f2)
    static let etch = Color(light: 0x82908e, dark: 0x82908e)
    static let metal = Color(light: 0x424b4b, dark: 0x424b4b)
    static let signal = Color(light: 0xffb057, dark: 0xffb057)
    static let accent = Color(light: 0x894800, dark: 0xffb057)
    static let action = Color(light: 0x203dce, dark: 0xadbaff)
    static let actionInk = Color(light: 0xffffff, dark: 0x122167)
    static let danger = Color(light: 0xac3027, dark: 0xff968c)
}

private func clock(_ seconds: Double) -> String {
    let s = max(0, Int(seconds))
    return String(format: "%d:%02d", s / 60, s % 60)
}

private let modeLabels = ["http": "Send an HTTP header", "ssh": "Connect over SSH", "fill": "Fill a password", "run": "Pass the value to a command"]

struct Legend: View {
    let text: String
    var color: Color = .muted
    init(_ text: String, color: Color = .muted) { self.text = text; self.color = color }
    var body: some View {
        Text(text.uppercased()).font(.system(size: 10, weight: .semibold, design: .monospaced)).kerning(0.9).foregroundStyle(color)
    }
}

struct SolidButton: ButtonStyle {
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.system(size: 13, weight: .semibold)).frame(maxWidth: .infinity, minHeight: 32)
            .background(Color.action).foregroundStyle(Color.actionInk).clipShape(RoundedRectangle(cornerRadius: 3))
            .opacity(!enabled ? 0.5 : configuration.isPressed ? 0.75 : 1)
    }
}

struct LinkButton: ButtonStyle {
    var color: Color = .action
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.system(size: 12, weight: .semibold)).foregroundStyle(color).contentShape(Rectangle())
            .opacity(!enabled ? 0.5 : configuration.isPressed ? 0.6 : 1)
    }
}

struct SectionHead<Trailing: View>: View {
    let title: String
    @ViewBuilder var trailing: Trailing
    var body: some View {
        HStack {
            Text(title).font(.system(size: 15, weight: .semibold)).kerning(-0.3)
            Spacer()
            trailing
        }
        .padding(.bottom, 6).overlay(alignment: .bottom) { Rectangle().fill(Color.ink).frame(height: 1) }
    }
}

struct InputField: View {
    let label: String
    let prompt: String
    @Binding var text: String
    var secure = false
    var monospaced = false
    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label).font(.system(size: 11, weight: .semibold))
            Group {
                if secure { SecureField(prompt, text: $text) } else { TextField(prompt, text: $text) }
            }
            .textFieldStyle(.plain).font(.system(size: 13, design: monospaced ? .monospaced : .default))
            .padding(.horizontal, 8).frame(minHeight: 30).background(Color.field)
            .overlay(RoundedRectangle(cornerRadius: 2).stroke(Color.line))
        }
    }
}

/// The gate drawing: a shutter in a frame, lifted while this Mac holds a lease.
struct Gate: View {
    let open: Bool, waiting: Bool
    var body: some View {
        GeometryReader { geo in
            let (w, h) = (geo.size.width * 0.68, geo.size.height)
            ZStack(alignment: .top) {
                VStack { Spacer(); Rectangle().fill(Color.etch).frame(height: 2) }
                ZStack(alignment: .top) {
                    Path { p in
                        p.move(to: CGPoint(x: 0, y: h)); p.addLine(to: .zero); p.addLine(to: CGPoint(x: w, y: 0)); p.addLine(to: CGPoint(x: w, y: h))
                    }.stroke(Color.etch, lineWidth: 4)
                    HStack(spacing: 0) {
                        ForEach(0..<12, id: \.self) { _ in Rectangle().fill(Color.panel).overlay(Rectangle().stroke(Color.metal, lineWidth: 1)) }
                    }
                    .frame(width: w - 12, height: h * (open ? 0.35 : 0.92))
                    .overlay(alignment: .bottom) { Rectangle().fill(Color.signal).frame(height: waiting ? 5 : 2) }
                    .padding(.top, 2)
                }.frame(width: w, height: h)
            }.frame(maxWidth: .infinity)
        }.frame(height: 54).accessibilityHidden(true)
    }
}

struct PopoverView: View {
    @ObservedObject var model: Model

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            mast
            if !model.message.isEmpty {
                Text(model.message).font(.system(size: 12)).foregroundStyle(model.messageIsError ? Color.danger : Color.ink).fixedSize(horizontal: false, vertical: true)
                    .padding(.vertical, 7).padding(.horizontal, 10).frame(maxWidth: .infinity, alignment: .leading).background(Color.field)
                    .overlay(alignment: .leading) { Rectangle().fill(model.messageIsError ? Color.danger : Color.action).frame(width: 3) }
            }
            switch model.enrollment {
            case .unknown: Text("Contacting the local daemon…").foregroundStyle(Color.muted)
            case .notEnrolled, .removed: JoinView(model: model, removed: model.enrollment == .removed)
            case .pending: pendingApproval
            case .awaitingHost: awaitingHost
            case .active, .unreachable: station
            }
            footer
        }
        .padding(16)
        .frame(width: 380)
        .background(Color.ground)
        .foregroundStyle(Color.ink)
    }

    private var mast: some View {
        HStack(spacing: 8) {
            HStack(spacing: 3) { ForEach(0..<3, id: \.self) { _ in Rectangle().fill(Color.ink).frame(width: 2, height: 10) } }
                .frame(width: 19, height: 17, alignment: .top)
                .overlay { Path { p in p.move(to: CGPoint(x: 1, y: 17)); p.addLine(to: CGPoint(x: 1, y: 1)); p.addLine(to: CGPoint(x: 18, y: 1)); p.addLine(to: CGPoint(x: 18, y: 17)) }.stroke(Color.ink, lineWidth: 2) }
                .accessibilityHidden(true)
            Text("secret-agent").font(.system(size: 14, weight: .bold)).kerning(-0.4)
            Spacer()
            let (label, color): (String, Color) = switch model.enrollment {
            case .active: ("Paired", .muted)
            case .pending: ("Awaiting phone", .accent)
            case .awaitingHost: ("Awaiting hub host", .accent)
            case .unreachable: ("Hub unreachable", .danger)
            case .removed: ("Removed from vault", .danger)
            default: ("Unpaired", .muted)
            }
            Legend(label, color: color)
        }
        .padding(.bottom, 8).overlay(alignment: .bottom) { Rectangle().fill(Color.ink).frame(height: 1) }
    }

    private func plate<Content: View>(_ legend: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Rectangle().fill(Color.signal).frame(width: 7, height: 7)
                Legend(legend, color: .signal)
            }
            content()
        }
        .padding(14).frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.panel).foregroundStyle(Color.panelInk).clipShape(RoundedRectangle(cornerRadius: 3))
    }

    private var pendingApproval: some View {
        plate("Pairing in progress") {
            Text("Compare on your phone").font(.system(size: 20, weight: .semibold)).kerning(-0.6)
            Text("Open the review on your phone. Pair this Mac only if every group below matches what the phone shows.")
                .font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
            Text(model.fingerprint.isEmpty ? "—" : model.fingerprint).font(.system(size: 18, weight: .semibold, design: .monospaced)).textSelection(.enabled)
                .padding(10).frame(maxWidth: .infinity, alignment: .leading).background(Color.metal.opacity(0.5))
                .overlay(alignment: .leading) { Rectangle().fill(Color.signal).frame(width: 3) }
        }
    }

    private var awaitingHost: some View {
        plate("Phone approved") {
            Text("Waiting for the hub’s host").font(.system(size: 20, weight: .semibold)).kerning(-0.6)
            Text("This hub admits computers by hand. On the machine that runs the hub, check this fingerprint and run the command.")
                .font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
            Text(model.fingerprint.isEmpty ? "—" : model.fingerprint).font(.system(size: 18, weight: .semibold, design: .monospaced)).textSelection(.enabled)
                .padding(10).frame(maxWidth: .infinity, alignment: .leading).background(Color.metal.opacity(0.5))
                .overlay(alignment: .leading) { Rectangle().fill(Color.signal).frame(width: 3) }
            Text("secret-agent-hub admit \(model.deviceId)").font(.system(size: 11, design: .monospaced)).textSelection(.enabled)
        }
    }

    @ViewBuilder private var station: some View {
        plate("This computer") {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(String(format: "%02d", model.waiting.count)).font(.system(size: 34, weight: .medium, design: .monospaced)).kerning(-2)
                Text("at the phone").font(.system(size: 18, weight: .semibold)).kerning(-0.5)
            }
            Text(model.waiting.first.map { "Awaiting a decision · \($0.secret)" } ?? "No request is waiting on your phone.").font(.system(size: 12))
            Gate(open: !model.leases.isEmpty, waiting: !model.waiting.isEmpty).padding(.top, 4)
            HStack {
                Text(model.leases.isEmpty ? "Access closed" : "Access open")
                Spacer()
                Text("\(model.leases.count) lease\(model.leases.count == 1 ? "" : "s")")
            }.font(.system(size: 10, design: .monospaced)).textCase(.uppercase).kerning(0.5)
        }

        ForEach(model.waiting) { w in
            VStack(alignment: .leading, spacing: 3) {
                Legend("Decide on your phone", color: .accent)
                Text(w.secret).font(.system(size: 13, weight: .semibold, design: .monospaced))
                Text("\(modeLabels[w.mode] ?? w.mode) · \(w.target)").font(.system(size: 11)).lineLimit(2)
                Text("\(w.session) · requested \(w.asksFor)").font(.system(size: 11, design: .monospaced)).foregroundStyle(Color.muted)
            }
            .padding(.leading, 10).frame(maxWidth: .infinity, alignment: .leading)
            .overlay(alignment: .leading) { Rectangle().fill(Color.accent).frame(width: 3) }
        }

        SectionHead(title: "Leases held here") {
            if !model.leases.isEmpty {
                Button("Give all back") { model.revokeAll() }.buttonStyle(LinkButton(color: .danger)).disabled(model.busy)
            }
        }
        if model.leases.isEmpty {
            Text("This Mac holds no key right now.").font(.system(size: 12)).foregroundStyle(Color.muted)
        }
        ForEach(model.leases) { lease in LeaseRow(lease: lease, now: model.now, busy: model.busy) { model.revoke(secret: lease.secret) } }
        AddKeyView(model: model).padding(.top, 6)
    }

    private var footer: some View {
        VStack(alignment: .leading, spacing: 8) {
            Rectangle().fill(Color.line).frame(height: 1)
            if model.enrollment == .active || model.enrollment == .unreachable {
                if !model.computer.isEmpty { Legend("\(model.computer) · \(model.hub)").lineLimit(1).truncationMode(.middle) }
                Button("Copy the MCP setup command") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(model.mcpCommand, forType: .string)
                    model.message = "Command copied. Run it in a terminal to give Claude Code these tools."
                    model.messageIsError = false
                }.buttonStyle(LinkButton())
            }
            HStack {
                Toggle("Start at login", isOn: Binding(get: { model.launchAtLogin }, set: { model.setLaunchAtLogin($0) })).toggleStyle(.checkbox).font(.system(size: 12))
                Spacer()
                Button("Quit") { NSApp.terminate(nil) }.buttonStyle(LinkButton(color: .muted))
            }
        }
    }
}

struct LeaseRow: View {
    let lease: Lease
    let now: Date
    let busy: Bool
    let revoke: () -> Void

    var body: some View {
        let left = lease.expiresAt - now.timeIntervalSince1970
        let total = max(1, lease.expiresAt - lease.issuedAt)
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline) {
                Text(lease.secret).font(.system(size: 13, weight: .semibold, design: .monospaced))
                Spacer()
                Text(clock(left)).font(.system(size: 19, design: .monospaced)).kerning(-1).foregroundStyle(Color.accent)
            }
            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Rectangle().fill(Color.line)
                    Rectangle().fill(Color.accent).frame(width: geo.size.width * min(1, max(0, left / total)))
                }
            }.frame(height: 5)
            Text("\(modeLabels[lease.mode] ?? lease.mode) · \(lease.target)").font(.system(size: 11)).lineLimit(1).truncationMode(.middle)
            HStack {
                Text("\(lease.session) · \(lease.uses) use\(lease.uses == 1 ? "" : "s")\(lease.maxUses.map { " of \($0)" } ?? "")").font(.system(size: 11, design: .monospaced)).foregroundStyle(Color.muted).lineLimit(1)
                Spacer()
                Button("Give back", action: revoke).buttonStyle(LinkButton(color: .danger)).disabled(busy)
            }
        }
        .padding(.bottom, 8).overlay(alignment: .bottom) { Rectangle().fill(Color.line).frame(height: 1) }
    }
}

/// A QR code drawn by Core Image, always dark on white so any phone camera reads it.
struct CodeImage: View {
    let text: String
    var body: some View {
        if let image = Self.make(text) {
            Image(nsImage: image).interpolation(.none).resizable().aspectRatio(1, contentMode: .fit)
                .padding(10).background(Color.white).accessibilityLabel("Pairing code")
        }
    }
    static func make(_ text: String) -> NSImage? {
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(text.utf8), forKey: "inputMessage")
        filter.setValue("L", forKey: "inputCorrectionLevel")
        guard let output = filter.outputImage else { return nil }
        let rep = NSCIImageRep(ciImage: output)
        let image = NSImage(size: rep.size)
        image.addRepresentation(rep)
        return image
    }
}

struct JoinView: View {
    @ObservedObject var model: Model
    let removed: Bool
    @State private var invite = ""
    @State private var name = Host.current().localizedName ?? "Mac"
    @State private var hub = "https://secret-agent.dev"
    @State private var selfHosted = false
    @State private var typed = false

    private var nameOK: Bool { !name.trimmingCharacters(in: .whitespaces).isEmpty }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if removed {
                Legend("Pairing withdrawn")
                Text("The phone removed this Mac").font(.system(size: 20, weight: .semibold)).kerning(-0.6)
                Text("It can no longer ask for keys. To pair again, delete ~/.secret-agent/device.json, then reopen this window.")
                    .font(.system(size: 12)).foregroundStyle(Color.muted).fixedSize(horizontal: false, vertical: true)
            } else if !model.pairCode.isEmpty {
                Legend("Waiting to be scanned", color: .accent)
                Text("Scan this with your phone").font(.system(size: 20, weight: .semibold)).kerning(-0.6)
                CodeImage(text: model.pairCode).frame(maxWidth: .infinity)
                Text("In the phone app, open Device roster and choose Scan a computer’s code. The code works for 10 minutes and for one phone.")
                    .font(.system(size: 12)).foregroundStyle(Color.muted).fixedSize(horizontal: false, vertical: true)
                Button("Stop showing the code") { model.cancelPairing() }.buttonStyle(LinkButton(color: .danger))
            } else {
                Legend("Pair this computer")
                Text("Show a code to your phone").font(.system(size: 20, weight: .semibold)).kerning(-0.6)
                Text("This Mac makes its own keys and shows them as a code. Your phone scans it, and that is the whole pairing.")
                    .font(.system(size: 12)).foregroundStyle(Color.muted).fixedSize(horizontal: false, vertical: true)
                InputField(label: "Name shown on the phone", prompt: "My Mac", text: $name)
                if selfHosted { InputField(label: "Hub URL", prompt: "https://secret-agent.dev", text: $hub, monospaced: true) }
                Button("Show pairing code") { model.showPairCode(hub: hub, name: name) }
                    .buttonStyle(SolidButton()).keyboardShortcut(.defaultAction).disabled(model.busy || !nameOK || !hub.hasPrefix("http"))
                HStack {
                    Button(selfHosted ? "Use the default hub" : "Self-hosted hub") { selfHosted.toggle(); if !selfHosted { hub = "https://secret-agent.dev" } }.buttonStyle(LinkButton())
                    Spacer()
                    Button(typed ? "Hide typed invite" : "Use a typed invite") { typed.toggle() }.buttonStyle(LinkButton())
                }
                if typed {
                    InputField(label: "Invite from the phone", prompt: "sa1.…", text: $invite, monospaced: true)
                    Button("Request pairing") { model.join(invite: invite, name: name) }
                        .buttonStyle(LinkButton()).disabled(model.busy || !invite.contains("sa1.") || !nameOK)
                }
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
        VStack(alignment: .leading, spacing: 8) {
            SectionHead(title: "Send a key to the phone") {
                Button(open ? "Close" : "Open form") { open.toggle() }.buttonStyle(LinkButton())
            }
            if open {
                Text("The value is sealed for your phone before it leaves this Mac. The phone saves it only after you accept it there, and this Mac cannot read it back.")
                    .font(.system(size: 11)).foregroundStyle(Color.muted).fixedSize(horizontal: false, vertical: true)
                InputField(label: "Key identifier", prompt: "stripe.prod", text: $name, monospaced: true)
                // A secure field: the value is not shown, and other apps cannot read the keystrokes.
                InputField(label: "Secret value", prompt: "", text: $value, secure: true)
                InputField(label: "Limit to these hosts (optional, comma separated)", prompt: "Any host", text: $hosts, monospaced: true)
                Button("Seal and send") {
                    model.addKey(name: name.trimmingCharacters(in: .whitespaces), value: value, hosts: hosts) {
                        name = ""; value = ""; hosts = ""; open = false
                    }
                }.buttonStyle(SolidButton()).disabled(model.busy || name.trimmingCharacters(in: .whitespaces).isEmpty || value.isEmpty)
            }
        }
    }
}
