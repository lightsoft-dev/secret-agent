import SwiftUI

// Guard post tokens: the same values as the phone (design/NOTES-v2.md).
extension Color {
    init(light: UInt32, dark: UInt32? = nil) {
        self.init(nsColor: NSColor(name: nil) { appearance in
            let hex = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? (dark ?? light) : light
            return NSColor(srgbRed: CGFloat((hex >> 16) & 255) / 255, green: CGFloat((hex >> 8) & 255) / 255, blue: CGFloat(hex & 255) / 255, alpha: 1)
        })
    }
    static let ground = Color(light: 0xf8faf9, dark: 0x0b1414)
    static let field = Color(light: 0xffffff, dark: 0x142221)
    static let ink = Color(light: 0x102220, dark: 0xf0f8f5)
    static let muted = Color(light: 0x506360, dark: 0xadc0bc)
    static let line = Color(light: 0xd6e0dd, dark: 0x2d403e)
    static let edge = Color(light: 0x798c88, dark: 0x768c88)
    static let action = Color(light: 0x006c51, dark: 0x92f1c4)
    static let actionInk = Color(light: 0xffffff, dark: 0x0b3027)
    static let accent = action
    static let actionTint = Color(light: 0xe2f4ed, dark: 0x17382e)
    static let danger = Color(light: 0xb02c34, dark: 0xff9c9f)

    // The instrument and terminal keep their dark finish in both appearances.
    static let panel = Color(light: 0x102625)
    static let panelInk = Color(light: 0xf3fbf8)
    static let panelDim = Color(light: 0xb3c9c5)
    static let terminal = Color(light: 0x0c1c1d)
    static let metal = Color(light: 0x395653)
    static let etch = Color(light: 0x86a8a1)
    static let rail = Color(light: 0x577872)
    static let gate = Color(light: 0x203e3b)
    static let signal = Color(light: 0x92f1c4)
    static let waiting = Color(light: 0xffd28d)
}

private func clock(_ seconds: Double) -> String {
    let s = max(0, Int(seconds))
    return String(format: "%d:%02d", s / 60, s % 60)
}

private let modeLabels = ["http": "Send an HTTP header", "ssh": "Connect over SSH", "fill": "Fill a password", "run": "Pass the value to a command"]

private extension View {
    func surface(fill: Color = .field, border: Color = .line, radius: CGFloat = 16) -> some View {
        let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
        return frame(maxWidth: .infinity, alignment: .leading)
            .background(shape.fill(fill).shadow(color: .black.opacity(0.05), radius: 4, y: 2))
            .overlay(shape.strokeBorder(border))
    }
}

private struct Rule: View {
    var body: some View { Rectangle().fill(Color.line).frame(height: 1).accessibilityHidden(true) }
}

struct Legend: View {
    let text: String
    let color: Color
    init(_ text: String, color: Color = .muted) { self.text = text; self.color = color }
    var body: some View {
        Text(text.uppercased()).font(.system(size: 10.5, weight: .semibold, design: .monospaced))
            .kerning(0.65).foregroundStyle(color)
    }
}

struct SolidButton: ButtonStyle {
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.body.weight(.semibold)).frame(maxWidth: .infinity, minHeight: 36)
            .foregroundStyle(enabled ? Color.actionInk : Color.muted)
            .background(enabled ? Color.action : Color.line, in: RoundedRectangle(cornerRadius: 10))
            .contentShape(Rectangle()).opacity(configuration.isPressed ? 0.75 : 1)
    }
}

struct LinkButton: ButtonStyle {
    var color: Color = .action
    var outlined = false
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.system(size: 12, weight: .semibold))
            .foregroundStyle(enabled ? color : Color.muted)
            .frame(maxWidth: outlined ? .infinity : nil, minHeight: outlined ? 34 : 22)
            .overlay { if outlined { RoundedRectangle(cornerRadius: 10).strokeBorder(Color.line) } }
            .contentShape(Rectangle()).opacity(configuration.isPressed ? 0.6 : 1)
    }
}

struct SectionHead<Trailing: View>: View {
    let title: String
    var icon: String? = nil
    @ViewBuilder var trailing: Trailing
    var body: some View {
        HStack(spacing: 8) {
            if let icon { Image(systemName: icon).foregroundStyle(Color.action).accessibilityHidden(true) }
            Text(title).font(.system(size: 15, weight: .semibold)).kerning(-0.3).accessibilityAddTraits(.isHeader)
            Spacer(minLength: 4)
            trailing
        }.frame(minHeight: 24)
    }
}

struct InputField: View {
    let label: String
    let prompt: String
    @Binding var text: String
    var secure = false
    var monospaced = false
    @FocusState private var focused: Bool
    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(label).font(.system(size: 12, weight: .semibold))
            Group {
                if secure {
                    SecureField(prompt, text: $text)
                } else {
                    TextField(prompt, text: $text, prompt: Text(prompt).foregroundColor(.muted))
                }
            }
            .textFieldStyle(.plain).font(.system(.body, design: monospaced ? .monospaced : .default))
            .focused($focused).accessibilityLabel(Text(label))
            .padding(.horizontal, 10).frame(minHeight: 32)
            .background(Color.field, in: RoundedRectangle(cornerRadius: 9))
            .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(focused ? Color.action : Color.edge, lineWidth: focused ? 2 : 1))
        }
    }
}

/// The same three-quarter ring appears on the mast and the closed shutter.
private struct Mark: View {
    let size: CGFloat
    var color = Color.signal

    var body: some View {
        ZStack {
            Circle().trim(from: 0, to: 0.75)
                .stroke(color, lineWidth: size / 12)
                .rotationEffect(.degrees(-90))
                .frame(width: size * 0.56, height: size * 0.56)
            Circle().fill(color).frame(width: size / 6, height: size / 6)
        }
        .frame(width: size, height: size)
        .background(Color.panel, in: RoundedRectangle(cornerRadius: size * 0.31))
        .accessibilityHidden(true)
    }
}

/// Geometry follows .elevation in the web app. The open shutter uncovers the grid.
private struct Shutter: View {
    let open: Bool
    let waiting: Bool

    var body: some View {
        let indicator = waiting ? Color.waiting : Color.signal
        Canvas { context, size in
            let w = size.width, h = size.height
            let side = (w * 0.19).rounded()
            let top = (h * 0.04).rounded()
            let rim: CGFloat = 4

            var dots = Path()
            for x in stride(from: (w / 2).truncatingRemainder(dividingBy: 12), to: w, by: 12) {
                for y in stride(from: CGFloat(5), to: h - 2, by: 12) {
                    dots.addEllipse(in: CGRect(x: x - 1, y: y - 1, width: 2, height: 2))
                }
            }
            context.fill(dots, with: .color(Color.metal))

            for x in [CGFloat.zero, w - side + 3] {
                let length = side - 3
                let post = x == 0 ? 10 : w - 12
                var rails = Path()
                rails.addRect(CGRect(x: post, y: h * 0.32, width: 2, height: h * 0.68))
                for y in [h * 0.4, h * 0.82] {
                    rails.addRect(CGRect(x: x, y: y.rounded(), width: length, height: 1))
                }
                context.fill(rails, with: .color(Color.rail))
                context.fill(Path(CGRect(x: x, y: h - 2, width: length, height: 2)), with: .color(Color.etch))
            }

            let frame = CGRect(x: side + rim / 2, y: top + rim / 2, width: w - 2 * side - rim, height: h - top - 2 - rim / 2)
            var arch = Path()
            arch.move(to: CGPoint(x: frame.minX, y: frame.maxY))
            arch.addLine(to: CGPoint(x: frame.minX, y: frame.minY + 6))
            arch.addQuadCurve(to: CGPoint(x: frame.minX + 6, y: frame.minY), control: frame.origin)
            arch.addLine(to: CGPoint(x: frame.maxX - 6, y: frame.minY))
            arch.addQuadCurve(to: CGPoint(x: frame.maxX, y: frame.minY + 6),
                              control: CGPoint(x: frame.maxX, y: frame.minY))
            arch.addLine(to: CGPoint(x: frame.maxX, y: frame.maxY))
            context.stroke(arch, with: .color(Color.etch), lineWidth: rim)

            let height = frame.height - rim / 2
            let door = CGRect(x: side + 8, y: top + rim, width: frame.width + rim - 16,
                              height: open ? (height * 0.28).rounded() : height)
            context.fill(Path(door), with: .color(Color.gate))
            for y in stride(from: door.minY + 8, to: door.maxY - 2, by: 10) {
                let groove = CGRect(x: door.minX, y: y, width: door.width, height: 1)
                context.fill(Path(groove), with: .color(Color.metal))
                context.fill(Path(groove.offsetBy(dx: 0, dy: 1)), with: .color(Color.panel))
            }
            let edge: CGFloat = waiting ? 5 : 3
            context.fill(Path(CGRect(x: door.minX, y: door.maxY - edge, width: door.width, height: edge)),
                         with: .color(indicator))
        }
        .overlay {
            if !open {
                Mark(size: 28, color: indicator)
                    .clipShape(Circle())
                    .overlay(Circle().stroke(Color.rail, lineWidth: 1))
                    .background(Circle().fill(Color.gate).padding(-5))
                    .offset(y: 2)
            }
        }
        .accessibilityHidden(true)
    }
}

/// Size the live menu bar window to its contents, with scrolling for long lists
/// and the expanded form. A snapshot still measures the entire PopoverView.
struct MenuBarPopover: View {
    let model: Model
    @State private var height: CGFloat = 380

    var body: some View {
        let available = NSScreen.main?.visibleFrame.height ?? 800
        ScrollView {
            PopoverView(model: model)
                .onGeometryChange(for: CGFloat.self, of: { $0.size.height }) { height = $0 }
        }
        .frame(width: 380, height: min(height, available - 40))
        .background(Color.ground)
    }
}

struct PopoverView: View {
    @ObservedObject var model: Model

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            mast
            if !model.message.isEmpty {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Image(systemName: model.messageIsError ? "exclamationmark.triangle" : "checkmark.circle")
                        .accessibilityHidden(true)
                    Text(model.message).fixedSize(horizontal: false, vertical: true)
                }
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(model.messageIsError ? Color.danger : Color.action)
                .padding(10).frame(maxWidth: .infinity, alignment: .leading)
                .background(model.messageIsError ? Color.danger.opacity(0.08) : Color.actionTint,
                            in: RoundedRectangle(cornerRadius: 10))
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
            Mark(size: 30)
            Text("secret-agent").font(.system(size: 17, weight: .bold)).kerning(-0.5)
            Spacer()
            let (label, color): (String, Color) = switch model.enrollment {
            case .active: ("Paired", .action)
            case .pending: ("Awaiting phone", .accent)
            case .awaitingHost: ("Awaiting hub host", .accent)
            case .unreachable: ("Hub unreachable", .danger)
            case .removed: ("Removed from vault", .danger)
            default: ("Unpaired", .muted)
            }
            Legend(label, color: color)
                .padding(.vertical, 4).padding(.horizontal, 8)
                .background(color.opacity(0.10), in: Capsule())
        }
        .padding(.bottom, 12).overlay(alignment: .bottom) { Rule() }
    }

    private func plate<Content: View>(_ legend: String, waiting: Bool = false, @ViewBuilder content: () -> Content) -> some View {
        let indicator = waiting ? Color.waiting : Color.signal
        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Circle().fill(indicator).frame(width: 7, height: 7)
                Legend(legend, color: indicator)
            }
            content()
        }
        .padding(16).foregroundStyle(Color.panelInk)
        .surface(fill: .panel, border: .metal, radius: 18)
    }

    private var fingerprint: some View {
        Text(model.fingerprint.isEmpty ? "—" : model.fingerprint)
            .font(.system(size: 18, weight: .semibold, design: .monospaced)).textSelection(.enabled)
            .foregroundStyle(Color.signal).padding(12).frame(maxWidth: .infinity)
            .background(Color.terminal, in: RoundedRectangle(cornerRadius: 10))
    }

    private var pendingApproval: some View {
        plate("Pairing in progress", waiting: true) {
            Text("Compare on your phone").font(.system(size: 20, weight: .semibold)).kerning(-0.6)
            Text("Open the review on your phone. Pair this Mac only if every group below matches what the phone shows.")
                .font(.system(size: 12)).foregroundStyle(Color.panelDim).fixedSize(horizontal: false, vertical: true)
            fingerprint
        }
    }

    private var awaitingHost: some View {
        plate("Phone approved") {
            Text("Waiting for the hub’s host").font(.system(size: 20, weight: .semibold)).kerning(-0.6)
            Text("This hub admits computers by hand. On the machine that runs the hub, check this fingerprint and run the command.")
                .font(.system(size: 12)).foregroundStyle(Color.panelDim).fixedSize(horizontal: false, vertical: true)
            fingerprint
            Text("secret-agent-hub admit \(model.deviceId)").font(.system(size: 11, design: .monospaced)).textSelection(.enabled)
        }
    }

    @ViewBuilder private var station: some View {
        plate("This computer", waiting: !model.waiting.isEmpty) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(String(format: "%02d", model.waiting.count)).font(.system(size: 38, weight: .medium, design: .monospaced)).kerning(-2)
                Text("at the phone").font(.system(size: 20, weight: .bold)).kerning(-0.5)
            }
            Text(model.waiting.first.map { "Awaiting a decision · \($0.secret)" } ?? "No request is waiting on your phone.").font(.body).foregroundStyle(Color.panelDim)
            Shutter(open: !model.leases.isEmpty, waiting: !model.waiting.isEmpty).frame(height: 64).padding(.top, 4)
            HStack {
                Text(model.leases.isEmpty ? "Access closed" : "Access open")
                    .foregroundStyle(model.leases.isEmpty ? Color.panelInk : Color.signal)
                Spacer()
                Text("\(model.leases.count) lease\(model.leases.count == 1 ? "" : "s")")
            }.font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                .textCase(.uppercase).kerning(0.65).foregroundStyle(Color.panelDim)
        }

        ForEach(model.waiting) { w in
            VStack(alignment: .leading, spacing: 3) {
                Legend("Decide on your phone", color: .accent)
                Text(w.secret).font(.system(size: 13, weight: .semibold, design: .monospaced))
                Text("\(modeLabels[w.mode] ?? w.mode) · \(w.target)").font(.system(size: 12))
                Text("\(w.session) · requested \(w.asksFor)").font(.system(size: 12, design: .monospaced)).foregroundStyle(Color.muted)
            }
            .padding(12).surface()
        }

        VStack(alignment: .leading, spacing: 8) {
            SectionHead(title: "Leases held here") {
                if !model.leases.isEmpty {
                    Button("Give all back") { model.revokeAll() }.buttonStyle(LinkButton(color: .danger)).disabled(model.busy)
                }
            }
            if model.leases.isEmpty {
                Label("This Mac holds no key right now.", systemImage: "circle")
                    .font(.system(size: 12)).foregroundStyle(Color.muted)
            }
            ForEach(model.leases) { lease in
                Rule()
                LeaseRow(lease: lease, now: model.now, busy: model.busy) { model.revoke(secret: lease.secret) }
            }
        }
        .padding(.horizontal, 14).padding(.vertical, 12).surface()
        AddKeyView(model: model)
    }

    private var footer: some View {
        VStack(alignment: .leading, spacing: 8) {
            Rule()
            if model.enrollment == .active || model.enrollment == .unreachable {
                if !model.computer.isEmpty { Legend("\(model.computer) · \(model.hub)") }
                Button {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(model.mcpCommand, forType: .string)
                    model.message = "Command copied. Run it in a terminal to give Claude Code these tools."
                    model.messageIsError = false
                } label: {
                    Label("Copy the MCP setup command", systemImage: "doc.on.doc")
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
                Text(lease.secret).font(.system(size: 14, weight: .semibold, design: .monospaced))
                Spacer()
                Text(clock(left)).font(.system(size: 21, weight: .medium, design: .monospaced))
                    .kerning(-1).foregroundStyle(Color.accent).fixedSize()
            }
            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Capsule().fill(Color.line)
                    Capsule().fill(Color.accent).frame(width: geo.size.width * min(1, max(0, left / total)))
                }
            }.frame(height: 6).padding(.vertical, 5).accessibilityHidden(true)
            Text("\(modeLabels[lease.mode] ?? lease.mode) · \(lease.target)").font(.system(size: 12))
            HStack {
                Text("\(lease.session) · \(lease.uses) use\(lease.uses == 1 ? "" : "s")\(lease.maxUses.map { " of \($0)" } ?? "")").font(.system(size: 11, design: .monospaced)).foregroundStyle(Color.muted)
                Spacer()
                Button("Give back", action: revoke).buttonStyle(LinkButton(color: .danger)).disabled(busy).fixedSize()
            }
        }
    }
}

/// A QR code drawn by Core Image, always dark on white so any phone camera reads it.
struct CodeImage: View {
    private static let context = CIContext()
    private static let size: CGFloat = 288
    @Environment(\.displayScale) private var displayScale
    let text: String

    var body: some View {
        if let image = Self.make(text, displayScale: displayScale) {
            Image(image, scale: displayScale, label: Text("Pairing code")).interpolation(.none)
                .frame(width: Self.size, height: Self.size)
                .background(Color.white, in: RoundedRectangle(cornerRadius: 12))
                .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Color.line))
        }
    }

    static func make(_ text: String, displayScale: CGFloat) -> CGImage? {
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(text.utf8), forKey: "inputMessage")
        filter.setValue("L", forKey: "inputCorrectionLevel")
        guard let output = filter.outputImage else { return nil }
        // Rasterize at an integral number of pixels per module, leaving a four-module quiet zone.
        let pixels = floor(size * displayScale / (output.extent.width + 8))
        let qr = output.samplingNearest().transformed(by: CGAffineTransform(scaleX: pixels, y: pixels))
        return context.createCGImage(qr, from: qr.extent)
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
                Legend("Pairing withdrawn", color: .danger)
                Text("The phone removed this Mac").font(.system(size: 20, weight: .semibold)).kerning(-0.6)
                Text("It can no longer ask for keys. To pair again, delete ~/.secret-agent/device.json, then reopen this window.")
                    .font(.system(size: 12)).foregroundStyle(Color.muted).fixedSize(horizontal: false, vertical: true)
            } else if !model.pairCode.isEmpty {
                Legend("Waiting to be scanned", color: .accent)
                Text("Scan this with your phone").font(.system(size: 20, weight: .semibold)).kerning(-0.6)
                CodeImage(text: model.pairCode).frame(maxWidth: .infinity)
                    .padding(.vertical, 8).background(Color.actionTint, in: RoundedRectangle(cornerRadius: 16))
                Text("In the phone app, open Device roster and choose Scan a computer’s code. The code works for 10 minutes and for one phone.")
                    .font(.system(size: 12)).foregroundStyle(Color.muted).fixedSize(horizontal: false, vertical: true)
                Button("Stop showing the code") { model.cancelPairing() }
                    .buttonStyle(LinkButton(color: .danger, outlined: true))
            } else {
                Legend("Pair this computer", color: .action)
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
            SectionHead(title: "Send a key to the phone", icon: "iphone.and.arrow.forward") {
                Button { open.toggle() } label: {
                    HStack(spacing: 4) {
                        Text(open ? "Close" : "Open form")
                        Image(systemName: open ? "chevron.up" : "chevron.down").font(.caption).accessibilityHidden(true)
                    }
                }.buttonStyle(LinkButton())
            }
            if open {
                Rule()
                Text("The value is sealed for your phone before it leaves this Mac. The phone saves it only after you accept it there, and this Mac cannot read it back.")
                    .font(.system(size: 12)).foregroundStyle(Color.muted).fixedSize(horizontal: false, vertical: true)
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
        .padding(.horizontal, 14).padding(.vertical, 12).surface()
    }
}
