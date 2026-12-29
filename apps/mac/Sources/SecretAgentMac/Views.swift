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
    static let signal = Color(light: 0x92f1c4)
    static let waiting = Color(light: 0xffd28d)
}

private func clock(_ seconds: Double) -> String {
    let s = max(0, Int(seconds))
    return String(format: "%d:%02d", s / 60, s % 60)
}

private let modeLabels = ["http": "Send an HTTP header", "ssh": "Connect over SSH", "fill": "Fill a password", "run": "Pass the value to a command"]

extension View {
    func surface(fill: Color = .field, border: Color = .line, radius: CGFloat = 16) -> some View {
        let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
        return frame(maxWidth: .infinity, alignment: .leading)
            .background(shape.fill(fill).shadow(color: .black.opacity(0.05), radius: 4, y: 2))
            .overlay(shape.strokeBorder(border))
    }
}

struct Rule: View {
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

/// The masthead's three-quarter ring and center dot.
private struct Mark: View {
    let size: CGFloat
    private let color = Color.signal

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

/// Same 84-unit drawing as elevation() in the web app, scaled uniformly to fit.
private struct LockIllustration: View {
    let open: Bool
    let waiting: Bool

    var body: some View {
        Canvas { context, size in
            let scale = min(size.width / 168, size.height / 84)
            context.translateBy(x: size.width / 2, y: size.height / 2)
            // Fade the panel's dot grid away from the silhouette.
            let edge = size.height * 1.125
            for x in stride(from: CGFloat(12), to: size.width / 2, by: 12) where x > edge * 0.6 {
                var dots = Path()
                for y in stride(from: CGFloat.zero, to: size.height / 2, by: 12) {
                    for dx in [-x, x] {
                        dots.addPath(disk(dx, y, 1))
                        if y > 0 { dots.addPath(disk(dx, -y, 1)) }
                    }
                }
                let opacity = min(1, (x / edge - 0.6) / 0.4)
                context.fill(dots, with: .color(Color.metal.opacity(opacity)))
            }
            context.scaleBy(x: scale, y: scale)
            context.translateBy(x: open ? -22 : waiting ? -44 : 0, y: -42)

            // Pivot the shackle at the left socket, behind the lock face.
            let lift: CGFloat = open ? 1 : 0
            var hinge = context
            hinge.translateBy(x: -16, y: 37 - 4 * lift)
            hinge.rotate(by: .degrees(-18 * lift))
            var arch = Path()
            arch.move(to: CGPoint(x: 0, y: 11))
            arch.addArc(center: CGPoint(x: 16, y: -6), radius: 16,
                        startAngle: .degrees(180), endAngle: .degrees(360), clockwise: false)
            arch.addLine(to: CGPoint(x: 32, y: 0))
            hinge.stroke(arch, with: .color(open ? Color.signal : Color.panelInk), lineWidth: 8)

            let face = CGRect(x: -32, y: 37, width: 64, height: 38)
            context.fill(Path(roundedRect: face.offsetBy(dx: 0, dy: 4), cornerRadius: 10), with: .color(Color.etch))
            context.fill(Path(roundedRect: face, cornerRadius: 10), with: .color(Color.panelDim))
            context.fill(disk(0, 52, 7), with: .color(Color.panel))
            context.fill(polygon([(-3, 56), (3, 56), (6, 67), (-6, 67)]), with: .color(Color.panel))

            guard open || waiting else { return }
            context.translateBy(x: open ? 0 : 44, y: 52)
            let key = open ? Color.signal : Color.waiting
            let blade = polygon([(0, 0), (4, -4), (48, -4), (48, 4), (27, 4), (27, 11),
                                 (21, 11), (21, 4), (16, 4), (16, 13), (10, 13), (10, 4), (4, 4)])
            context.stroke(blade, with: .color(Color.panel), style: StrokeStyle(lineWidth: 4, lineJoin: .round))
            context.fill(blade, with: .color(key))
            context.fill(disk(60, 0, 16), with: .color(key))
            context.fill(disk(60, 0, 8), with: .color(Color.panel))
            if open && waiting { context.fill(disk(60, 0, 4), with: .color(Color.waiting)) }
        }
        .accessibilityHidden(true)
    }

    private func disk(_ x: CGFloat, _ y: CGFloat, _ r: CGFloat) -> Path {
        Path(ellipseIn: CGRect(x: x - r, y: y - r, width: 2 * r, height: 2 * r))
    }

    private func polygon(_ points: [(CGFloat, CGFloat)]) -> Path {
        Path { path in
            path.addLines(points.map { CGPoint(x: $0.0, y: $0.1) })
            path.closeSubpath()
        }
    }
}

/// Size the live menu bar window to its contents, with scrolling for long lists
/// and the expanded form. A snapshot still measures the entire PopoverView.
struct MenuBarPopover: View {
    @ObservedObject var model: Model
    @State private var height: CGFloat = 380

    var body: some View {
        let available = NSScreen.main?.visibleFrame.height ?? 800
        let content = PopoverView(model: model)
        ScrollView {
            content
                .onGeometryChange(for: CGFloat.self, of: { $0.size.height }) { height = $0 }
        }
        .frame(width: content.width, height: min(height, available - 40))
        .background(Color.ground)
    }
}

struct PopoverView: View {
    @Environment(\.openWindow) private var openWindow
    @ObservedObject var model: Model

    private let inset: CGFloat = 16
    var width: CGFloat {
        model.enrollment == .notEnrolled && !model.pairCode.isEmpty
            ? CodeImage.pairingSize + 2 * inset : 380
    }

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
        .padding(inset)
        .frame(width: width)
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
                Text("waiting").font(.system(size: 20, weight: .bold)).kerning(-0.5)
            }
            Text(model.waiting.first.map { "Awaiting a decision · \($0.secret)" } ?? "No request is waiting.").font(.body).foregroundStyle(Color.panelDim)
            LockIllustration(open: !model.leases.isEmpty, waiting: !model.waiting.isEmpty).frame(height: 64).padding(.top, 4)
            HStack {
                Text(model.leases.isEmpty ? "Access closed" : "Access open")
                    .foregroundStyle(model.leases.isEmpty ? Color.panelInk : Color.signal)
                Spacer()
                Text("\(model.leases.count) lease\(model.leases.count == 1 ? "" : "s")")
            }.font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                .textCase(.uppercase).kerning(0.65).foregroundStyle(Color.panelDim)
        }

        if model.enrollment == .active {
            Button {
                openWindow(id: "vault")
                NSApp.activate(ignoringOtherApps: true)
            } label: {
                Label("Open vault", systemImage: "lock.open")
            }.buttonStyle(SolidButton())
        }

        ForEach(model.waiting) { w in
            VStack(alignment: .leading, spacing: 3) {
                Legend(model.vault.enabled ? "Review in the vault or on your phone" : "Review on your phone", color: .accent)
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
    static let pairingSize: CGFloat = 480
    @Environment(\.displayScale) private var displayScale
    let text: String
    var size: CGFloat = 288

    var body: some View {
        if let image = Self.make(text, size: size, displayScale: displayScale) {
            Image(image, scale: displayScale, label: Text("Pairing code")).interpolation(.none)
                .frame(width: size, height: size)
                .background(Color.white, in: RoundedRectangle(cornerRadius: 12))
                .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Color.line))
        }
    }

    static func make(_ text: String, size: CGFloat, displayScale: CGFloat) -> CGImage? {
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
                HStack {
                    Text("Scan this with your phone").font(.system(size: 20, weight: .semibold)).kerning(-0.6)
                    Spacer()
                    Button("Stop showing the code") { model.cancelPairing() }
                        .buttonStyle(LinkButton(color: .danger))
                }
                Text("In the phone app, open **Device roster** and choose **Scan a computer’s code**.")
                    .font(.system(size: 12)).foregroundStyle(Color.muted).fixedSize(horizontal: false, vertical: true)
                CodeImage(text: model.pairCode, size: CodeImage.pairingSize)
                Legend("Valid for 10 minutes · One phone only", color: .action)
                    .frame(maxWidth: .infinity)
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
                Text("The value is sealed for your phone before it leaves this Mac. The phone saves it only after you accept it there.")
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
