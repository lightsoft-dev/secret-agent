import SwiftUI

// Sky palette for both the menu bar and the vault window.
extension Color {
    init(light: UInt32, dark: UInt32? = nil) {
        self.init(nsColor: NSColor(name: nil) { appearance in
            let hex = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? (dark ?? light) : light
            return NSColor(srgbRed: CGFloat((hex >> 16) & 255) / 255, green: CGFloat((hex >> 8) & 255) / 255, blue: CGFloat(hex & 255) / 255, alpha: 1)
        })
    }
    static let ground = Color(light: 0xf5faff, dark: 0x1a3450)
    static let paper = Color(light: 0xffffff, dark: 0x203e5c)
    static let ink = Color(light: 0x123354, dark: 0xf3faff)
    static let muted = Color(light: 0x46627d, dark: 0xbed3e6)
    static let line = Color(light: 0xd6e7f6, dark: 0x385775)
    static let edge = Color(light: 0x7898b5, dark: 0x779bbc)
    static let action = Color(light: 0x0567a9, dark: 0x93dcff)
    static let actionInk = Color(light: 0x07355b)
    static let sky = Color(light: 0x76ceff, dark: 0x87d5ff)
    static let actionTint = Color(light: 0xe4f5ff, dark: 0x2b5172)
    static let panel = Color(light: 0xddf2ff, dark: 0x2b5074)
    static let panelDim = Color(light: 0x315a7b, dark: 0xcbe8ff)
    static let detail = Color(light: 0x087bc4, dark: 0x9fdfff)
    static let inactive = Color(light: 0xadd9f7, dark: 0x52799e)
    static let warning = Color(light: 0x8a500a, dark: 0xffda98)
    static let warningTint = Color(light: 0xfff5e3, dark: 0x493923)
    static let danger = Color(light: 0xae3047, dark: 0xffadba)
}

func clock(_ seconds: Double) -> String {
    let s = max(0, Int(ceil(seconds)))
    return String(format: "%02d:%02d", s / 60, s % 60)
}

extension Font {
    static let brandTitle = Font.custom("AvenirNext-Bold", size: 23)
    static let panelTitle = Font.custom("AvenirNext-Bold", size: 21)
    static let keyName = Font.system(size: 13, weight: .semibold, design: .monospaced)
}

extension View {
    func surface(fill: Color = .paper, border: Color = .line, radius: CGFloat = 16) -> some View {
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
        configuration.label.font(.system(size: 14, weight: .bold)).frame(maxWidth: .infinity, minHeight: 41)
            .foregroundStyle(enabled ? Color.actionInk : Color.muted)
            .background(enabled ? Color.sky : Color.line, in: RoundedRectangle(cornerRadius: 10))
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
            .frame(maxWidth: outlined ? .infinity : nil, minHeight: outlined ? 41 : 24)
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
    var icon: String?
    var secure = false
    var monospaced = false
    @FocusState private var focused: Bool
    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(label).font(.system(size: 12, weight: .semibold))
            HStack(spacing: 8) {
                if let icon { Image(systemName: icon).foregroundStyle(Color.muted).accessibilityHidden(true) }
                if secure {
                    SecureField(prompt, text: $text)
                } else {
                    TextField(prompt, text: $text, prompt: Text(prompt).foregroundColor(.muted))
                }
            }
            .textFieldStyle(.plain).font(.system(.body, design: monospaced ? .monospaced : .default))
            .focused($focused).accessibilityLabel(Text(label))
            .padding(.horizontal, 10).frame(minHeight: 38)
            .background(Color.paper, in: RoundedRectangle(cornerRadius: 9))
            .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(focused ? Color.action : Color.edge, lineWidth: focused ? 2 : 1))
        }
    }
}

/// The masthead's three-quarter ring and center dot.
private struct Mark: View {
    let size: CGFloat
    private let color = Color.actionInk

    var body: some View {
        ZStack {
            Circle().trim(from: 0, to: 0.75)
                .stroke(color, style: StrokeStyle(lineWidth: size / 9, lineCap: .round))
                .rotationEffect(.degrees(-90))
                .frame(width: size * 0.62, height: size * 0.62)
            Circle().fill(color).frame(width: size / 5, height: size / 5)
        }
        .frame(width: size, height: size)
        .background(Color.sky, in: RoundedRectangle(cornerRadius: size * 0.31))
        .accessibilityHidden(true)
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
        .background(Color.paper)
    }
}

struct PopoverView: View {
    @Environment(\.openWindow) private var openWindow
    @ObservedObject var model: Model
    @State private var toolsOpen = false

    private var showsCode: Bool { model.enrollment == .notEnrolled && !model.pairCode.isEmpty }
    /// Wider only while the large pairing code shows.
    private var inset: CGFloat { showsCode ? 16 : 18 }
    var width: CGFloat { showsCode ? CodeImage.pairingSize + 2 * inset : 380 }

    private var status: (String, Color) {
        switch model.enrollment {
        case .unknown: return ("Checking", .muted)
        case .active: return ("Paired", .action)
        case .pending: return ("Awaiting phone", .action)
        case .awaitingHost: return ("Awaiting hub host", .action)
        case .unreachable: return ("Hub unreachable", .danger)
        case .removed: return ("Removed from vault", .danger)
        case .notEnrolled:
            switch model.pairState {
            case .idle: return ("Unpaired", .muted)
            case .expired: return ("Expired", .warning)
            default: return ("Pairing", .muted)
            }
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 8) {
                    Mark(size: 26)
                    Text("secret-agent").font(.custom("AvenirNext-Bold", size: 16)).kerning(-0.6)
                    Spacer()
                    Circle().fill(status.1).frame(width: 7, height: 7)
                    Text(status.0).font(.system(size: 12, weight: .semibold)).foregroundStyle(status.1)
                }
                if !model.message.isEmpty {
                    Label(model.message, systemImage: model.messageIsError ? "exclamationmark.triangle" : "checkmark.circle")
                        .font(.callout).fixedSize(horizontal: false, vertical: true)
                        .foregroundStyle(model.messageIsError ? Color.danger : Color.action)
                        .padding(10).frame(maxWidth: .infinity, alignment: .leading)
                        .background(model.messageIsError ? Color.danger.opacity(0.08) : Color.actionTint,
                                    in: RoundedRectangle(cornerRadius: 10))
                }
                switch model.enrollment {
                case .unknown: Text("Contacting the local daemon…").foregroundStyle(Color.muted)
                case .notEnrolled: PairingView(model: model)
                case .removed:
                    Text("The phone removed this Mac").font(.panelTitle)
                    Text("It can no longer ask for keys. To pair again, delete ~/.secret-agent/device.json, then reopen this window.")
                        .foregroundStyle(Color.muted)
                case .pending: pendingApproval
                case .awaitingHost: awaitingHost
                case .active, .unreachable: station
                }
            }
            .padding(.horizontal, inset).padding(.top, 15).padding(.bottom, 18)
            if model.enrollment != .notEnrolled || model.pairState == .idle { footer }
        }
        .frame(width: width)
        .background(Color.paper).foregroundStyle(Color.ink).tint(Color.action)
    }

    @ViewBuilder private var station: some View {
        AccessSummary(computer: model.computer, waiting: model.waiting.count, leases: model.activeLeases, now: model.now)
        if model.enrollment == .active {
            ForEach(model.waiting) { item in
                RequestCard(item: item, vault: model.vault)
            }
            Button {
                openWindow(id: "vault")
                NSApp.activate(ignoringOtherApps: true)
            } label: {
                Label("Open vault", systemImage: "lock")
            }.buttonStyle(SolidButton())
        }
        Rule()
        ActiveAccess(model: model)
        if toolsOpen {
            Rule()
            Text(verbatim: model.computer + " · " + model.hub).font(.callout).foregroundStyle(Color.muted)
            Button {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(model.mcpCommand, forType: .string)
                model.message = "Command copied. Run it in a terminal to give Claude Code these tools."
                model.messageIsError = false
            } label: {
                Label("Copy the MCP setup command", systemImage: "doc.on.doc")
            }.buttonStyle(LinkButton())
            AddKeyView(model: model)
        }
    }

    private var footer: some View {
        VStack(spacing: 0) {
            Rule()
            HStack(spacing: 16) {
                HStack(spacing: 7) {
                    Toggle("Start at login", isOn: Binding(get: { model.launchAtLogin }, set: model.setLaunchAtLogin))
                        .toggleStyle(.switch).controlSize(.small).labelsHidden()
                    Text("Start at login").accessibilityHidden(true)
                }
                Spacer()
                if model.enrollment == .active || model.enrollment == .unreachable {
                    Button { toolsOpen.toggle() } label: {
                        Label("Tools", systemImage: toolsOpen ? "chevron.up" : "chevron.down")
                    }.buttonStyle(LinkButton(color: .muted)).help("Send a key, copy MCP setup or see the hub")
                }
                Button { NSApp.terminate(nil) } label: { Label("Quit", systemImage: "power") }
                    .buttonStyle(LinkButton(color: .muted))
            }
            .font(.system(size: 12, weight: .medium)).foregroundStyle(Color.muted)
            .padding(.horizontal, 18).frame(height: 46)
        }.background(Color.ground)
    }

    private func plate<Content: View>(_ legend: String, waiting: Bool = false, @ViewBuilder content: () -> Content) -> some View {
        let indicator = waiting ? Color.warning : Color.action
        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Circle().fill(indicator).frame(width: 7, height: 7)
                Legend(legend, color: indicator)
            }
            content()
        }
        .padding(16).foregroundStyle(Color.ink)
        .surface(fill: .panel, border: .line, radius: 18)
    }

    private var fingerprint: some View {
        Text(model.fingerprint.isEmpty ? "—" : model.fingerprint)
            .font(.system(size: 18, weight: .semibold, design: .monospaced)).textSelection(.enabled)
            .foregroundStyle(Color.action).padding(12).frame(maxWidth: .infinity)
            .background(Color.paper, in: RoundedRectangle(cornerRadius: 10))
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
