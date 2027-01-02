import SwiftUI

// The same values as the iPhone and web apps (design/NOTES-v2.md), for the menu bar and the vault window.
extension Color {
    init(light: UInt32, dark: UInt32? = nil) {
        self.init(nsColor: NSColor(name: nil) { appearance in
            let hex = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? (dark ?? light) : light
            return NSColor(srgbRed: CGFloat((hex >> 16) & 255) / 255, green: CGFloat((hex >> 8) & 255) / 255, blue: CGFloat(hex & 255) / 255, alpha: 1)
        })
    }
    static let ground = Color(light: 0xf8faf9, dark: 0x0b1414)
    static let paper = Color(light: 0xffffff, dark: 0x142221)
    static let ink = Color(light: 0x102220, dark: 0xf0f8f5)
    static let muted = Color(light: 0x506360, dark: 0xadc0bc)
    static let line = Color(light: 0xd6e0dd, dark: 0x2d403e)
    static let edge = Color(light: 0x798c88, dark: 0x768c88)
    static let action = Color(light: 0x006c51, dark: 0x92f1c4)
    static let actionInk = Color(light: 0xffffff, dark: 0x0b3027)
    static let actionFill = Color(light: 0x006c51, dark: 0x92f1c4)
    static let actionTint = Color(light: 0xe2f4ed, dark: 0x17382e)
    static let panel = Color(light: 0xe2f4ed, dark: 0x1a312d)
    static let panelDim = Color(light: 0x3f5c55, dark: 0xb3c9c5)
    static let detail = Color(light: 0x0a8765, dark: 0x92f1c4)
    static let inactive = Color(light: 0xb5d5c9, dark: 0x395653)
    static let warning = Color(light: 0x8a500a, dark: 0xffd28d)
    static let warningTint = Color(light: 0xfff5e3, dark: 0x3a2f1c)
    static let danger = Color(light: 0xb02c34, dark: 0xff9c9f)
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
            .background(enabled ? Color.actionFill : Color.line, in: RoundedRectangle(cornerRadius: 10))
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

/// The key and phone of the app icon (design/icon/glyph.svg), in the current foreground color.
struct Glyph: View {
    private static let image: NSImage = {
        let path = "M17.1 1.87 L20.72 5.02 Q22.79 6.82 20.99 8.9 L15.54 15.16 Q13.74 17.24 11.66 15.43 L11.25 15.07 Q10.87 14.74 10.54 15.12 L9.49 16.33 L11.15 17.76 Q11.56 18.12 11.2 18.53 L10.44 19.4 Q10.08 19.82 9.67 19.45 L8.02 18.03 L6.8 19.42 L8.46 20.85 Q8.87 21.21 8.51 21.62 L7.75 22.49 Q7.39 22.91 6.98 22.54 L5.33 21.12 L4.84 21.69 Q4.64 21.91 4.29 21.94 L3.26 22.01 Q2.38 22.07 2.32 21.2 L2.2 19.42 Q2.17 19.04 2.4 18.77 L7.71 12.66 Q8.04 12.28 7.7 11.92 Q6.13 10.29 7.77 8.4 L13.22 2.14 Q15.02 0.06 17.1 1.87Z M16.03 3.52 Q15.25 2.85 14.57 3.62 L9.43 9.54 Q8.76 10.32 9.53 10.99 L12.73 13.78 Q13.51 14.45 14.19 13.68 L19.33 7.76 Q20 6.98 19.23 6.31Z M15.8 5.59 L17.21 6.81 C18.03 7.53 16.97 8.75 16.14 8.04 L14.74 6.82 C13.92 6.1 14.98 4.88 15.8 5.59Z"
        let svg = "<svg xmlns='http://www.w3.org/2000/svg' width='24' height='24' viewBox='0 0 24 24'><path d='\(path)'/></svg>"
        let image = NSImage(data: Data(svg.utf8)) ?? NSImage()
        image.isTemplate = true
        return image
    }()

    var body: some View {
        Image(nsImage: Self.image).resizable().scaledToFit().accessibilityHidden(true)
    }
}

private struct Mark: View {
    let size: CGFloat

    var body: some View {
        Glyph().foregroundStyle(Color(light: 0xe9ebee)).frame(width: size * 0.74, height: size * 0.74)
            .frame(width: size, height: size)
            .background(Color(light: 0x24272b), in: RoundedRectangle(cornerRadius: size * 0.25))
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
            copyButton("Copy the agent skill install command", Model.skillCommand,
                       done: "Command copied. Run it in a terminal to teach your agents to use secret-agent.")
            copyButton("Copy the MCP setup command", model.mcpCommand,
                       done: "Command copied. Run it in a terminal to give Claude Code these tools.")
            AddKeyView(model: model)
        }
    }

    private func copyButton(_ title: String, _ command: String, done: String) -> some View {
        Button {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(command, forType: .string)
            model.message = done
            model.messageIsError = false
        } label: {
            Label(title, systemImage: "doc.on.doc")
        }.buttonStyle(LinkButton())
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
                    }.buttonStyle(LinkButton(color: .muted)).help("Send a key, set up an agent or see the hub")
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
