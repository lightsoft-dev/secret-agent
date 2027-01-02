import SecretAgentKit
import SwiftUI

private extension Dictionary where Key == String, Value == Any {
    func s(_ key: String) -> String { self[key] as? String ?? "" }
    func i(_ key: String) -> Int { (self[key] as? NSNumber)?.intValue ?? 0 }
    var rowId: String { s("id") }
    var eventSequence: Int { i("seq") }
    var eventDate: Date { Date(timeIntervalSince1970: TimeInterval(i("at"))) }
}

private func oneLine(_ s: String, _ limit: Int = 240) -> String {
    String(s.map { $0.isNewline || $0 == "\t" ? " " : $0 }.prefix(limit))
}

private func duration(_ secs: Int) -> String {
    secs % 3600 == 0 ? "\(secs / 3600) h" : secs >= 60 ? "\(secs / 60) min" : "\(secs) s"
}

private let defaultHeader = "Authorization: Bearer {}"

/// An http approval covers every request to the host. The daemon attaches the key and hides it in the answer.
private let modeLabels = ["http": "Send requests to this API", "ssh": "Sign in over SSH", "otp": "Get a one-time password", "fill": "Fill a password", "run": "Pass the value to a command"]

/// JSON values cross to the background task that talks to the hub.
struct SendableJSON: @unchecked Sendable {
    let value: JSON
    init(_ value: JSON) { self.value = value }
}

// MARK: - parts

private let mono = Font.system(.body, design: .monospaced)
private let controlShape = RoundedRectangle(cornerRadius: 12, style: .continuous)

private extension View {
    func surface(radius: CGFloat = 16, fill: Color = Palette.field, border: Color = Palette.line) -> some View {
        let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
        return frame(maxWidth: .infinity, alignment: .leading)
            .background(shape.fill(fill).shadow(color: .black.opacity(0.045), radius: 6, y: 3))
            .overlay(shape.strokeBorder(border))
    }

    func sectionTitle() -> some View {
        font(.title3.bold()).kerning(-0.45).accessibilityAddTraits(.isHeader)
    }

    func codeBlock() -> some View {
        font(.system(.title3, design: .monospaced, weight: .semibold))
            .kerning(0.5).lineSpacing(9).multilineTextAlignment(.center)
            .foregroundStyle(Palette.signal).padding(16)
            .frame(maxWidth: .infinity).surface(radius: 12, fill: Palette.panel, border: Palette.metal)
    }
}

private struct Rule: View {
    var body: some View { Rectangle().fill(Palette.line).frame(height: 1).accessibilityHidden(true) }
}

struct Legend: View {
    let text: String
    let color: Color
    let icon: String?
    init(_ text: String, color: Color = Palette.action, icon: String? = nil) {
        self.text = text
        self.color = color
        self.icon = icon
    }
    var body: some View {
        HStack(spacing: 8) {
            if let icon { Image(systemName: icon).font(.body.weight(.medium)).accessibilityHidden(true) }
            Text(text.uppercased()).font(.system(.caption, design: .monospaced, weight: .semibold)).kerning(0.8)
        }
        .foregroundStyle(color)
    }
}

struct Heading: View {
    let text: String
    var monospaced = false
    init(_ text: String, monospaced: Bool = false) { self.text = text; self.monospaced = monospaced }
    var body: some View {
        Text(text)
            .font(.system(.largeTitle, design: monospaced ? .monospaced : .default, weight: .bold))
            .kerning(-1.1).frame(maxWidth: .infinity, alignment: .leading)
            .fixedSize(horizontal: false, vertical: true).accessibilityAddTraits(.isHeader)
    }
}

struct Note: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View {
        Text(text).font(.subheadline).lineSpacing(2).foregroundStyle(Palette.muted)
            .fixedSize(horizontal: false, vertical: true)
    }
}

struct SolidButton: ButtonStyle {
    var fill = Palette.action, ink = Palette.actionInk
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.body.weight(.semibold)).multilineTextAlignment(.center)
            .padding(.vertical, 10).padding(.horizontal, 12)
            .frame(maxWidth: .infinity, minHeight: 50)
            .foregroundStyle(enabled ? ink : Palette.muted)
            .background(enabled ? fill : Palette.line, in: controlShape)
            .contentShape(controlShape).opacity(configuration.isPressed ? 0.78 : 1)
    }
}

struct OutlineButton: ButtonStyle {
    var selected = false
    var choice = false
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(choice ? .subheadline.weight(.semibold) : .body.weight(.semibold))
            .multilineTextAlignment(.center).padding(.vertical, 10).padding(.horizontal, choice ? 6 : 12)
            .frame(maxWidth: .infinity, minHeight: choice ? 46 : 50)
            .foregroundStyle(!enabled ? Palette.muted : selected ? Palette.action : Palette.ink)
            .background(selected ? Palette.tint : Palette.field, in: controlShape)
            .overlay(controlShape.strokeBorder(selected ? Palette.action : Palette.line, lineWidth: selected ? 2 : 1))
            .contentShape(controlShape).opacity(configuration.isPressed ? 0.7 : 1)
    }
}

struct LinkButton: ButtonStyle {
    var color = Palette.action
    var wide = false
    var outlined = false
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.subheadline.weight(.semibold)).foregroundStyle(enabled ? color : Palette.muted)
            .padding(.vertical, 8).frame(minWidth: 44, maxWidth: wide ? .infinity : nil, minHeight: outlined ? 48 : 44)
            .overlay { if outlined { controlShape.strokeBorder(Palette.line) } }
            .contentShape(Rectangle()).opacity(configuration.isPressed ? 0.6 : 1)
    }
}

/// Related facts are grouped under a single caption.
struct Receipt<Content: View>: View {
    let label: String
    var color: Color = Palette.muted
    var icon: String? = nil
    var bottomRule = true
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Legend(label, color: color, icon: icon)
            content
        }
        .padding(.vertical, 16).frame(maxWidth: .infinity, alignment: .leading)
        .overlay(alignment: .top) { Rule() }
        .overlay(alignment: .bottom) { if bottomRule { Rule() } }
    }
}

private struct Notice: View {
    let text: String
    var success = false
    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: success ? "checkmark.circle" : "exclamationmark.triangle").accessibilityHidden(true)
            Text(text)
        }
        .font(.subheadline.weight(.medium)).foregroundStyle(success ? Palette.action : Palette.danger)
        .padding(.vertical, 12).padding(.horizontal, 16).frame(maxWidth: .infinity, alignment: .leading)
        .background(success ? Palette.tint : Palette.danger.opacity(0.08), in: controlShape)
    }
}

struct Entry<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 8) { content }.padding(16).surface()
    }
}

private struct EmptyRow: View {
    let text: String
    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Image(systemName: "circle").font(.footnote.weight(.semibold)).foregroundStyle(Palette.edge).accessibilityHidden(true)
            Text(text).foregroundStyle(Palette.muted)
        }
        .padding(16).surface()
    }
}

struct SectionHead<Trailing: View>: View {
    let title: String
    @ViewBuilder var trailing: Trailing
    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 12) {
                Text(title).sectionTitle()
                Spacer(minLength: 0)
                trailing
            }
            VStack(alignment: .leading, spacing: 0) {
                Text(title).sectionTitle()
                trailing
            }
        }
        .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
    }
}

/// Use the same contrast for placeholders as for other supporting text.
private func input(_ prompt: String, text: Binding<String>) -> some View {
    TextField(prompt, text: text, prompt: Text(prompt).foregroundColor(Palette.muted))
}

struct Field<Content: View>: View {
    let label: String
    @ViewBuilder var content: Content
    @FocusState private var focused: Bool
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(label).font(.subheadline.weight(.semibold))
            content.focused($focused).accessibilityLabel(Text(label))
                .padding(.horizontal, 14).padding(.vertical, 8).frame(minHeight: 50)
                .background {
                    controlShape.fill(Palette.field).onTapGesture { focused = true }
                }
                .overlay(controlShape.strokeBorder(focused ? Palette.action : Palette.edge, lineWidth: focused ? 2 : 1))
        }
    }
}

struct Check: View {
    let label: String
    @Binding var on: Bool
    var body: some View {
        Button { on.toggle() } label: {
            HStack(spacing: 12) {
                Image(systemName: on ? "checkmark.square.fill" : "square").font(.title2)
                    .foregroundStyle(on ? Palette.action : Palette.muted).accessibilityHidden(true)
                Text(label).foregroundStyle(Palette.ink).multilineTextAlignment(.leading)
                Spacer(minLength: 0)
            }.frame(minHeight: 48).contentShape(Rectangle())
        }.buttonStyle(.plain).accessibilityAddTraits(on ? .isSelected : [])
    }
}

/// Same 84-unit drawing as elevation() in the web app, scaled uniformly to fit.
private struct LockIllustration: View, Animatable {
    let open: Bool
    let waiting: Bool
    var lift: CGFloat

    var animatableData: CGFloat {
        get { lift }
        set { lift = newValue }
    }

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
                context.fill(dots, with: .color(Palette.metal.opacity(opacity)))
            }
            context.scaleBy(x: scale, y: scale)
            context.translateBy(x: open ? -22 : waiting ? -44 : 0, y: -42)

            // Pivot the shackle at the left socket, behind the lock face.
            var hinge = context
            hinge.translateBy(x: -16, y: 37 - 4 * lift)
            hinge.rotate(by: .degrees(-18 * lift))
            var arch = Path()
            arch.move(to: CGPoint(x: 0, y: 11))
            arch.addArc(center: CGPoint(x: 16, y: -6), radius: 16,
                        startAngle: .degrees(180), endAngle: .degrees(360), clockwise: false)
            arch.addLine(to: CGPoint(x: 32, y: 0))
            hinge.stroke(arch, with: .color(open ? Palette.signal : Palette.panelInk), lineWidth: 8)

            let face = CGRect(x: -32, y: 37, width: 64, height: 38)
            context.fill(Path(roundedRect: face.offsetBy(dx: 0, dy: 4), cornerRadius: 10), with: .color(Palette.etch))
            context.fill(Path(roundedRect: face, cornerRadius: 10), with: .color(Palette.panelDim))
            context.fill(disk(0, 52, 7), with: .color(Palette.panel))
            context.fill(polygon([(-3, 56), (3, 56), (6, 67), (-6, 67)]), with: .color(Palette.panel))

            guard open || waiting else { return }
            context.translateBy(x: open ? 0 : 44, y: 52)
            let key = open ? Palette.signal : Palette.waiting
            let blade = polygon([(0, 0), (4, -4), (48, -4), (48, 4), (27, 4), (27, 11),
                                 (21, 11), (21, 4), (16, 4), (16, 13), (10, 13), (10, 4), (4, 4)])
            context.stroke(blade, with: .color(Palette.panel), style: StrokeStyle(lineWidth: 4, lineJoin: .round))
            context.fill(blade, with: .color(key))
            context.fill(disk(60, 0, 16), with: .color(key))
            context.fill(disk(60, 0, 8), with: .color(Palette.panel))
            if open && waiting { context.fill(disk(60, 0, 4), with: .color(Palette.waiting)) }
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

struct Gate: View {
    let open: Bool, waiting: Bool
    let caption: String
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var status: some View {
        Text(open ? "Access open" : "Access closed").foregroundStyle(open ? Palette.signal : Palette.panelInk)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            LockIllustration(open: open, waiting: waiting, lift: open ? 1 : 0)
                .frame(height: 48)
                .animation(reduceMotion ? nil : .easeInOut(duration: 0.25), value: open)
            ViewThatFits(in: .horizontal) {
                HStack { status; Spacer(); Text(caption) }
                VStack(alignment: .leading, spacing: 4) { status; Text(caption) }
            }
            .font(.system(.caption2, design: .monospaced, weight: .semibold))
            .textCase(.uppercase).kerning(0.7).foregroundStyle(Palette.panelDim)
        }
        .padding(.top, 4)
    }
}

struct Plate<Content: View>: View {
    let legend: String
    var waiting = false
    @ViewBuilder var content: Content
    var body: some View {
        let indicator = waiting ? Palette.waiting : Palette.signal
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Circle().fill(indicator).frame(width: 8, height: 8)
                Legend(legend, color: indicator)
            }
            content
        }
        .padding(20).foregroundStyle(Palette.panelInk)
        .surface(radius: 20, fill: Palette.panel, border: Palette.metal)
    }
}

/// Keep the label's size while the action that started the work is running.
struct ActionButton: View {
    @EnvironmentObject var model: AppModel
    let title: String
    let spoken: String
    let action: () -> Void
    @State private var started = false

    init(_ title: String, spoken: String? = nil, action: @escaping () -> Void) { self.title = title; self.spoken = spoken ?? title; self.action = action }

    var body: some View {
        let running = started && model.busy
        Button {
            action()
            started = model.busy
        } label: {
            Text(title).opacity(running ? 0 : 1)
                .overlay { if running { ProgressView().tint(Palette.muted) } }
        }
        .disabled(model.busy)
        .accessibilityLabel(Text(spoken))
        .accessibilityValue(running ? "In progress" : "")
        .onChange(of: model.busy) { _, busy in if !busy { started = false } }
    }
}

private struct Banner: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: model.messageOK ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                .accessibilityHidden(true)
            Text(model.message).font(.subheadline.weight(.medium))
                .frame(maxWidth: .infinity, alignment: .leading).accessibilityIdentifier("message")
            Button { model.message = "" } label: {
                Image(systemName: "xmark").frame(width: 44, height: 44).contentShape(Rectangle())
            }.buttonStyle(.plain).accessibilityLabel("Dismiss message")
        }
        .foregroundStyle(model.messageOK ? Palette.action : Palette.danger)
        .padding(.leading, 12).padding(.vertical, 4)
        .background(model.messageOK ? Palette.tint : Palette.danger.opacity(0.08), in: controlShape)
    }
}

struct Sheet<Content: View>: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dynamicTypeSize) private var typeSize
    var spacing: CGFloat = 16
    @ViewBuilder var content: Content

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: spacing) {
                if typeSize.isAccessibilitySize && !model.message.isEmpty { Banner() }
                content
            }
            .frame(maxWidth: 560, alignment: .leading)
            .padding(.horizontal, 16).padding(.top, 12).padding(.bottom, 24)
            .frame(maxWidth: .infinity)
        }
        .safeAreaInset(edge: .top, spacing: 0) {
            if !typeSize.isAccessibilitySize && !model.message.isEmpty {
                Banner().frame(maxWidth: 560).padding(.horizontal, 16).padding(.vertical, 4)
                    .background(Palette.ground)
            }
        }
        .background(Palette.ground).foregroundStyle(Palette.ink).scrollDismissesKeyboard(.interactively)
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// Reserve space for decisions inside the safe area. With a keyboard or large text,
/// let the actions follow the content if pinning would crowd out the review.
struct ReviewSheet<Content: View, Actions: View>: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dynamicTypeSize) private var typeSize
    @ViewBuilder var content: Content
    @ViewBuilder var actions: Actions
    @State private var barHeight: CGFloat = 0

    private var bar: some View {
        VStack(alignment: .leading, spacing: 8) { actions }
            .disabled(model.busy)
            .frame(maxWidth: 560).padding(.vertical, 10)
            .fixedSize(horizontal: false, vertical: true)
            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { barHeight = $0 }
    }

    var body: some View {
        GeometryReader { proxy in
            let pinned = !typeSize.isAccessibilitySize && proxy.size.height - barHeight >= 180
            Sheet(spacing: 12) {
                content.disabled(model.busy)
                if !pinned { Rule(); bar }
            }
            .safeAreaInset(edge: .bottom, spacing: 0) {
                if pinned {
                    bar.padding(.horizontal, 16).frame(maxWidth: .infinity)
                        .background {
                            // Past the side safe area too, so the line ends where the fill does.
                            Palette.field.overlay(alignment: .top) { Rule() }.ignoresSafeArea()
                        }
                }
            }
        }
        .foregroundStyle(Palette.ink).background(Palette.ground)
    }
}

struct PolicyFields: View {
    @Binding var hosts: String
    @Binding var header: String
    @Binding var maxSecs: Int
    @Binding var allowRun: Bool
    /// Only a computer suggests this, for a key that was kept from websites where it comes from.
    var commandsOnly: Binding<Bool> = .constant(false)
    @State private var advanced = false
    /// A format other than the usual one is never folded away: the computer may have suggested it.
    private var custom: Bool { header.trimmingCharacters(in: .whitespaces) != defaultHeader }
    var body: some View {
        if commandsOnly.wrappedValue {
            Check(label: "Only pass the value to commands, never to a website", on: commandsOnly)
            LongestLease(maxSecs: $maxSecs)
        } else {
            form
        }
    }
    private var form: some View {
        Group {
            Field(label: "Limit to these hosts (optional, comma separated)") {
                input("Any host", text: $hosts).font(mono).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
            }
            LongestLease(maxSecs: $maxSecs)
            Check(label: "Also pass the value to a command", on: $allowRun)
            if custom || advanced {
                Field(label: "How the key is attached to a request") {
                    input(defaultHeader, text: $header).font(mono).textInputAutocapitalization(.never).autocorrectionDisabled()
                }
                Note(custom ? "This is not the usual format. Check it against the API’s documentation. {} is where the key goes."
                            : "This is the usual format. Change it only if the API asks for another header, such as X-Api-Key: {}.")
            }
            if !custom {
                Button { advanced.toggle() } label: {
                    HStack {
                        Text(advanced ? "Hide advanced" : "Advanced")
                        Image(systemName: advanced ? "chevron.up" : "chevron.down").font(.caption).accessibilityHidden(true)
                    }
                }.buttonStyle(LinkButton())
            }
        }
        .onChange(of: custom, initial: true) { _, custom in if custom { advanced = true } }
    }
    static func hostList(_ text: String) -> [String] { text.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty } }
}

private struct LongestLease: View {
    @Binding var maxSecs: Int
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Longest lease").font(.subheadline.weight(.semibold))
            Choices(options: [900, 3600, 28800], selected: maxSecs) { maxSecs = $0 }
        }
    }
}

struct Choices: View {
    let options: [Int]
    let selected: Int
    let pick: (Int) -> Void
    private var buttons: some View {
        ForEach(options, id: \.self) { secs in
            Button(secs == 0 ? "One use" : duration(secs)) { pick(secs) }
                .buttonStyle(OutlineButton(selected: selected == secs, choice: true))
                .accessibilityAddTraits(selected == secs ? .isSelected : [])
        }
    }
    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 8) { buttons }
            VStack(spacing: 8) { buttons }
        }
    }
}

// MARK: - root

struct RootView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Group {
            if model.phone == nil {
                SetupView()
            } else if let code = model.recovery {
                Sheet {
                    Legend("One-time record", icon: "lock.shield").padding(.top, 24)
                    Heading("Keep this code")
                    Text("Write down every group in order. You’ll need them if this phone is lost.")
                    Text(code.replacingOccurrences(of: "-", with: " ")).codeBlock().accessibilityIdentifier("recovery")
                    Note("Closing this screen hides the code for good.")
                    Button("I saved the code") { model.recovery = nil; model.route = .post }.buttonStyle(SolidButton())
                }
            } else if let confirm = model.confirm {
                Sheet {
                    Legend("Confirm change", color: confirm.destroys ? Palette.danger : Palette.action, icon: confirm.destroys ? "exclamationmark.triangle" : "tray.and.arrow.down").padding(.top, 24)
                    Heading(confirm.heading)
                    Text(confirm.detail)
                    ActionButton(confirm.label) { model.act(done: confirm.done, then: confirm.from, confirm.work) }
                        .buttonStyle(confirm.destroys ? SolidButton(fill: Palette.danger, ink: Palette.ground) : SolidButton()).accessibilityIdentifier("confirm-action")
                    Button(confirm.destroys ? "Keep as is" : "Not now") { model.confirm = nil }.buttonStyle(OutlineButton()).disabled(model.busy)
                }
            } else if model.remote == nil {
                ConnectionView()
            } else {
                NavigationStack(path: Binding(get: { model.route.path }, set: { path in
                    let route = path.last ?? .post
                    if model.route != route { model.message = ""; model.route = route }
                })) {
                    HomeView()
                        .navigationTitle(Route.post.title)
                        .navigationDestination(for: Route.self) { route in
                            destination(route).navigationTitle(route.title).navigationBarTitleDisplayMode(.inline)
                        }
                }
            }
        }
    }

    @ViewBuilder private func destination(_ route: Route) -> some View {
        switch route {
        case .post: HomeView()
        case .access(let id): AccessReview(id: id)
        case .accessAll(let id): AccessAllReview(id: id)
        case .pairing(let id, _): PairingReview(id: id)
        case .incoming(let id): IncomingReview(id: id)
        case .group(let id, let key): GroupEditor(id: id, adding: key)
        case .keys: KeyInventory()
        case .newKey: NewKey()
        case .roster: Roster()
        case .scan(let home): ScanView(fromHome: home)
        case .scanned(let code, let home): ScannedReview(code: code, fromHome: home)
        case .macApproval(let code, _): MacApprovalReview(code: code)
        case .invite(let command): InviteView(command: command)
        case .journal: Journal()
        case .settings: SettingsView()
        }
    }
}

private struct ConnectionView: View {
    @EnvironmentObject var model: AppModel
    @State private var retrying = false
    var body: some View {
        Sheet {
            if let problem = model.connectionProblem {
                Heading("Can’t connect to vault")
                Notice(text: problem).accessibilityIdentifier("message")
                Button {
                    retrying = true
                    Task { await model.refresh(); retrying = false }
                } label: {
                    if retrying { ProgressView().tint(Palette.muted) } else { Text("Try again") }
                }.buttonStyle(SolidButton()).disabled(retrying).accessibilityLabel("Try again")
            } else {
                ProgressView("Connecting to vault…").frame(maxWidth: .infinity).padding(.top, 48)
            }
        }
    }
}

struct ReviewEnded: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Sheet {
            Heading("Review ended")
            Text("The hub’s record changed. Return home to see current requests.")
            Button("Return home") { model.route = .post }.buttonStyle(OutlineButton())
        }
    }
}

// MARK: - setup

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

    @ScaledMetric private var editorHeight: CGFloat = 96
    private var needsAccount: Bool { accountRequired && !restoring }

    var body: some View {
        Sheet {
            Plate(legend: "Vault setup") {
                Heading(restoring ? "Recover your vault" : "Set up your vault")
                Text(restoring ? "This phone takes control of the vault. Each computer will need to pair again."
                               : "Keep keys on this phone. Decide which computers can use them, and for how long.")
                    .font(.subheadline).lineSpacing(3).foregroundStyle(Palette.panelDim)
                Gate(open: false, waiting: false, caption: "Unregistered")
            }
            if !KeyStore.hardware {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Image(systemName: "info.circle").foregroundStyle(Palette.muted).accessibilityHidden(true)
                    Note("This device has no hardware key store (Simulator): the keys are software keys.")
                }
            }
            Text(restoring ? "Recovery details" : "Phone registration").sectionTitle().padding(.top, 8)
            Field(label: "Phone name") { input("My phone", text: $name) }
            if advanced {
                Field(label: "Hub URL") {
                    input("https://secret-agent.dev", text: $hub).font(mono).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL).accessibilityIdentifier("hub")
                }
            }
            if restoring {
                Field(label: "Saved recovery code") {
                    TextEditor(text: $code).font(mono).frame(height: editorHeight).scrollContentBackground(.hidden).textInputAutocapitalization(.characters).autocorrectionDisabled()
                }
            }
            if needsAccount {
                Field(label: "Account email") {
                    input("you@example.com", text: $email).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.emailAddress).textContentType(.emailAddress).disabled(codeSent)
                }
                if codeSent {
                    Field(label: "Code from your inbox") { input("000000", text: $emailCode).font(mono).keyboardType(.numberPad).textContentType(.oneTimeCode) }
                }
                Note("The account only counts vaults on this hub. It has no password and holds no key.")
            }
            if needsAccount && !codeSent {
                ActionButton("Email me a code") {
                    let (hub, email) = (hub, email.trimmingCharacters(in: .whitespaces))
                    model.act(done: "Check your inbox for the code.") { _ in
                        let dev = try await Phone.sendCode(hub: hub, email: email)
                        await MainActor.run { codeSent = true; if let dev { emailCode = dev } }
                    }
                }.buttonStyle(SolidButton()).disabled(!email.contains("@"))
            } else {
                ActionButton(restoring ? "Recover on this phone" : "Create this vault") {
                    model.route = .post
                    model.setUp(hub: hub, name: name, recoveryCode: restoring ? code : nil,
                                account: needsAccount ? (email.trimmingCharacters(in: .whitespaces), emailCode.trimmingCharacters(in: .whitespaces)) : nil)
                }.buttonStyle(SolidButton()).accessibilityIdentifier("setup-submit")
                if needsAccount { Button("Change email or request another code") { codeSent = false; emailCode = ""; model.message = "" }.buttonStyle(LinkButton(wide: true)) }
            }
            Button(restoring ? "Start with an empty vault" : "Use my recovery code") { restoring.toggle(); model.message = "" }.buttonStyle(OutlineButton())
            // Only someone running their own hub needs this.
            Button { advanced.toggle() } label: {
                HStack {
                    Text(advanced ? "Hide hub address" : "Configure hub address")
                    Image(systemName: advanced ? "chevron.up" : "chevron.down").font(.caption).accessibilityHidden(true)
                }
            }.buttonStyle(LinkButton(wide: true))
        }
        .onAppear { if !model.presetHub.isEmpty { hub = model.presetHub; advanced = true } }
        // Ask the hub whether a new vault needs an account, again whenever the address changes.
        .task(id: hub) { accountRequired = await Phone.accountRequired(hub: hub) }
    }
}

// MARK: - home

struct Waiting {
    let route: Route, kind: String, name: String, created: Int
    let computer: String?
    let request: JSON?
    /// The key a computer sent, for an incoming key.
    var deposit: JSON?
    /// The requests of one command that needs several keys, decided together.
    var requests: [JSON] = []
}

/// The settings a computer suggests for a key it sent. The review starts from them; Approve on home uses them as they are.
private func suggestedPolicy(_ deposit: JSON) -> Policy {
    let suggested = deposit["suggested"] as? JSON ?? [:]
    let limit = (suggested["max_lease_secs"] as? NSNumber)?.intValue ?? 0
    let maxSecs = [900, 3600, 28800].contains(limit) ? limit : 3600
    if let type = suggested["type"] as? String { return Policy(type: type, fields: suggested["fields"] as? [String: String] ?? [:], maxSecs: maxSecs) }
    let modes = suggested["modes"] as? [String] ?? []
    var policy = Policy(hosts: suggested["hosts"] as? [String] ?? [], allowRun: modes.contains("run"),
                        header: suggested["header"] as? String ?? defaultHeader, maxSecs: maxSecs)
    policy.commandsOnly = modes == ["run"]
    return policy
}

/// The same settings in the shape a request is checked against.
private func draftMeta(_ policy: Policy) -> JSON {
    if let type = policy.type { return ["type": type, "fields": policy.fields, "modes": [(try? itemMode(type)) ?? ""], "hosts": [String]()] }
    return ["modes": policy.modes, "hosts": policy.hosts.map { $0.trimmingCharacters(in: .whitespaces).lowercased() }.filter { !$0.isEmpty }]
}

/// Everything Approve would save with a key, in words.
private func policySummary(_ policy: Policy) -> String {
    let limit = "up to \(duration(policy.maxSecs)) at a time"
    if policy.type != nil { return "Saves \(itemLabel(draftMeta(policy)) ?? "an unsupported key type") · \(limit)" }
    if policy.commandsOnly { return "Saves it for commands only · \(limit)" }
    let hosts = draftMeta(policy)["hosts"] as? [String] ?? []
    let header = policy.header == defaultHeader ? "" : " · attached as \(oneLine(policy.header, .max))"
    return "Saves it for \(hosts.isEmpty ? "any website" : hosts.joined(separator: ", "))\(policy.allowRun ? " and for commands" : "") · \(limit)\(header)"
}

extension AppModel {
    /// Everything that needs a decision, oldest first.
    var queue: [Waiting] {
        let requests = list("requests").filter { !handled.contains($0.rowId) }
        let incoming = list("deposits").filter { !handled.contains($0.rowId) }.map { deposit in
            Waiting(route: .incoming(deposit.rowId), kind: "Incoming key", name: deposit.s("name"), created: deposit.i("created"),
                    computer: phone?.computerName(deposit.s("computer")), request: Phone.pendingUse(of: deposit, in: requests), deposit: deposit)
        }
        // A use of a key that is itself still waiting is decided together with the key.
        let together = Set(incoming.compactMap { $0.request?.rowId })
        let access = Phone.together(requests.filter { !together.contains($0.rowId) }).map { batch in
            let first = batch[0], all = batch.count > 1
            return Waiting(route: all ? .accessAll(first.rowId) : .access(first.rowId), kind: all ? "Access to \(batch.count) keys" : "Key access",
                           name: batch.map { oneLine($0.s("secret_id"), 120) }.joined(separator: "\n"), created: first.i("created"),
                           computer: phone?.computerName(first.s("computer")), request: first, requests: all ? batch : [])
        }
        let pairing = pendingDevices.map {
            Waiting(route: .pairing($0.rowId), kind: "Computer pairing", name: $0.s("name"), created: $0.i("created"),
                    computer: nil, request: nil)
        }
        return (access + pairing + incoming).sorted { $0.created < $1.created }
    }

    func keysMatch(_ computer: String) -> Bool {
        list("devices").first { $0.rowId == computer }.map { $0.s("status") == "active" && phone?.state.computers[$0.rowId] != nil && phone?.keyChanged($0) == false } ?? false
    }

    /// Opens an incoming key, saves it with the settings on its card and allows its waiting use, under one unlock.
    fileprivate func accept(_ deposit: JSON, _ policy: Policy, allowing use: JSON?, _ secs: Int) {
        let name = deposit.s("name"), deposit = SendableJSON(deposit), use = use.map(SendableJSON.init)
        act(done: use == nil ? "\(name) saved." : "\(name) saved and allowed for \(secs == 0 ? "one use" : duration(secs)).", then: .post, feedback: .success, handling: [deposit.value.rowId] + (use.map { [$0.value.rowId] } ?? [])) { phone in
            guard let phone else { return }
            // Saving over a key cannot be undone, so it is never done from a card.
            let stored = try await phone.remote()["secrets"] as? [JSON] ?? []
            guard !stored.contains(where: { $0["id"] as? String == name }) else { throw KitError.message("A key named \(name) is already stored. Review this one before replacing it.") }
            try await phone.storeDeposit(deposit.value, policy: policy, granting: use.map { ($0.value, secs == 0 ? .once : .seconds(secs)) })
        }
    }

    /// Incoming keys that need nothing but saving: no use waits on them, and none replaces a stored key.
    fileprivate var savable: [JSON] {
        let stored = Set(list("secrets").map(\.rowId))
        let names = Dictionary(grouping: list("deposits"), by: { $0.s("name") })
        return queue.filter { $0.request == nil }.compactMap(\.deposit)
            .filter { !stored.contains($0.s("name")) && names[$0.s("name")]?.count == 1 && keysMatch($0.s("computer")) }
    }

    /// Saves several incoming keys, each with the settings on its card, under one unlock.
    fileprivate func askSaveAll() {
        let deposits = savable
        let computers = Set(deposits.map { phone?.computerName($0.s("computer")) ?? "" }).sorted().joined(separator: ", ")
        let batch = deposits.map { (deposit: SendableJSON($0), policy: suggestedPolicy($0)) }
        ask("Save \(deposits.count) keys?",
            "From \(computers). Each is saved with the settings on its card, and no use is allowed yet.\n\n" +
            batch.map { "\($0.deposit.value.s("name"))\n\(policySummary($0.policy))" }.joined(separator: "\n\n"),
            "Save all \(deposits.count)", done: "\(deposits.count) keys saved.", from: .post, destroys: false) { phone in
            guard let phone else { return }
            let unlocked = try await phone.unlock()
            // Saving over a key cannot be undone, so one that was stored meanwhile is left waiting.
            var stored = Set((try await phone.remote()["secrets"] as? [JSON] ?? []).map(\.rowId))
            var problems: [String] = []
            for (deposit, policy) in batch {
                let name = deposit.value.s("name")
                do {
                    guard stored.insert(name).inserted else { throw KitError.message("a key with this name is already stored") }
                    try await phone.storeDeposit(deposit.value, policy: policy, using: unlocked)
                } catch {
                    problems.append("\(name): \(error.localizedDescription)")
                    if problems.count == 3 { break }
                }
            }
            if !problems.isEmpty { throw KitError.message("Not every key was saved. \(problems.joined(separator: " "))") }
        }
    }

    /// What this phone can check about a request before anyone allows it.
    func check(_ request: JSON) -> (meta: JSON?, maxSecs: Int, match: Bool, refusal: String?) {
        let secret = list("secrets").first { $0.rowId == request.s("secret_id") }
        let meta = secret.flatMap { (try? JSONSerialization.jsonObject(with: Data($0.s("meta").utf8))) as? JSON }
        let match = keysMatch(request.s("computer"))
        return (meta, meta?.i("max_lease_secs") ?? 0, match,
                !match ? "The computer’s current keys could not be matched to a paired computer." : phone?.refusal(request, meta: meta))
    }

    /// Allows a request for this long; 0 means one use.
    func grant(_ request: JSON, _ secs: Int) {
        let name = request.s("secret_id"), request = SendableJSON(request)
        act(done: "\(name) allowed for \(secs == 0 ? "one use" : duration(secs)).", then: .post, feedback: .success, handling: [request.value.rowId]) {
            _ = try await $0?.decide(request.value, secs == 0 ? .once : .seconds(secs))
        }
    }

    /// What this phone can check about several requests that are decided together. The time is the shortest of their limits.
    func check(_ requests: [JSON]) -> (maxSecs: Int, refusal: String?, warning: String?) {
        let checks = requests.map { (name: $0.s("secret_id"), mode: $0.s("mode"), check: check($0)) }
        return (checks.map(\.check.maxSecs).min() ?? 0,
                checks.lazy.compactMap { entry in entry.check.refusal.map { "\(entry.name): \($0)" } }.first,
                checks.lazy.compactMap { entry in destinationWarning(entry.mode, entry.check.meta) }.first)
    }

    /// Allows all of a command's keys for this long, under one unlock; 0 means one use.
    func grantAll(_ requests: [JSON], _ secs: Int) {
        let batch = requests.map(SendableJSON.init)
        act(done: "\(batch.count) keys allowed for \(secs == 0 ? "one use" : duration(secs)).", then: .post, feedback: .success, handling: batch.map(\.value.rowId)) {
            try await $0?.decideAll(batch.map { ($0.value, secs == 0 ? .once : .seconds(secs)) })
        }
    }

    func ask(_ heading: String, _ detail: String, _ label: String, done: String, from: Route, destroys: Bool = true, _ work: @escaping @Sendable (Phone?) async throws -> Void) {
        message = ""
        confirm = Confirm(from: from, heading: heading, detail: detail, label: label, done: done, destroys: destroys, work: work)
    }
}

/// One waiting item. Approve decides it here with the time that was asked for; Review opens the details.
private struct RequestCard: View {
    @EnvironmentObject var model: AppModel
    let entry: Waiting
    let first: Bool
    /// False for a moment after the list moves, so a tap meant for one card cannot land on another.
    let settled: Bool

    var body: some View {
        let accent = first ? Palette.waiting : Palette.action
        let muted = first ? Palette.panelDim : Palette.muted
        // Formatted here on each tick of the clock: a Text given the date alone keeps the age it first drew.
        let age = Date(timeIntervalSince1970: TimeInterval(min(entry.created, Int(model.now.timeIntervalSince1970))))
            .formatted(.relative(presentation: .numeric, unitsStyle: .abbreviated))
        VStack(alignment: .leading, spacing: 12) {
            Button(action: open) {
                VStack(alignment: .leading, spacing: 10) {
                    ViewThatFits(in: .horizontal) {
                        HStack {
                            Legend(entry.kind, color: accent)
                            Spacer(minLength: 4)
                            Text(age)
                        }
                        VStack(alignment: .leading, spacing: 4) {
                            Legend(entry.kind, color: accent)
                            Text(age)
                        }
                    }.font(.subheadline).foregroundStyle(muted)
                    Text(entry.name).font(.system(first ? .title2 : .title3, design: .monospaced, weight: .bold))
                        .frame(maxWidth: .infinity, alignment: .leading)
                    if let request = entry.request {
                        // A command gets every key it needs in its own way: as a value, an SSH agent or a code.
                        let mode = entry.requests.isEmpty ? request.s("mode") : "run"
                        VStack(alignment: .leading, spacing: 3) {
                            Text(modeLabels[mode] ?? mode).font(.subheadline).foregroundStyle(muted)
                            Text(oneLine(request.s("target"), .max)).font(mono).lineLimit(approval == nil ? 2 : nil)
                        }
                        AgentWords(request: request, preview: true, color: muted)
                    }
                    if let policy {
                        Text(policySummary(policy)).font(.footnote).foregroundStyle(muted).lineLimit(approval == nil ? 2 : nil)
                    }
                    if let note {
                        Text(note).font(.footnote).foregroundStyle(first ? Palette.waiting : Palette.danger)
                    }
                    if let computer = entry.computer {
                        Label(computer, systemImage: "laptopcomputer").font(.subheadline.weight(.medium)).foregroundStyle(muted)
                    } else {
                        Text("Name supplied by computer · Compare fingerprints").font(.subheadline).foregroundStyle(muted)
                    }
                }
                .multilineTextAlignment(.leading).contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityHint("Review this request")
            .accessibilityIdentifier(first ? "review-next" : "review-request")
            decision.disabled(model.busy).allowsHitTesting(settled)
        }
        .padding(16)
        .foregroundStyle(first ? Palette.panelInk : Palette.ink)
        .surface(fill: first ? Palette.panel : Palette.field, border: first ? Palette.metal : Palette.line)
    }

    private var policy: Policy? { entry.deposit.map(suggestedPolicy) }
    private var replaces: Bool { entry.deposit != nil && model.list("secrets").contains { $0.rowId == entry.name } }

    /// What the person should know before deciding on this card.
    private var note: String? {
        if let deposit = entry.deposit, let policy {
            if replaces { return "A key with this name is already stored. Review it before replacing that one." }
            if !model.keysMatch(deposit.s("computer")) { return "The computer’s current keys could not be matched to a paired computer." }
            if let why = entry.request.flatMap({ model.phone?.refusal($0, meta: draftMeta(policy)) }) { return why }
            return destinationWarning(entry.request?.s("mode") ?? (policy.type == nil && !policy.commandsOnly ? "http" : "run"), draftMeta(policy))
        }
        if !entry.requests.isEmpty {
            let check = model.check(entry.requests)
            return check.refusal ?? check.warning
        }
        guard let request = entry.request else { return nil }
        let check = model.check(request)
        return check.refusal ?? destinationWarning(request.s("mode"), check.meta)
    }

    /// Approving right here: the time it allows (nil when a key is only saved) and the work. Nil when the details
    /// have to be seen first: a check failed, a stored key would be replaced, or the text is too long for a card.
    private var approval: (secs: Int?, run: () -> Void)? {
        guard (entry.request?.s("target").count ?? 0) <= 160 else { return nil }
        if let deposit = entry.deposit, let policy {
            guard !replaces, model.keysMatch(deposit.s("computer")), policySummary(policy).count <= 200 else { return nil }
            guard let use = entry.request else { return (nil, { model.accept(deposit, policy, allowing: nil, 0) }) }
            guard let phone = model.phone, phone.refusal(use, meta: draftMeta(policy)) == nil else { return nil }
            let secs = GrantDuration.asked(use, policy.maxSecs)
            return (secs, { model.accept(deposit, policy, allowing: use, secs) })
        }
        if let request = entry.requests.first {
            let check = model.check(entry.requests)
            guard check.refusal == nil else { return nil }
            let secs = GrantDuration.asked(request, check.maxSecs)
            return (secs, { model.grantAll(entry.requests, secs) })
        }
        guard case .access = entry.route, let request = entry.request else { return nil }
        let check = model.check(request)
        guard check.refusal == nil else { return nil }
        let secs = GrantDuration.asked(request, check.maxSecs)
        return (secs, { model.grant(request, secs) })
    }

    @ViewBuilder private var decision: some View {
        let solid = first ? SolidButton(fill: Palette.waiting, ink: Palette.panel) : SolidButton()
        if let approval {
            let time = approval.secs.map { $0 == 0 ? "one use" : duration($0) }
            let spoken = entry.requests.isEmpty ? entry.name : "\(entry.requests.count) keys"
            let review = Button("Review", action: open).accessibilityLabel("Review \(spoken)")
            let approve = ActionButton(approval.secs == 0 ? "Approve once" : time.map { "Approve \($0)" } ?? "Approve", spoken: "Approve \(spoken)\(time.map { " for \($0)" } ?? "")", action: approval.run)
                .buttonStyle(solid).accessibilityIdentifier(first ? "approve-next" : "approve")
            let buttons = Group {
                if first { review.buttonStyle(SolidButton(fill: Palette.panelInk.opacity(0.12), ink: Palette.panelInk)) } else { review.buttonStyle(OutlineButton()) }
                approve
            }
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 10) { buttons }
                VStack(spacing: 8) { buttons }
            }
        } else {
            Button(entry.request == nil && entry.deposit == nil ? "Compare and pair" : "Review", action: open)
                .buttonStyle(solid).accessibilityLabel("Review \(entry.name)")
        }
    }

    private func open() {
        model.message = ""
        model.route = entry.route
    }
}

private struct ScanButton: View {
    @EnvironmentObject var model: AppModel
    var fromHome = false
    var body: some View {
        Button {
            model.message = ""
            model.route = .scan(fromHome: fromHome)
        } label: {
            Label("Scan a computer’s code", systemImage: "qrcode.viewfinder")
        }.buttonStyle(SolidButton()).accessibilityIdentifier("scan-computer")
    }
}

struct HomeView: View {
    @EnvironmentObject var model: AppModel
    /// The layout the cards were last still in.
    @State private var settledOn: [String]?

    var body: some View {
        let waiting = model.queue
        let leases = grouped(liveLeases(model.events, now: Int(model.now.timeIntervalSince1970)))
        let groups = model.phone?.groups ?? []
        let layout = waiting.map { "\($0.route)" } + [model.message]
        Sheet {
            if !model.list("devices").contains(where: { $0.s("kind") == "computer" && $0.s("status") == "active" }) {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Pair your first computer").sectionTitle()
                    ScanButton(fromHome: true)
                }
            }
            if waiting.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    Label("Nothing waiting", systemImage: "checkmark.circle")
                        .font(.headline).foregroundStyle(Palette.panelInk).accessibilityIdentifier("waiting-count")
                    Gate(open: !leases.isEmpty, waiting: false, caption: "\(leases.count) lease\(leases.count == 1 ? "" : "s")")
                }
                .padding(16).surface(fill: Palette.panel, border: Palette.metal)
            } else {
                VStack(alignment: .leading, spacing: 12) {
                    Text("\(waiting.count) waiting").sectionTitle().accessibilityIdentifier("waiting-count")
                    if model.savable.count > 1 {
                        Button { model.askSaveAll() } label: {
                            Label("Save all \(model.savable.count) incoming keys", systemImage: "tray.and.arrow.down")
                        }.buttonStyle(OutlineButton()).disabled(model.busy).accessibilityIdentifier("save-all")
                    }
                    ForEach(waiting, id: \.route) { entry in
                        RequestCard(entry: entry, first: entry.route == waiting.first?.route, settled: settledOn == layout)
                    }
                }
            }
            if !model.computers.isEmpty, !model.list("secrets").isEmpty {
                if groups.isEmpty {
                    Button { model.message = ""; model.route = .group("") } label: {
                        Label("Make a key group", systemImage: "folder.badge.plus")
                    }.buttonStyle(OutlineButton()).accessibilityIdentifier("new-group")
                        .accessibilityHint("Turn several keys on together for some hours")
                } else {
                    VStack(alignment: .leading, spacing: 12) {
                        SectionHead(title: "Key groups") {
                            Button("New group") { model.message = ""; model.route = .group("") }.buttonStyle(LinkButton()).accessibilityIdentifier("new-group")
                        }
                        ForEach(groups) { group in
                            GroupCard(group: group, on: leases.filter { $0.ahead && group.keys.contains($0.secret) }, settled: settledOn == layout)
                        }
                    }
                }
            }
            // A group's card already shows its keys.
            let single = leases.filter { lease in !(lease.ahead && groups.contains { $0.keys.contains(lease.secret) }) }
            if !single.isEmpty {
                VStack(alignment: .leading, spacing: 0) {
                    SectionHead(title: "Open leases") {
                        Button("End all leases") {
                            model.ask("End every lease?", "Every computer loses its current access to every key.", "End every lease", done: "All leases revoked.", from: .post) { try await $0?.revoke(["all": true]) }
                        }.buttonStyle(LinkButton(color: Palette.danger))
                    }
                    ForEach(single) { LeaseEntry(lease: $0) }
                }
                .padding(.horizontal, 16).padding(.top, 8).surface()
            } else if leases.isEmpty, !waiting.isEmpty {
                Label("All leases are closed.", systemImage: "lock").font(.subheadline).foregroundStyle(Palette.muted)
            }
            VStack(alignment: .leading, spacing: 0) {
                ForEach([(Route.keys, "key"), (.roster, "laptopcomputer"), (.journal, "clock.arrow.circlepath"), (.settings, "gearshape")],
                        id: \.0) { route, icon in
                    if route != .keys { Rule() }
                    Button { model.message = ""; model.route = route } label: {
                        HStack(spacing: 14) {
                            Image(systemName: icon).font(.title3).frame(width: 32)
                                .foregroundStyle(Palette.action).accessibilityHidden(true)
                            Text(route.title).fontWeight(.medium).multilineTextAlignment(.leading)
                            Spacer(minLength: 0)
                            Image(systemName: "chevron.right").font(.footnote.bold()).foregroundStyle(Palette.muted).accessibilityHidden(true)
                        }
                        .padding(.vertical, 10).frame(minHeight: 52).contentShape(Rectangle())
                    }.buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 16).surface()
        }
        .task(id: layout) {
            guard (try? await Task.sleep(nanoseconds: 600_000_000)) != nil else { return }
            settledOn = layout
        }
    }
}

/// Two lines for each lease, since several are often open. A tap shows the rest.
struct LeaseEntry: View {
    @EnvironmentObject var model: AppModel
    let lease: LiveLease
    @State private var expanded = false

    var body: some View {
        let left = max(0, lease.expiresAt - Int(model.now.timeIntervalSince1970))
        let computer = model.phone?.computerName(lease.computer) ?? ""
        let place = lease.ahead ? "Turned on ahead · any agent" : lease.target.isEmpty ? modeLabels[lease.mode] ?? lease.mode : oneLine(lease.target, expanded ? .max : 80)
        VStack(alignment: .leading, spacing: 0) {
            Rule()
            HStack(spacing: 4) {
                Button { expanded.toggle() } label: {
                    VStack(alignment: .leading, spacing: 3) {
                        let name = Text(lease.secret).font(.system(.callout, design: .monospaced, weight: .semibold))
                        let timer = Text(left >= 3600 ? String(format: "%d:%02d:%02d", left / 3600, left / 60 % 60, left % 60) : String(format: "%d:%02d", left / 60, left % 60))
                            .font(.system(.callout, design: .monospaced, weight: .semibold)).foregroundStyle(Palette.accent)
                            .accessibilityLabel("Time remaining \(left / 60) minutes \(left % 60) seconds")
                        ViewThatFits(in: .horizontal) {
                            HStack(alignment: .firstTextBaseline) { name.lineLimit(1); Spacer(minLength: 8); timer }
                            VStack(alignment: .leading, spacing: 2) { name; timer }
                        }
                        Text("\(place) · \(computer)").font(.footnote).foregroundStyle(Palette.muted)
                            .lineLimit(expanded ? nil : 1).truncationMode(.middle)
                        if expanded {
                            Group {
                                Text(modeLabels[lease.mode] ?? lease.mode)
                                if !lease.ahead, !lease.session.isEmpty { Text("Session · \(oneLine(lease.session, 60))") }
                                Text("\(lease.uses) use\(lease.uses == 1 ? "" : "s")\(lease.maxUses.map { " of \($0)" } ?? "")\(lease.last.isEmpty ? "" : " · " + oneLine(lease.last, 120))")
                            }.font(.footnote).foregroundStyle(Palette.muted)
                        }
                    }
                    .multilineTextAlignment(.leading).frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, 8).contentShape(Rectangle())
                }
                .buttonStyle(.plain).accessibilityHint(expanded ? "Hides the details" : "Shows the details")
                Button {
                    // Access turned on ahead is easy to turn on again, so ending it needs no second tap.
                    if lease.ahead {
                        let lease = lease
                        return model.act(done: "\(lease.secret) is off.") { try await $0?.end(lease) }
                    }
                    let id = lease.id
                    model.ask("End this lease?", "Close access to \(lease.secret) for \(computer).", "End this lease", done: "Lease revoked.", from: .post) { try await $0?.revoke(["lease_id": id]) }
                } label: {
                    Image(systemName: "xmark.circle").font(.title3).foregroundStyle(Palette.danger)
                        .frame(width: 44, height: 44).contentShape(Rectangle())
                }
                .buttonStyle(.plain).accessibilityLabel(lease.ahead ? "Turn off \(lease.secret)" : "End lease for \(lease.secret)").padding(.trailing, -12)
            }
        }
    }
}

// MARK: - decisions

struct AccessReview: View {
    @EnvironmentObject var model: AppModel
    let id: String

    var body: some View {
        if let request = model.list("requests").first(where: { $0.rowId == id }) { page(request) } else { ReviewEnded() }
    }

    private func page(_ request: JSON) -> some View {
        let (meta, maxSecs, match, refusal) = model.check(request)
        return ReviewSheet {
            Text(request.s("secret_id")).font(.system(.title, design: .monospaced, weight: .bold))
                .accessibilityAddTraits(.isHeader)
            RequestedUse(request: request, meta: meta)
            VStack(alignment: .leading, spacing: 5) {
                Legend(match ? "Paired keys match" : "Computer unverified", color: match ? Palette.action : Palette.danger,
                       icon: match ? "checkmark.shield" : "exclamationmark.shield")
                Text(model.phone?.computerName(request.s("computer")) ?? "").font(.headline)
                Text("Session · \(oneLine(request.s("session")).isEmpty ? "unspecified" : oneLine(request.s("session")))")
                    .font(.system(.footnote, design: .monospaced)).foregroundStyle(Palette.muted)
            }
            if let refusal { Notice(text: refusal) }
        } actions: {
            if refusal == nil {
                GrantButtons(title: "Tap a time to allow", verb: "Grant", maxSecs: maxSecs, asked: GrantDuration.asked(request, maxSecs)) { model.grant(request, $0) }
            }
            ActionButton("Refuse access") {
                let request = SendableJSON(request)
                model.act(done: "Access refused.", then: .post, feedback: .warning, handling: [request.value.rowId]) { _ = try await $0?.decide(request.value, .deny) }
            }.buttonStyle(LinkButton(color: Palette.danger, wide: true, outlined: true))
        }
    }
}

/// One command that needs several keys: all of them or none.
struct AccessAllReview: View {
    @EnvironmentObject var model: AppModel
    let id: String

    var body: some View {
        if let entry = model.queue.first(where: { $0.route == .accessAll(id) }) { page(entry.requests) } else { ReviewEnded() }
    }

    private func page(_ requests: [JSON]) -> some View {
        let first = requests[0], check = model.check(requests), match = model.keysMatch(first.s("computer"))
        return ReviewSheet {
            Text("\(requests.count) keys for one command").font(.title2.bold()).accessibilityAddTraits(.isHeader)
            VStack(alignment: .leading, spacing: 0) {
                ForEach(requests, id: \.rowId) { request in
                    let meta = model.check(request).meta, mode = request.s("mode")
                    if request.rowId != first.rowId { Rule() }
                    VStack(alignment: .leading, spacing: 3) {
                        Text(oneLine(request.s("secret_id"), 120)).font(.system(.callout, design: .monospaced, weight: .semibold))
                        Text("\(itemLabel(meta) ?? modeLabels[mode] ?? mode) · up to \(duration(meta?.i("max_lease_secs") ?? 0))").font(.footnote).foregroundStyle(Palette.muted)
                    }.padding(.vertical, 10).frame(maxWidth: .infinity, alignment: .leading)
                }
            }.padding(.horizontal, 16).surface()
            VStack(alignment: .leading, spacing: 4) {
                Text("The command that gets them").font(.subheadline.weight(.medium)).foregroundStyle(Palette.muted)
                Text(oneLine(first.s("target"), .max)).font(mono)
            }
            if let warning = check.warning { Text(warning).font(.footnote).foregroundStyle(Palette.danger) }
            Note("Requested duration · \(first["once"] as? Bool == true ? "one use" : duration(first.i("secs")))")
            AgentWords(request: first)
            VStack(alignment: .leading, spacing: 5) {
                Legend(match ? "Paired keys match" : "Computer unverified", color: match ? Palette.action : Palette.danger,
                       icon: match ? "checkmark.shield" : "exclamationmark.shield")
                Text(model.phone?.computerName(first.s("computer")) ?? "").font(.headline)
                Text("Session · \(oneLine(first.s("session")).isEmpty ? "unspecified" : oneLine(first.s("session")))")
                    .font(.system(.footnote, design: .monospaced)).foregroundStyle(Palette.muted)
            }
            if let refusal = check.refusal { Notice(text: refusal) }
        } actions: {
            if check.refusal == nil {
                GrantButtons(title: "Tap a time to allow all", verb: "Grant all", maxSecs: check.maxSecs, asked: GrantDuration.asked(first, check.maxSecs)) { model.grantAll(requests, $0) }
            }
            ActionButton("Refuse access") {
                let batch = requests.map(SendableJSON.init)
                model.act(done: "Access refused.", then: .post, feedback: .warning, handling: batch.map(\.value.rowId)) { phone in
                    _ = try await phone?.decide(batch[0].value, .deny)
                    // The computer takes the others back itself when it hears of the first.
                    for request in batch.dropFirst() { _ = try? await phone?.decide(request.value, .deny) }
                }
            }.buttonStyle(LinkButton(color: Palette.danger, wide: true, outlined: true))
        }
    }
}

private func destinationWarning(_ mode: String, _ meta: JSON?) -> String? {
    if mode == "ssh" { return "The command above decides where it signs in. Check the destination yourself." }
    if !["run", "otp"].contains(mode), (meta?["hosts"] as? [String])?.isEmpty == true { return "This key has no host limit. Check the destination yourself." }
    return nil
}

/// What a request asks for: the use, its target and the agent's own words.
struct RequestedUse: View {
    let request: JSON
    let meta: JSON?
    var body: some View {
        let mode = request.s("mode")
        VStack(alignment: .leading, spacing: 4) {
            Text(modeLabels[mode] ?? mode).font(.subheadline.weight(.medium)).foregroundStyle(Palette.muted)
            // In full: a cut command could hide what it does.
            Text(oneLine(request.s("target"), .max)).font(mono)
        }
        if mode == "http" { Note("The agent never sees the key. Covers any request to this address.") }
        if let label = itemLabel(meta) { Note(label) }
        if let warning = destinationWarning(mode, meta) { Text(warning).font(.footnote).foregroundStyle(Palette.danger) }
        Note("Requested duration · \(request["once"] as? Bool == true ? "one use" : duration(request.i("secs")))")
        AgentWords(request: request)
    }
}

/// What the agent wrote is a claim, not a fact the phone checked.
private struct AgentWords: View {
    let request: JSON
    var preview = false
    var color = Palette.muted
    var body: some View {
        let reason = request.s("reason").isEmpty ? "(No reason supplied)" : oneLine(request.s("reason"), 600)
        VStack(alignment: .leading, spacing: 4) {
            Legend("Agent’s words", color: color)
            if preview {
                Text(reason).font(.subheadline).lineLimit(2)
            } else {
                Text(reason).accessibilityIdentifier("agent-reason")
            }
        }
        .padding(.vertical, 10).padding(.horizontal, 12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(color.opacity(0.09))
        .overlay(alignment: .leading) { Rectangle().fill(Palette.edge).frame(width: 3) }
        .clipShape(UnevenRoundedRectangle(bottomTrailingRadius: 12, topTrailingRadius: 12))
    }
}

struct GrantDuration: View {
    let maxSecs: Int, chosen: Int
    let pick: (Int) -> Void

    static func options(_ maxSecs: Int) -> [Int] {
        [0] + Array(Set([900, 3600, maxSecs].filter { $0 > 0 && $0 <= maxSecs })).sorted()
    }
    /// The preset closest to what was asked; 0 means one use.
    static func asked(_ request: JSON, _ maxSecs: Int) -> Int {
        request["once"] as? Bool == true ? 0 : options(maxSecs).last { $0 <= min(request.i("secs"), maxSecs) } ?? 0
    }
    var body: some View {
        Text("Grant duration · Key limit \(duration(maxSecs))").font(.subheadline.weight(.semibold))
        Choices(options: Self.options(maxSecs), selected: chosen, pick: pick)
        if chosen == 0 { Note("One use expires after \(duration(min(300, maxSecs))).") }
    }
}

/// Each time is the decision itself: one tap allows it, and the phone asks for its unlock at once.
/// The time the agent asked for stands out.
private struct GrantButtons: View {
    let title: String, verb: String
    let maxSecs: Int, asked: Int
    let grant: (Int) -> Void

    private var buttons: some View {
        ForEach(GrantDuration.options(maxSecs), id: \.self) { secs in
            let name = secs == 0 ? "One use" : duration(secs)
            let button = ActionButton(name, spoken: "\(verb) \(secs == 0 ? "one use" : name)") { grant(secs) }
                .accessibilityIdentifier(secs == asked ? "grant" : "grant-\(secs)")
            if secs == asked { button.buttonStyle(SolidButton()) } else { button.buttonStyle(OutlineButton()) }
        }
    }
    var body: some View {
        Text("\(title) · Key limit \(duration(maxSecs))").font(.subheadline.weight(.semibold))
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 8) { buttons }
            VStack(spacing: 8) { buttons }
        }.id(maxSecs)
        Note("One use expires after \(duration(min(300, maxSecs))).")
    }
}

struct PairingReview: View {
    @EnvironmentObject var model: AppModel
    let id: String
    @State private var matched = false
    var body: some View {
        if let device = model.pendingDevices.first(where: { $0.rowId == id }) {
            ReviewSheet {
                Receipt(label: "Name supplied by computer", icon: "laptopcomputer") { Text(device.s("name")).fontWeight(.semibold) }
                Text("Read the fingerprint on the computer that ran the join command. Every group must match before you pair it.")
                Text(fingerprint(signPub: device.s("sign_pub"), encPub: device.s("enc_pub")))
                    .codeBlock().accessibilityIdentifier("fingerprint")
                Check(label: "I compared every group", on: $matched)
            } actions: {
                Note("Refusing this computer also revokes all open leases.")
                ActionButton("Pair this computer") {
                    let device = SendableJSON(device)
                    model.act(done: "Computer paired.", then: .post, feedback: .success) { try await $0?.approveDevice(device.value) }
                }.buttonStyle(SolidButton()).disabled(!matched).accessibilityIdentifier("pair")
                ActionButton("Refuse pairing") {
                    let id = device.rowId
                    model.act(done: "Pairing refused.", then: .post, feedback: .warning) { try await $0?.removeDevice(id) }
                }.buttonStyle(LinkButton(color: Palette.danger, wide: true, outlined: true))
            }
        } else { ReviewEnded() }
    }
}

struct IncomingReview: View {
    @EnvironmentObject var model: AppModel
    let id: String
    @State private var hosts = ""
    @State private var header = defaultHeader
    @State private var maxSecs = 3600
    @State private var allowRun = false
    @State private var commandsOnly = false
    /// Set when the computer sent a typed item, such as a login or a file.
    @State private var item: Policy?
    @State private var otp: Otp?
    @State private var hint: String?
    @State private var problem: String?
    /// The use shown on this screen. One that arrives later joins only by a tap, so nothing changes under a finger.
    @State private var useId: String?
    @State private var beganReview = false
    @State private var opening = false
    @State private var pick: Int?
    /// Unlocked once when the key is opened, then used to store it and to allow its use.
    @State private var key: EncKey?
    @Environment(\.scenePhase) private var phase

    private var policy: Policy {
        var policy = item ?? Policy(hosts: PolicyFields.hostList(hosts), allowRun: allowRun, header: header, maxSecs: maxSecs)
        policy.commandsOnly = commandsOnly
        return policy
    }

    /// The policy on screen, in the shape the request is checked against.
    private var draft: JSON { draftMeta(policy) }

    var body: some View {
        if let deposit = model.list("deposits").first(where: { $0.rowId == id }) {
            let exists = model.list("secrets").contains { $0.rowId == deposit.s("name") }
            let waiting = Phone.pendingUse(of: deposit, in: model.list("requests"))
            let use = waiting?.rowId == useId ? waiting : nil
            let refusal = hint == nil ? nil : use.flatMap { model.phone?.refusal($0, meta: draft) }
            ReviewSheet {
                Heading(deposit.s("name"), monospaced: true)
                Text("Submitted by \(model.phone?.computerName(deposit.s("computer")) ?? ""). Compare this hint with the original value.")
                Receipt(label: hint == nil && problem == nil ? "Sealed for this phone" : "Opened on this phone", color: problem != nil ? Palette.danger : hint == nil ? Palette.muted : Palette.action,
                        icon: hint == nil ? "lock" : "lock.open") {
                    Text(hint ?? problem ?? "Not opened yet").font(.system(.body, design: .monospaced).weight(.semibold)).accessibilityIdentifier("value-hint")
                }
                if let waiting, use == nil {
                    Button("A use of this key is waiting. Review it here") { pick = nil; useId = waiting.rowId }.id(waiting.rowId).buttonStyle(OutlineButton()).accessibilityIdentifier("add-use")
                }
                if let use {
                    Text("First use").sectionTitle()
                    Note("The same computer wants to use this key now.")
                    RequestedUse(request: use, meta: hint == nil ? deposit["suggested"] as? JSON : draft)
                }
                if hint != nil {
                    Text("Storage policy").sectionTitle()
                    Note("Review the computer’s suggested settings before saving.")
                    if let item {
                        Text(itemLabel(["type": item.type ?? "", "fields": item.fields]) ?? "Unsupported key type").font(mono)
                        Note(itemNote(item.type))
                        if let otp { LiveCode(otp: otp) }
                    } else {
                        PolicyFields(hosts: $hosts, header: $header, maxSecs: $maxSecs, allowRun: $allowRun, commandsOnly: $commandsOnly)
                    }
                    if let refusal { Notice(text: refusal) }
                }
            } actions: {
                if hint == nil && problem == nil {
                    // Opening it uses the vault's device key, so the phone asks for its unlock.
                    Button {
                        opening = true
                        open(deposit)
                    } label: {
                        if opening { ProgressView().tint(Palette.muted) } else { Text("Open on this phone") }
                    }.buttonStyle(SolidButton()).disabled(opening).accessibilityLabel("Open on this phone")
                } else if hint != nil {
                    if exists { Text("Saving replaces the existing key with this name.").font(.footnote).foregroundStyle(Palette.danger) }
                    let solid = exists ? SolidButton(fill: Palette.danger, ink: Palette.ground) : SolidButton()
                    if let use {
                        let limit = policy.maxSecs, chosen = pick ?? GrantDuration.asked(use, limit)
                        if refusal == nil, !exists {
                            GrantButtons(title: "Tap a time to save and allow", verb: "Save key and allow", maxSecs: limit, asked: GrantDuration.asked(use, limit)) {
                                store(deposit, granting: use, $0 == 0 ? .once : .seconds($0))
                            }
                        } else if refusal == nil {
                            // Replacing a stored key cannot be undone, so choosing a time does not do it.
                            GrantDuration(maxSecs: limit, chosen: chosen) { pick = $0 }
                            ActionButton("Replace key and allow \(chosen == 0 ? "one use" : duration(chosen))") {
                                store(deposit, granting: use, chosen == 0 ? .once : .seconds(chosen))
                            }.buttonStyle(solid).accessibilityIdentifier("accept-and-grant").id(exists)
                        }
                        ActionButton(exists ? "Replace stored key only" : "Save key only") { store(deposit) }
                            .buttonStyle(OutlineButton()).accessibilityIdentifier("accept-key").id(exists)
                    } else {
                        ActionButton(exists ? "Replace stored key" : "Accept and save key") { store(deposit) }
                            .buttonStyle(solid).accessibilityIdentifier("accept-key").id(exists)
                    }
                }
                ActionButton("Discard incoming key") {
                    // Without the key its use cannot go on. A stored key with this name can still answer it.
                    let (deposit, request) = (SendableJSON(deposit), exists ? nil : waiting.map(SendableJSON.init))
                    model.act(done: "Incoming key discarded.", then: .post, feedback: .warning, handling: [deposit.value.rowId] + (request.map { [$0.value.rowId] } ?? [])) { try await $0?.rejectDeposit(deposit.value, refusing: request?.value) }
                }.buttonStyle(LinkButton(color: Palette.danger, wide: true, outlined: true))
                    .disabled(opening).id(exists ? nil : waiting?.rowId)
            }
            .onAppear {
                guard !beganReview else { return }
                beganReview = true
                useId = waiting?.rowId
            }
            .onChange(of: phase) { _, phase in if phase == .background { key = nil } }
            .task(id: hint) {
                // An unlock left on this screen does not last.
                guard hint != nil, (try? await Task.sleep(nanoseconds: 120_000_000_000)) != nil else { return }
                key = nil
            }
        } else { ReviewEnded() }
    }

    private func store(_ deposit: JSON, granting use: JSON? = nil, _ choice: Choice = .once) {
        let (deposit, policy, use, key) = (SendableJSON(deposit), policy, use.map(SendableJSON.init), key)
        model.act(done: use == nil ? "Incoming key saved." : "Key saved and access granted.", then: .post, feedback: use == nil ? nil : .success,
                  handling: [deposit.value.rowId] + (use.map { [$0.value.rowId] } ?? [])) {
            try await $0?.storeDeposit(deposit.value, policy: policy, granting: use.map { ($0.value, choice) }, using: key)
        }
    }

    private func open(_ deposit: JSON) {
        let policy = suggestedPolicy(deposit), type = policy.type
        (hosts, header, maxSecs, allowRun) = (policy.hosts.joined(separator: ", "), policy.header, policy.maxSecs, policy.allowRun)
        commandsOnly = policy.commandsOnly
        if type != nil { item = policy }
        let session = model.phone?.encKey.session()
        key = session
        let (deposit, phone) = (SendableJSON(deposit), model.phone)
        Task.detached {
            let value = try? phone?.openDeposit(deposit.value, using: session)
            let otp = type == "totp" ? value.flatMap { try? Otp($0) } : nil
            let text = value.flatMap { value in type.map { try? itemHint($0, value) } ?? valueHint(value) }
            await MainActor.run {
                opening = false
                self.otp = otp
                if let text { hint = text } else { problem = value == nil ? "This was not sealed for this phone." : "This does not read as the kind of key or file the computer named." }
            }
        }
    }
}

// MARK: - key groups

/// Ends access that was turned on ahead. It only reduces access, so one tap is enough.
private struct TurnOff: View {
    @EnvironmentObject var model: AppModel
    let name: String
    let leases: [LiveLease]
    var body: some View {
        ActionButton("Turn off", spoken: "Turn off \(name)") {
            let leases = leases
            model.act(done: "\(name) is off.") { phone in for lease in leases { try await phone?.end(lease) } }
        }.buttonStyle(LinkButton(color: Palette.danger))
    }
}

/// A group on home. Each time is the decision itself: one tap turns the group on, after the phone's unlock.
private struct GroupCard: View {
    @EnvironmentObject var model: AppModel
    let group: KeyGroup
    /// This group's keys that are on now.
    let on: [LiveLease]
    let settled: Bool

    var body: some View {
        let stored = Set(model.list("secrets").map(\.rowId))
        let keys = group.keys.filter(stored.contains)
        let targets = model.computers.map(\.rowId).filter(group.computers.contains)
        VStack(alignment: .leading, spacing: 10) {
            Button { edit() } label: {
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(group.name).font(.headline)
                        Spacer(minLength: 4)
                        Image(systemName: "chevron.right").font(.footnote.bold()).foregroundStyle(Palette.muted).accessibilityHidden(true)
                    }
                    Text(keys.isEmpty ? "No keys yet" : keys.joined(separator: ", ")).font(.system(.footnote, design: .monospaced)).foregroundStyle(Palette.muted)
                    Text(targets.isEmpty ? "No computer yet" : targets.map { model.phone?.computerName($0) ?? "" }.joined(separator: ", ")).font(.footnote).foregroundStyle(Palette.muted)
                }.multilineTextAlignment(.leading).contentShape(Rectangle())
            }.buttonStyle(.plain).accessibilityHint("Edit this group")
            if let end = on.map(\.expiresAt).min() {
                let uses = on.reduce(0) { $0 + $1.uses }, count = Set(on.map(\.secret)).count
                HStack {
                    Label {
                        Text("\(count < keys.count ? "\(count) of \(keys.count) keys on" : "On") until \(Date(timeIntervalSince1970: TimeInterval(end)).formatted(date: .omitted, time: .shortened)) · \(uses) use\(uses == 1 ? "" : "s")")
                    } icon: { Image(systemName: "lock.open") }.font(.subheadline.weight(.semibold)).foregroundStyle(Palette.action)
                    Spacer(minLength: 0)
                    TurnOff(name: group.name, leases: on)
                }
            }
            if keys.isEmpty || targets.isEmpty {
                Button(keys.isEmpty ? "Add keys" : "Choose a computer") { edit() }.buttonStyle(OutlineButton())
            } else if on.count < keys.count * targets.count {
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 8) { times(keys, targets) }
                    VStack(spacing: 8) { times(keys, targets) }
                }.disabled(!settled)
            }
        }
        .padding(16).surface()
    }

    private func edit() { model.message = ""; model.route = .group(group.id) }

    private func times(_ keys: [String], _ targets: [String]) -> some View {
        ForEach([3600, 4 * 3600, maxAheadSecs], id: \.self) { secs in
            ActionButton(duration(secs), spoken: "Turn on \(group.name) for \(secs / 3600) hour\(secs == 3600 ? "" : "s")") {
                let (name, on) = (group.name, on)
                model.act(done: "\(name) is on for \(duration(secs)).", feedback: .success) {
                    try await $0?.openAhead(keys, on: targets, secs: secs, replacing: on)
                }
            }.buttonStyle(OutlineButton()).accessibilityIdentifier("group-\(group.name)-\(secs)")
        }
    }
}

/// Names a group and picks its keys and computers. Nothing is turned on here.
struct GroupEditor: View {
    @EnvironmentObject var model: AppModel
    let id: String
    let adding: String?
    @State private var draft: KeyGroup?
    @State private var query = ""

    var body: some View {
        let machines = model.computers, secrets = model.list("secrets")
        let term = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let shown = secrets.filter { term.isEmpty || $0.rowId.localizedCaseInsensitiveContains(term) }
        let group = draft ?? KeyGroup(id: "", name: "")
        let name = group.name.trimmingCharacters(in: .whitespacesAndNewlines)
        let sheet = ReviewSheet {
            Field(label: "Group name") { input("For example, Work", text: Binding(get: { group.name }, set: { draft?.name = $0 })) }
            Note("When you turn a group on, every agent on its computers can use its keys without asking. It stays on for the time you tap, even if a key’s usual limit is shorter.")
            if machines.count > 1 {
                VStack(alignment: .leading, spacing: 0) {
                    Text("Computers").sectionTitle()
                    ForEach(machines, id: \.rowId) { Check(label: $0.s("name"), on: member($0.rowId, \.computers)) }
                }
            }
            Text("Keys").sectionTitle()
            if shown.isEmpty { EmptyRow(text: secrets.isEmpty ? "The vault has no keys." : "No matching keys.") }
            ForEach(shown, id: \.rowId) { row($0) }
        } actions: {
            ActionButton("Save group") {
                guard var group = draft else { return }
                group.name = name
                if machines.count == 1 { group.computers = machines.map(\.rowId) }
                model.changeGroups { $0.save(group: group) }
                model.route = .post
            }.buttonStyle(SolidButton()).disabled(name.isEmpty || group.keys.isEmpty).accessibilityIdentifier("save-group")
            if !id.isEmpty {
                ActionButton("Delete group") {
                    let on = grouped(liveLeases(model.events)).filter { $0.ahead && (model.phone?.groups.first { $0.id == id }?.keys.contains($0.secret) ?? false) }
                    let id = id
                    model.ask("Delete this group?", "\(name) is turned off and removed. Its keys stay in the vault.", "Delete group", done: "Group deleted.", from: .post) { phone in
                        for lease in on { try await phone?.end(lease) }
                        phone?.deleteGroup(id)
                    }
                }.buttonStyle(LinkButton(color: Palette.danger, wide: true, outlined: true))
            }
        }
        .onAppear {
            guard draft == nil else { return }
            draft = model.phone?.groups.first { $0.id == id } ?? KeyGroup(name: "", keys: adding.map { [$0] } ?? [])
        }
        if secrets.count > 8 {
            sheet.searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always), prompt: "Search key names")
        } else { sheet }
    }

    private func member(_ value: String, _ list: WritableKeyPath<KeyGroup, [String]>) -> Binding<Bool> {
        Binding(get: { draft?[keyPath: list].contains(value) ?? false }, set: { on in
            draft?[keyPath: list].removeAll { $0 == value }
            if on { draft?[keyPath: list].append(value) }
        })
    }

    private func row(_ secret: JSON) -> some View {
        let meta = (try? JSONSerialization.jsonObject(with: Data(secret.s("meta").utf8))) as? JSON ?? [:]
        let modes = meta["modes"] as? [String] ?? [], hosts = meta["hosts"] as? [String] ?? []
        let use = itemLabel(meta) ?? (modes + hosts).joined(separator: " · ")
        let warning = modes.contains("run") ? "Any command can read the value." : modes.contains("otp") ? "Any command can get a code." : modes.contains("ssh") ? "Any command can sign in with it."
            : hosts.isEmpty ? "No host limit: it can be sent anywhere." : nil
        let other = model.phone?.groups.first { $0.id != id && $0.keys.contains(secret.rowId) }
        return Entry {
            Check(label: secret.rowId, on: member(secret.rowId, \.keys)).font(.system(.headline, design: .monospaced)).padding(.vertical, -8)
            Text("\(use) · Usual limit \(duration(max(1, meta.i("max_lease_secs"))))").font(.system(.footnote, design: .monospaced)).foregroundStyle(Palette.muted)
            if let warning { Text(warning).font(.footnote).foregroundStyle(Palette.danger) }
            if let other { Note("In \(other.name) now. Picking it here moves it.") }
        }
    }
}

/// The group of one key, in the inventory.
private struct GroupMenu: View {
    @EnvironmentObject var model: AppModel
    let key: String
    var body: some View {
        let groups = model.phone?.groups ?? [], current = groups.first { $0.keys.contains(key) }
        Menu {
            ForEach(groups) { group in
                Button { model.changeGroups { $0.setGroup(group.id, of: key) } } label: {
                    if group.id == current?.id { Label(group.name, systemImage: "checkmark") } else { Text(group.name) }
                }
            }
            if current != nil { Button("No group") { model.changeGroups { $0.setGroup(nil, of: key) } } }
            Button { model.message = ""; model.route = .group("", adding: key) } label: { Label("New group", systemImage: "plus") }
        } label: {
            Label(current?.name ?? "Add to a group", systemImage: "folder").font(.subheadline.weight(.semibold)).frame(minHeight: 44)
        }.tint(Palette.action).accessibilityLabel("Group of \(key): \(current?.name ?? "none")")
    }
}

// MARK: - vault controls

private struct MoreMenu: View {
    let name: String
    let label: String
    let action: () -> Void

    var body: some View {
        Menu {
            Button(role: .destructive, action: action) { Label(label, systemImage: "trash") }
        } label: {
            Image(systemName: "ellipsis.circle").font(.title3)
                .frame(width: 44, height: 44).contentShape(Rectangle())
        }
        .accessibilityLabel("More actions for \(name)")
    }
}

struct KeyInventory: View {
    @EnvironmentObject var model: AppModel
    @State private var query = ""

    var body: some View {
        let secrets = model.list("secrets")
        if secrets.count > 8 {
            let term = query.trimmingCharacters(in: .whitespacesAndNewlines)
            inventory(secrets.filter { term.isEmpty || $0.rowId.localizedCaseInsensitiveContains(term) })
                .searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always), prompt: "Search key names")
        } else {
            inventory(secrets)
        }
    }

    private func inventory(_ secrets: [JSON]) -> some View {
        Sheet(spacing: 12) {
            if secrets.isEmpty {
                EmptyRow(text: model.list("secrets").isEmpty ? "The vault has no keys. Save one here or send one from a paired computer." : "No matching keys.")
            }
            ForEach(secrets, id: \.rowId) { secret in
                let meta = ((try? JSONSerialization.jsonObject(with: Data(secret.s("meta").utf8))) as? JSON) ?? [:]
                let limit = "Limit " + duration(max(1, meta.i("max_lease_secs")))
                let modes = (meta["modes"] as? [String] ?? []).joined(separator: " / ")
                let hosts = (meta["hosts"] as? [String]).map { $0.isEmpty ? "any host" : $0.joined(separator: ", ") } ?? ""
                let parts = meta["type"] != nil ? [itemLabel(meta) ?? "Unsupported key type", limit] : [modes, hosts, limit]
                Entry {
                    HStack(spacing: 10) {
                        Image(systemName: itemIcon(meta["type"] as? String)).frame(width: 24).foregroundStyle(Palette.action).accessibilityHidden(true)
                        Text(secret.rowId).font(.system(.headline, design: .monospaced))
                        Spacer(minLength: 0)
                        MoreMenu(name: secret.rowId, label: "Delete key") {
                            let id = secret.rowId
                            model.ask("Delete this key?", "\(id) will be erased. Its open leases will be revoked.", "Permanently delete key", done: "Key erased.", from: .keys) { try await $0?.deleteSecret(id) }
                        }
                    }.padding(.top, -8)
                    Text(parts.filter { !$0.isEmpty }.joined(separator: " · ")).font(.system(.footnote, design: .monospaced)).foregroundStyle(Palette.muted)
                    GroupMenu(key: secret.rowId).padding(.vertical, -8)
                }
            }
            Button("Enter a new key") { model.message = ""; model.route = .newKey }.buttonStyle(SolidButton())
        }
    }
}

private func itemIcon(_ type: String?) -> String {
    switch type {
    case "login": return "person.crop.circle"
    case "totp": return "timer"
    case "file": return "doc"
    case "ssh": return "terminal"
    default: return "key"
    }
}

/// What an approved command gets from a typed item.
private func itemNote(_ type: String?) -> String {
    switch type {
    case "login": return "An approved command gets the user name and password."
    case "totp": return "An approved command gets one code, never the setup key."
    case "ssh": return "The computer signs in with this key for one approved command. The key never reaches the agent."
    default: return "An approved command gets the whole file."
    }
}

/// The code of this moment, to finish the setup on a site or to compare with another authenticator.
private struct LiveCode: View {
    let otp: Otp
    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { clock in
            let code = otp.code(at: clock.date), half = code.count / 2
            Receipt(label: "Code now · \(otp.secondsLeft(at: clock.date)) s left", color: Palette.action, icon: "timer") {
                Text("\(code.prefix(half)) \(code.dropFirst(half))").font(.system(.title2, design: .monospaced).weight(.semibold))
                    .accessibilityLabel(code.map(String.init).joined(separator: " ")).accessibilityIdentifier("live-code")
            }
        }
    }
}

struct NewKey: View {
    @EnvironmentObject var model: AppModel
    /// Nil for a plain value, such as an API key.
    @State private var type: String?
    @State private var name = ""
    @State private var value = ""
    @State private var username = ""
    @State private var url = ""
    @State private var file: Data?
    @State private var filename = ""
    @State private var picking = false
    @State private var scanning = false
    @State private var cameraProblem: String?
    @State private var hosts = ""
    @State private var header = defaultHeader
    @State private var maxSecs = 3600
    @State private var allowRun = false

    private static let types: [(type: String?, label: String)] = [(nil, "API key"), ("login", "Login"), ("totp", "One-time password"), ("file", "File")]

    private var policy: Policy {
        switch type {
        case "login": return Policy(type: "login", fields: ["username": username, "url": url], maxSecs: maxSecs)
        case "file": return Policy(type: "file", fields: ["filename": filename], maxSecs: maxSecs)
        case let type?: return Policy(type: type, fields: [:], maxSecs: maxSecs)
        case nil: return Policy(hosts: PolicyFields.hostList(hosts), allowRun: allowRun, header: header, maxSecs: maxSecs)
        }
    }

    var body: some View {
        Sheet {
            LazyVGrid(columns: [GridItem(.flexible(), spacing: 8), GridItem(.flexible())], spacing: 8) {
                ForEach(Self.types, id: \.label) { choice in
                    Button { pick(choice.type) } label: { Label(choice.label, systemImage: itemIcon(choice.type)).lineLimit(1).minimumScaleFactor(0.7) }
                        .buttonStyle(OutlineButton(selected: type == choice.type, choice: true))
                        .accessibilityAddTraits(type == choice.type ? .isSelected : [])
                        .accessibilityIdentifier("type-\(choice.type ?? "value")")
                }
            }
            Field(label: "Key identifier") { plain(["login": "shop.login", "totp": "shop.otp", "file": "gcp.sa"][type ?? ""] ?? "stripe.prod", $name) }
            switch type {
            case "login":
                Field(label: "User name") { plain("me@example.com", $username).keyboardType(.emailAddress) }
                Field(label: "Password") { SecretField(text: $value) }
                Field(label: "Website (optional)") { plain("https://example.com", $url).keyboardType(.URL) }
            case "totp": setup
            case "file":
                Button { picking = true } label: { Label(file == nil ? "Choose a file" : "Choose another file", systemImage: "folder") }
                    .buttonStyle(OutlineButton()).accessibilityIdentifier("choose-file")
                if let file {
                    Field(label: "File name") { plain("sa.json", $filename) }
                    Note("\(file.count) bytes")
                }
            default: Field(label: "Secret value") { SecretField(text: $value) }
            }
            if let type {
                LongestLease(maxSecs: $maxSecs)
                Note(itemNote(type))
            } else {
                PolicyFields(hosts: $hosts, header: $header, maxSecs: $maxSecs, allowRun: $allowRun)
            }
            ActionButton("Save new key") { save() }
                .buttonStyle(SolidButton()).disabled(name.trimmingCharacters(in: .whitespaces).isEmpty || (type == "file" && file == nil))
        }
        .fileImporter(isPresented: $picking, allowedContentTypes: [.item]) { read($0) }
    }

    private func plain(_ prompt: String, _ text: Binding<String>) -> some View {
        input(prompt, text: text).font(mono).textInputAutocapitalization(.never).autocorrectionDisabled()
    }

    /// The setup key of a one-time password: scanned from the site's QR code, or typed.
    @ViewBuilder private var setup: some View {
        let otp = try? Otp(Data(value.utf8))
        if scanning {
            CameraFrame(found: { text in
                guard (try? Otp(Data(text.utf8))) != nil else { model.notify("That is not a one-time password code."); return }
                model.message = ""
                (value, scanning) = (text, false)
            }, problem: { (cameraProblem, scanning) = ($0, false) })
        }
        if let cameraProblem, value.isEmpty { Notice(text: cameraProblem) }
        Button { (cameraProblem, scanning) = (nil, !scanning) } label: { Label(scanning ? "Stop scanning" : "Scan the site’s QR code", systemImage: "qrcode.viewfinder") }
            .buttonStyle(OutlineButton()).accessibilityIdentifier("scan-otp")
        Field(label: "Or enter the setup key") { SecretField(text: $value) }
        if let otp { LiveCode(otp: otp) }
    }

    private func pick(_ next: String?) {
        guard type != next else { return }
        // A value typed for one type is not carried over to another.
        (type, value, file, filename, scanning, cameraProblem) = (next, "", nil, "", false, nil)
        model.message = ""
    }

    private func read(_ picked: Result<URL, Error>) {
        do {
            let url = try picked.get()
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            // Checked first, so that a large file is never loaded.
            guard let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize, (1...maxItemBytes).contains(size) else {
                throw KitError.message("A file can be up to 64 KiB, and not empty.")
            }
            (file, filename) = (try Data(contentsOf: url), itemFilename(url.lastPathComponent))
            model.message = ""
        } catch { model.notify(error.localizedDescription) }
    }

    private func save() {
        let (n, v, policy) = (name.trimmingCharacters(in: .whitespaces), type == "file" ? file ?? Data() : Data(value.utf8), policy)
        // Everything that can be wrong is found before the phone asks for its unlock.
        do {
            guard !v.isEmpty else { throw KitError.message("Enter the value to save.") }
            _ = try Phone.meta(name: n, policy: policy, value: v)
        } catch { model.notify(error.localizedDescription); return }
        let save: @Sendable (Phone?) async throws -> Void = { try await $0?.addSecret(name: n, policy: policy, value: v) }
        if model.list("secrets").contains(where: { $0.rowId == n }) {
            model.ask("Replace this key?", "Saving will overwrite the value and policy for \(n).", "Replace stored key", done: "Key replaced.", from: .keys, save)
        } else {
            model.act(done: "New key saved.", then: .keys, save)
        }
    }
}

struct Roster: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Sheet {
            ForEach(model.list("devices"), id: \.rowId) { device in
                let (phone, pending) = (device.s("kind") == "phone", device.s("status") == "pending")
                let changed = !phone && !pending && model.phone?.keyChanged(device) == true
                Entry {
                    HStack {
                        Legend(phone ? "Vault phone" : pending ? "Waiting for comparison" : changed ? "Key mismatch · unverified" : device["admitted"] as? Bool == false ? "Paired · waiting for the hub’s host" : "Paired keys match", color: changed ? Palette.danger : pending ? Palette.muted : Palette.action,
                               icon: phone ? "iphone" : changed ? "exclamationmark.shield" : pending ? "clock" : "laptopcomputer")
                        if !phone && !pending {
                            Spacer(minLength: 0)
                            MoreMenu(name: device.s("name"), label: "Remove computer") {
                                let (id, name) = (device.rowId, device.s("name"))
                                model.ask("Remove this computer?", "\(name) must pair again. Removing it also revokes every open lease.", "Remove and revoke leases", done: "Computer removed.", from: .roster) { try await $0?.removeDevice(id) }
                            }
                        }
                    }.padding(.vertical, phone || pending ? 0 : -10)  // the menu's touch area is taller than the line
                    Text(device.s("name")).font(.headline)
                    Text(device.rowId).font(.system(.caption, design: .monospaced)).foregroundStyle(Palette.muted)
                    if pending {
                        Button("Compare fingerprint") { model.message = ""; model.route = .pairing(device.rowId, fromRoster: true) }.buttonStyle(LinkButton())
                    } else if !phone && device["mac_approval"] as? Bool == true {
                        Text("Mac approval enabled").font(.subheadline.bold())
                        Button("Turn off Mac approval") {
                            let id = device.rowId
                            model.ask("Turn off Mac approval?", "New requests will need this phone. The Mac stays paired.", "Turn off", done: "Mac approval turned off.", from: .roster) {
                                try await $0?.disableMacApproval(id)
                            }
                        }.buttonStyle(LinkButton(color: Palette.danger))
                    }
                }
            }
            ScanButton()
            Button("Use a typed invite instead") {
                if let invite = model.phone?.invite() { model.message = ""; model.route = .invite("secret-agent join " + invite) }
            }.buttonStyle(OutlineButton())
        }
    }
}

// MARK: - pairing by scanning the code a computer shows

private struct CameraFrame: View {
    let found: (String) -> Void
    let problem: (String) -> Void
    var body: some View {
        CodeCamera(found: found, problem: problem)
            .aspectRatio(1, contentMode: .fit).frame(maxWidth: .infinity).background(Palette.panel)
            .clipShape(RoundedRectangle(cornerRadius: 20))
            .overlay {
                GeometryReader { geo in
                    RoundedRectangle(cornerRadius: 16).stroke(Palette.signal, lineWidth: 2)
                        .shadow(color: Palette.panel, radius: 1).padding(geo.size.width * 0.12)
                }.allowsHitTesting(false)
            }
            .accessibilityLabel("Camera view")
    }
}

struct ScanView: View {
    let fromHome: Bool
    @EnvironmentObject var model: AppModel
    @State private var pasted = ""
    @State private var cameraProblem: String?

    private func read(_ text: String) {
        guard model.route == .scan(fromHome: fromHome) else { return }
        do {
            if text.hasPrefix("sa-mac1."), let code = try model.phone?.readMacCode(text) {
                model.message = ""
                model.route = .macApproval(code, fromHome: fromHome)
                return
            }
            guard let code = try model.phone?.readPairCode(text) else { return }
            model.message = ""
            model.route = .scanned(code, fromHome: fromHome)
        } catch {
            model.notify(error.localizedDescription)
        }
    }

    var body: some View {
        Sheet {
            Text("On the computer, run “secret-agent pair” or open the desktop app. Point this phone at the code it shows.")
            if let cameraProblem {
                Notice(text: cameraProblem)
            } else if model.route == .scan(fromHome: fromHome) {
                CameraFrame(found: { text in if text.hasPrefix("sa2.") || text.hasPrefix("sa-mac1.") { read(text) } }, problem: { cameraProblem = $0 })
            }
            Field(label: "No camera? Paste the code") {
                input("sa2.…", text: $pasted).font(.system(.body, design: .monospaced)).textInputAutocapitalization(.never).autocorrectionDisabled()
            }
            Button("Read pasted code") { read(pasted) }.buttonStyle(OutlineButton()).disabled(pasted.isEmpty)
        }
    }
}

struct MacApprovalReview: View {
    @EnvironmentObject var model: AppModel
    let code: MacApprovalCode
    @State private var matched = false

    var body: some View {
        ReviewSheet {
            Heading("Let this Mac approve requests?")
            Text(model.phone?.computerName(code.computer) ?? "").font(.title3.bold())
            Text("This gives the Mac access to the vault key after local authentication. It can approve its own requests without this phone. Only continue if you opened the code in Secret Agent on a Mac you trust.")
            Receipt(label: "Match this fingerprint on the Mac", icon: "touchid") {
                Text(code.fingerprint).font(.system(.headline, design: .monospaced))
            }
            Toggle("I checked every group on my Mac", isOn: $matched).frame(minHeight: 44)
        } actions: {
            ActionButton("Allow Mac approval") {
                model.act(done: "Mac approval enabled.", then: .post, feedback: .success) { try await $0?.enableMacApproval(code) }
            }.buttonStyle(SolidButton()).disabled(!matched)
            Button("Cancel") { model.route = .roster }.buttonStyle(OutlineButton())
        }
    }
}

struct ScannedReview: View {
    @EnvironmentObject var model: AppModel
    let code: PairCode
    let fromHome: Bool
    var body: some View {
        ReviewSheet {
            Legend("Read from its screen")
            Receipt(label: "Name supplied by computer", icon: "laptopcomputer") { Text(code.name).fontWeight(.semibold).accessibilityIdentifier("scanned-name") }
            Text("The code carried this computer’s keys, so there is no fingerprint to compare. Pair it only if you just scanned the screen of a computer you control.")
            Receipt(label: "Key fingerprint", icon: "checkmark.seal") { Text(code.fingerprint).font(.system(.body, design: .monospaced).weight(.semibold)) }
        } actions: {
            ActionButton("Pair this computer") {
                let code = code
                model.act(done: "Computer paired.", then: .post, feedback: .success) { try await $0?.pairScanned(code) }
            }.buttonStyle(SolidButton()).accessibilityIdentifier("pair-scanned")
            Button("Scan a different code") { model.message = ""; model.route = .scan(fromHome: fromHome) }.buttonStyle(OutlineButton())
        }
    }
}

struct InviteView: View {
    @EnvironmentObject var model: AppModel
    let command: String
    var body: some View {
        Sheet {
            Heading("Run the invite")
            Text("Run this command on the computer you want to pair. Return home to compare fingerprints.")
            Text(command).font(.system(.footnote, design: .monospaced)).lineSpacing(4)
                .textSelection(.enabled).foregroundStyle(Palette.signal).padding(16)
                .surface(radius: 12, fill: Palette.terminal, border: Palette.metal).accessibilityIdentifier("invite")
            Button("Copy join command") { UIPasteboard.general.string = command; model.notify("Join command copied.", success: true) }.buttonStyle(SolidButton())
            Button("Return home") { model.message = ""; model.route = .post }.buttonStyle(OutlineButton())
        }
    }
}

struct SettingsView: View {
    @EnvironmentObject var model: AppModel
    @ObservedObject private var alerts = Alerts.shared
    var body: some View {
        Sheet {
            VStack(spacing: 0) {
                Receipt(label: "Connected hub", color: Palette.action, icon: "network", bottomRule: false) {
                    Text(model.phone?.state.hub ?? "").font(.system(.callout, design: .monospaced))
                }
                Receipt(label: "Vault protection", color: Palette.action, icon: "lock.shield", bottomRule: false) {
                    Text(KeyStore.hardware ? "This phone’s hardware key store holds the vault key. Using it asks for the device unlock."
                                           : "Software keys (Simulator). Nothing here is protected by hardware.")
                }
                Receipt(label: "Request notifications", color: Palette.action, icon: "bell", bottomRule: false) {
                    switch alerts.state {
                    case .on: Text("On. You hear when something is waiting, and when a key is used without asking, at most once a minute for each key. Names and commands stay in the app.")
                    case .off: Text("Off. Keep the app open to see requests arrive.")
                    case .blocked: Text("Allow notifications for Secret Agent in this phone’s settings to receive requests.")
                    }
                    if alerts.state == .blocked {
                        Button("Open phone settings") {
                            if let url = URL(string: UIApplication.openNotificationSettingsURLString) { UIApplication.shared.open(url) }
                        }.buttonStyle(LinkButton()).accessibilityIdentifier("open-phone-settings")
                    } else {
                        let on = alerts.state == .on
                        ActionButton(on ? "Disable request alerts" : "Enable request alerts") {
                            model.act(done: on ? "Request alerts are off." : "Request alerts are on.") { phone in
                                guard let phone else { return }
                                if on { try await Alerts.shared.disable(phone) } else { try await Alerts.shared.enable(phone) }
                            }
                        }.buttonStyle(LinkButton()).accessibilityIdentifier("toggle-push")
                    }
                }
                Receipt(label: "Delete this vault", color: Palette.danger, icon: "trash") {
                    Text("Erases every key, computer and record of this vault, on the hub and on this phone. " +
                         "The recovery code stops working. On a hub with accounts, your email address goes with your account’s last vault.")
                    Button("Delete this vault") { model.askDeleteVault() }
                        .buttonStyle(LinkButton(color: Palette.danger)).accessibilityIdentifier("delete-vault")
                }
            }
        }
    }
}

struct Journal: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dynamicTypeSize) private var typeSize
    @Environment(\.calendar) private var calendar
    private static let kinds = [
        "request_created": ("Access requested", "hand.raised"),
        "request_approved": ("Access granted", "checkmark.shield"),
        "access_opened": ("Key turned on ahead", "lock.open"),
        "request_denied": ("Access refused", "xmark.shield"),
        "request_cancelled": ("Request closed", "minus.circle"),
        "lease_used": ("Lease used", "lock.open"),
        "lease_ended": ("Lease closed", "lock"),
        "lease_revoked": ("Lease revoked", "nosign"),
        "secret_saved": ("Key saved", "key"),
        "secret_deleted": ("Key erased", "trash"),
        "deposit_created": ("Incoming key received", "tray.and.arrow.down"),
        "device_pending": ("Pairing requested", "laptopcomputer"),
        "mac_approval_changed": ("Mac approval changed", "touchid"),
        "device_approved": ("Computer paired", "link"),
        "device_admitted": ("Computer admitted by hub host", "checkmark.circle"),
        "device_removed": ("Computer removed", "minus.circle.fill"),
        "vault_created": ("Vault registered", "lock.shield"),
        "vault_recovered": ("Vault recovered", "arrow.counterclockwise")
    ]

    var body: some View {
        let days = Dictionary(grouping: model.events.suffix(120).reversed()) { calendar.startOfDay(for: $0.eventDate) }
        Sheet {
            if days.isEmpty { EmptyRow(text: "The hub has recorded no events.") }
            LazyVStack(alignment: .leading, spacing: 12) {
                ForEach(days.keys.sorted(by: >), id: \.self) { day in
                    Text(calendar.isDateInToday(day) ? "Today" : calendar.isDateInYesterday(day) ? "Yesterday" : day.formatted(date: .abbreviated, time: .omitted))
                        .sectionTitle().padding(.top, 4)
                    ForEach(days[day] ?? [], id: \.eventSequence) { event in
                        Rule()
                        row(event)
                    }
                }
            }
        }
    }

    private func row(_ event: JSON) -> some View {
        let kind = event.s("type")
        let (name, icon) = Self.kinds[kind] ?? (kind, "doc.text")
        let subject = event["all"] as? Bool == true ? "All leases" : [event.s("secret_id"), event.s("name"), event.s("lease_id")].first { !$0.isEmpty } ?? ""
        let details = [subject, event.s("mode"), oneLine(event.s("target"), 60), oneLine(event.s("detail"), 80)].filter { !$0.isEmpty }.joined(separator: " · ")
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 4))
            : AnyLayout(HStackLayout(alignment: .firstTextBaseline, spacing: 10))
        return layout {
            Image(systemName: icon).frame(width: 28).accessibilityHidden(true)
                .foregroundStyle(kind == "request_denied" ? Palette.danger : Palette.action)
            VStack(alignment: .leading, spacing: 4) {
                Text(name).fontWeight(.semibold).foregroundStyle(kind == "request_denied" ? Palette.danger : Palette.ink)
                if !details.isEmpty { Text(details).font(.system(.footnote, design: .monospaced)).foregroundStyle(Palette.muted) }
            }.frame(maxWidth: .infinity, alignment: .leading)
            Text(event.eventDate, style: .time).font(.footnote.monospacedDigit()).foregroundStyle(Palette.muted)
                .fixedSize(horizontal: true, vertical: false)
        }.accessibilityElement(children: .combine)
    }
}
