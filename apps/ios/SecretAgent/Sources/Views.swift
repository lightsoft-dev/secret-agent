import SecretAgentKit
import SwiftUI

private extension Dictionary where Key == String, Value == Any {
    func s(_ key: String) -> String { self[key] as? String ?? "" }
    func i(_ key: String) -> Int { (self[key] as? NSNumber)?.intValue ?? 0 }
    var rowId: String { s("id") }
}

private func oneLine(_ s: String, _ limit: Int = 240) -> String {
    String(s.map { $0.isNewline || $0 == "\t" ? " " : $0 }.prefix(limit))
}

private func duration(_ secs: Int) -> String {
    secs % 3600 == 0 ? "\(secs / 3600) h" : secs >= 60 ? "\(secs / 60) min" : "\(secs) s"
}

private let modeLabels = ["http": "Send an HTTP header", "ssh": "Sign in over SSH", "fill": "Fill a password", "run": "Pass the value to a command"]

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

/// The masthead's three-quarter ring and center dot.
private struct Mark: View {
    let size: CGFloat
    private let color = Palette.signal

    var body: some View {
        ZStack {
            Circle().trim(from: 0, to: 0.75)
                .stroke(color, lineWidth: size / 12)
                .rotationEffect(.degrees(-90))
                .frame(width: size * 0.56, height: size * 0.56)
            Circle().fill(color).frame(width: size / 6, height: size / 6)
        }
        .frame(width: size, height: size)
        .background(Palette.panel, in: RoundedRectangle(cornerRadius: size * 0.31))
        .accessibilityHidden(true)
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
                .frame(height: 84)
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

struct Mast: View {
    @EnvironmentObject var model: AppModel
    private var brand: some View {
        HStack(spacing: 10) {
            Mark(size: 36)
            Text("secret-agent").font(.title3.bold()).kerning(-0.6)
        }
    }
    var body: some View {
        let serial = Legend(model.phone?.state.name ?? "Unregistered", color: Palette.muted)
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 12) { brand; Spacer(minLength: 0); serial }
            VStack(alignment: .leading, spacing: 8) { brand; serial }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.vertical, 16).overlay(alignment: .bottom) { Rule() }
    }
}

/// Every screen: the mast, any notice, then the content.
struct Sheet<Content: View>: View {
    @EnvironmentObject var model: AppModel
    var back: (label: String, to: Route)? = nil
    @ViewBuilder var content: Content
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Mast()
                if !model.message.isEmpty {
                    Notice(text: model.message, success: model.messageOK).accessibilityIdentifier("message")
                }
                if let back {
                    Button("← " + back.label) { model.message = ""; model.route = back.to }
                        .buttonStyle(LinkButton()).padding(.top, -10)
                }
                content
            }
            .padding(.horizontal, 20).padding(.bottom, 32)
        }
        .background(Palette.ground).foregroundStyle(Palette.ink).scrollDismissesKeyboard(.interactively)
    }
}

struct PolicyFields: View {
    @Binding var hosts: String
    @Binding var header: String
    @Binding var maxSecs: Int
    @Binding var allowRun: Bool
    var body: some View {
        Group {
            Field(label: "Limit to these hosts (optional, comma separated)") {
                input("Any host", text: $hosts).font(mono).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
            }
            Field(label: "HTTP header template") {
                input("Authorization: Bearer {}", text: $header).font(mono).textInputAutocapitalization(.never).autocorrectionDisabled()
            }
            VStack(alignment: .leading, spacing: 8) {
                Text("Longest lease").font(.subheadline.weight(.semibold))
                Choices(options: [900, 3600, 28800], selected: maxSecs) { maxSecs = $0 }
            }
            Check(label: "Also pass the value to a command", on: $allowRun)
        }
    }
    static func hostList(_ text: String) -> [String] { text.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty } }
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
                    Legend("Confirm change", color: Palette.danger, icon: "exclamationmark.triangle").padding(.top, 24)
                    Heading(confirm.heading)
                    Text(confirm.detail)
                    Button(confirm.label) { model.act(done: confirm.done, then: confirm.from, confirm.work) }
                        .buttonStyle(SolidButton(fill: Palette.danger, ink: Palette.ground)).disabled(model.busy).accessibilityIdentifier("confirm-action")
                    Button("Keep as is") { model.confirm = nil }.buttonStyle(OutlineButton())
                }
            } else if model.remote == nil {
                Sheet { Heading("Connecting to vault…") }
            } else {
                switch model.route {
                case .post: PostView()
                case .access(let id): AccessReview(id: id)
                case .pairing(let id): PairingReview(id: id)
                case .incoming(let id): IncomingReview(id: id)
                case .keys: KeyInventory()
                case .newKey: NewKey()
                case .roster: Roster()
                case .scan: ScanView()
                case .scanned(let code): ScannedReview(code: code)
                case .macApproval(let code): MacApprovalReview(code: code)
                case .invite(let command): InviteView(command: command)
                case .journal: Journal()
                case .settings: SettingsView()
                }
            }
        }
    }
}

struct ReviewEnded: View {
    var body: some View {
        Sheet(back: ("Back to post", .post)) {
            Heading("Review ended")
            Text("The hub’s record changed. Return to the post for the current queue.")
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
                Heading(restoring ? "Recover your post" : "Set up your post")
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
                Button("Email me a code") {
                    let (hub, email) = (hub, email.trimmingCharacters(in: .whitespaces))
                    model.act(done: "Check your inbox for the code.") { _ in
                        let dev = try await Phone.sendCode(hub: hub, email: email)
                        await MainActor.run { codeSent = true; if let dev { emailCode = dev } }
                    }
                }.buttonStyle(SolidButton()).disabled(model.busy || !email.contains("@"))
            } else {
                Button(restoring ? "Recover on this phone" : "Create this vault") {
                    model.route = .post
                    model.setUp(hub: hub, name: name, recoveryCode: restoring ? code : nil,
                                account: needsAccount ? (email.trimmingCharacters(in: .whitespaces), emailCode.trimmingCharacters(in: .whitespaces)) : nil)
                }.buttonStyle(SolidButton()).disabled(model.busy).accessibilityIdentifier("setup-submit")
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

// MARK: - the post

struct Waiting {
    let route: Route, kind: String, name: String, created: Int
}

extension AppModel {
    /// Everything that needs a decision, oldest first.
    var queue: [Waiting] {
        // A use of a key that is itself still waiting is decided together with the key.
        let together = Set(list("deposits").compactMap { Phone.pendingUse(of: $0, in: list("requests"))?.rowId })
        let items = list("requests").filter { !together.contains($0.rowId) }.map { Waiting(route: .access($0.rowId), kind: "Key access", name: $0.s("secret_id"), created: $0.i("created")) }
            + pendingDevices.map { Waiting(route: .pairing($0.rowId), kind: "Computer pairing", name: $0.s("name"), created: $0.i("created")) }
            + list("deposits").map { Waiting(route: .incoming($0.rowId), kind: "Incoming key", name: $0.s("name"), created: $0.i("created")) }
        return items.sorted { $0.created < $1.created }
    }
    func ask(_ heading: String, _ detail: String, _ label: String, done: String, from: Route, _ work: @escaping @Sendable (Phone?) async throws -> Void) {
        message = ""
        confirm = Confirm(from: from, heading: heading, detail: detail, label: label, done: done, work: work)
    }
}

struct PostView: View {
    @EnvironmentObject var model: AppModel
    @ScaledMetric(relativeTo: .largeTitle) private var countSize: CGFloat = 60

    var body: some View {
        let waiting = model.queue
        let leases = liveLeases(model.events, now: Int(model.now.timeIntervalSince1970))
        Sheet {
            Plate(legend: "Decision queue", waiting: !waiting.isEmpty) {
                let count = Text(String(format: "%02d", waiting.count))
                    .font(.system(size: countSize, weight: .medium, design: .monospaced))
                    .kerning(-3).accessibilityIdentifier("waiting-count")
                let label = Text("waiting").font(.title.bold()).kerning(-0.8)
                VStack(alignment: .leading, spacing: 4) {
                    ViewThatFits(in: .horizontal) {
                        HStack(alignment: .firstTextBaseline, spacing: 12) { count; label }
                        VStack(alignment: .leading, spacing: 4) { count; label }
                    }
                    Text(waiting.first.map { "\($0.kind) · \($0.name)" } ?? "No decisions pending.")
                        .font(.subheadline).foregroundStyle(Palette.panelDim)
                }
                Gate(open: !leases.isEmpty, waiting: !waiting.isEmpty, caption: "\(leases.count) lease\(leases.count == 1 ? "" : "s")")
                if let next = waiting.first {
                    Button("Review next item") { model.message = ""; model.route = next.route }
                        .buttonStyle(SolidButton(fill: Palette.waiting, ink: Palette.panel))
                        .accessibilityIdentifier("review-next").padding(.top, 8)
                }
            }
            VStack(alignment: .leading, spacing: 8) {
                SectionHead(title: "Open leases") {
                    if !leases.isEmpty {
                        Button("End all leases") {
                            model.ask("End every lease?", "Every computer loses its current access to every key.", "End every lease", done: "All leases revoked.", from: .post) { try await $0?.revoke(["all": true]) }
                        }.buttonStyle(LinkButton(color: Palette.danger))
                    }
                }
                if leases.isEmpty {
                    EmptyRow(text: "All leases are closed.")
                } else {
                    ForEach(leases) { LeaseEntry(lease: $0) }
                }
            }
            .padding(.horizontal, leases.isEmpty ? 0 : 16)
            .padding(.top, leases.isEmpty ? 0 : 8)
            .background {
                if !leases.isEmpty { Color.clear.surface() }
            }

            VStack(alignment: .leading, spacing: 0) {
                SectionHead(title: "Post controls") { EmptyView() }.padding(.bottom, 4)
                ForEach([("Key inventory", Route.keys, "key"), ("Device roster", .roster, "laptopcomputer"),
                         ("Event journal", .journal, "clock.arrow.circlepath"), ("Phone settings", .settings, "gearshape")],
                        id: \.0) { label, route, icon in
                    Rule()
                    Button { model.message = ""; model.route = route } label: {
                        HStack(spacing: 14) {
                            Image(systemName: icon).font(.title3).frame(minWidth: 24)
                                .foregroundStyle(Palette.action).accessibilityHidden(true)
                            Text(label).fontWeight(.semibold).multilineTextAlignment(.leading)
                            Spacer(minLength: 0)
                            Text("↗").font(.body.weight(.medium)).foregroundStyle(Palette.muted)
                        }
                        .padding(.vertical, 10).frame(minHeight: 56).contentShape(Rectangle())
                    }.buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 16).padding(.top, 8).surface()
        }
    }
}

struct LeaseEntry: View {
    @EnvironmentObject var model: AppModel
    let lease: LiveLease
    var body: some View {
        let left = max(0, lease.expiresAt - Int(model.now.timeIntervalSince1970))
        let computer = model.phone?.computerName(lease.computer) ?? ""
        VStack(alignment: .leading, spacing: 8) {
            Rule().padding(.bottom, 6)
            let name = Text(lease.secret).font(.system(.headline, design: .monospaced))
            let timer = Text(String(format: "%d:%02d", left / 60, left % 60))
                .font(.system(.title, design: .monospaced, weight: .medium)).kerning(-1.3).foregroundStyle(Palette.accent)
                .accessibilityLabel("Time remaining \(left / 60) minutes \(left % 60) seconds")
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .firstTextBaseline) { name; Spacer(); timer }
                VStack(alignment: .leading, spacing: 4) { name; timer }
            }
            GeometryReader { geo in
                let fraction = min(1, Double(left) / Double(max(1, lease.expiresAt - lease.issuedAt)))
                Capsule().fill(Palette.line)
                    .overlay(alignment: .leading) { Capsule().fill(Palette.accent).frame(width: geo.size.width * fraction) }
            }
            .frame(height: 7).padding(.top, 4).padding(.bottom, 8).accessibilityHidden(true)
            Text("\(computer)\(lease.session.isEmpty ? "" : " · " + oneLine(lease.session, 60))").font(.system(.subheadline, design: .monospaced)).foregroundStyle(Palette.muted)
            Text("\(modeLabels[lease.mode] ?? lease.mode)\(lease.target.isEmpty ? "" : " · " + oneLine(lease.target, 80))").font(.subheadline).foregroundStyle(Palette.muted)
            Text("\(lease.uses) use\(lease.uses == 1 ? "" : "s")\(lease.maxUses.map { " of \($0)" } ?? "")\(lease.last.isEmpty ? "" : " · " + oneLine(lease.last, 60))").font(.subheadline).foregroundStyle(Palette.muted)
            Button("End lease") {
                let id = lease.id
                model.ask("End this lease?", "Close access to \(lease.secret) for \(computer).", "End this lease", done: "Lease revoked.", from: .post) { try await $0?.revoke(["lease_id": id]) }
            }.buttonStyle(LinkButton(color: Palette.danger))
        }.padding(.bottom, 8)
    }
}

// MARK: - decisions

struct AccessReview: View {
    @EnvironmentObject var model: AppModel
    let id: String
    @State private var pick: Int? = nil  // nil until chosen; 0 means one use

    var body: some View {
        if let request = model.list("requests").first(where: { $0.rowId == id }) { page(request) } else { ReviewEnded() }
    }

    private func page(_ request: JSON) -> some View {
        let secret = model.list("secrets").first { $0.rowId == request.s("secret_id") }
        let meta = secret.flatMap { (try? JSONSerialization.jsonObject(with: Data($0.s("meta").utf8))) as? JSON }
        let maxSecs = meta?.i("max_lease_secs") ?? 0
        let device = model.list("devices").first { $0.rowId == request.s("computer") }
        let match = device.map { $0.s("status") == "active" && model.phone?.state.computers[$0.rowId] != nil && model.phone?.keyChanged($0) == false } ?? false
        let refusal = !match ? "The computer’s current keys could not be matched to a paired computer." : model.phone?.refusal(request, meta: meta)
        let chosen = pick ?? GrantDuration.asked(request, maxSecs)
        return Sheet(back: ("Back to post", .post)) {
            VStack(alignment: .leading, spacing: 8) {
                Legend("Access request")
                Heading(request.s("secret_id"), monospaced: true)
            }
            Receipt(label: match ? "Paired keys match" : "Computer unverified", color: match ? Palette.action : Palette.danger,
                    icon: match ? "checkmark.shield" : "exclamationmark.shield") {
                Text(model.phone?.computerName(request.s("computer")) ?? "").fontWeight(.semibold)
                Text("Session · \(oneLine(request.s("session")).isEmpty ? "unspecified" : oneLine(request.s("session")))")
                    .font(.system(.subheadline, design: .monospaced)).foregroundStyle(Palette.muted)
            }
            RequestedUse(request: request, meta: meta)
            if let refusal {
                Notice(text: refusal)
            } else {
                GrantDuration(maxSecs: maxSecs, chosen: chosen) { pick = $0 }
                Button(chosen == 0 ? "Grant one use" : "Grant \(duration(chosen))") {
                    let request = SendableJSON(request)
                    model.act(done: "Access granted.", then: .post) { _ = try await $0?.decide(request.value, chosen == 0 ? .once : .seconds(chosen)) }
                }.buttonStyle(SolidButton()).disabled(model.busy).accessibilityIdentifier("grant")
            }
            Button("Refuse access") {
                let request = SendableJSON(request)
                model.act(done: "Access refused.", then: .post) { _ = try await $0?.decide(request.value, .deny) }
            }.buttonStyle(LinkButton(color: Palette.danger, wide: true, outlined: true)).disabled(model.busy).padding(.top, -4)
        }
    }
}

/// What a request asks for: the use, its target and the agent's own words.
struct RequestedUse: View {
    let request: JSON
    let meta: JSON?
    var body: some View {
        let mode = request.s("mode")
        VStack(alignment: .leading, spacing: 8) {
            Legend(modeLabels[mode] ?? mode)
            Text(oneLine(request.s("target"))).font(mono)
        }
        if let label = itemLabel(meta) { Note(label) }
        if mode == "ssh" { Note("The command above decides where it signs in. Check the destination yourself.") }
        if !["run", "ssh"].contains(mode), (meta?["hosts"] as? [String])?.isEmpty == true {
            Text("This key has no host limit. Check the destination yourself.").font(.footnote).foregroundStyle(Palette.danger)
        }
        Note("Requested duration · \(request["once"] as? Bool == true ? "one use" : duration(request.i("secs")))")
        // What the agent wrote is a claim, not a fact the phone checked.
        VStack(alignment: .leading, spacing: 8) {
            Legend("Agent’s words", color: Palette.muted)
            Text(request.s("reason").isEmpty ? "(No reason supplied)" : oneLine(request.s("reason"), 600)).accessibilityIdentifier("agent-reason")
        }
        .lineSpacing(3).padding(.vertical, 14).padding(.horizontal, 16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Palette.muted.opacity(0.09))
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
        VStack(alignment: .leading, spacing: 8) {
            Text("Grant duration").font(.subheadline.weight(.semibold))
            Choices(options: Self.options(maxSecs), selected: chosen, pick: pick)
        }
        Note("Key limit · \(duration(maxSecs))" + (chosen == 0 ? ". One use expires after \(duration(min(300, maxSecs)))." : ""))
    }
}

struct PairingReview: View {
    @EnvironmentObject var model: AppModel
    let id: String
    @State private var matched = false
    var body: some View {
        if let device = model.pendingDevices.first(where: { $0.rowId == id }) {
            Sheet(back: ("Back to post", .post)) {
                Legend("Pairing request")
                Heading("Compare fingerprints")
                Receipt(label: "Name supplied by computer", icon: "laptopcomputer") { Text(device.s("name")).fontWeight(.semibold) }
                Text("Read the fingerprint on the computer that ran the join command. Every group must match before you pair it.")
                Text(fingerprint(signPub: device.s("sign_pub"), encPub: device.s("enc_pub")))
                    .codeBlock().accessibilityIdentifier("fingerprint")
                Check(label: "I compared every group", on: $matched)
                Button("Pair this computer") {
                    let device = SendableJSON(device)
                    model.act(done: "Computer paired.", then: .post) { try await $0?.approveDevice(device.value) }
                }.buttonStyle(SolidButton()).disabled(model.busy || !matched).accessibilityIdentifier("pair")
                Note("Refusing this computer also revokes all open leases.")
                Button("Refuse pairing") {
                    let id = device.rowId
                    model.act(done: "Pairing refused.", then: .post) { try await $0?.removeDevice(id) }
                }.buttonStyle(LinkButton(color: Palette.danger, wide: true, outlined: true)).disabled(model.busy).padding(.top, -4)
            }
        } else { ReviewEnded() }
    }
}

struct IncomingReview: View {
    @EnvironmentObject var model: AppModel
    let id: String
    @State private var hosts = ""
    @State private var header = "Authorization: Bearer {}"
    @State private var maxSecs = 3600
    @State private var allowRun = false
    /// Set when the computer sent an SSH key or a file.
    @State private var item: Policy?
    @State private var hint: String?
    @State private var problem: String?
    /// The use shown on this screen. One that arrives later joins only by a tap, so nothing changes under a finger.
    @State private var useId: String?
    @State private var pick: Int?
    /// Unlocked once when the key is opened, then used to store it and to allow its use.
    @State private var key: EncKey?
    @Environment(\.scenePhase) private var phase

    private var policy: Policy { item ?? Policy(hosts: PolicyFields.hostList(hosts), allowRun: allowRun, header: header, maxSecs: maxSecs) }

    /// The policy on screen, in the shape the request is checked against.
    private var draft: JSON {
        if let item { return ["type": item.type ?? "", "fields": item.fields, "modes": [item.type == "ssh" ? "ssh" : "run"], "hosts": [String]()] }
        return ["modes": ["http"] + (allowRun ? ["run"] : []), "hosts": PolicyFields.hostList(hosts).map { $0.trimmingCharacters(in: .whitespaces).lowercased() }.filter { !$0.isEmpty }]
    }

    var body: some View {
        if let deposit = model.list("deposits").first(where: { $0.rowId == id }) {
            let exists = model.list("secrets").contains { $0.rowId == deposit.s("name") }
            let waiting = Phone.pendingUse(of: deposit, in: model.list("requests"))
            let use = waiting?.rowId == useId ? waiting : nil
            Sheet(back: ("Back to post", .post)) {
                Legend("Incoming key")
                Heading(deposit.s("name"), monospaced: true)
                Text("Submitted by \(model.phone?.computerName(deposit.s("computer")) ?? ""). Compare this hint with the original value.")
                Receipt(label: "Opened on this phone", color: problem != nil ? Palette.danger : hint == nil ? Palette.muted : Palette.action,
                        icon: hint == nil ? "lock" : "lock.open") {
                    Text(hint ?? problem ?? "Sealed").font(.system(.body, design: .monospaced).weight(.semibold)).accessibilityIdentifier("value-hint")
                }
                if let waiting, use == nil {
                    Button("A use of this key is waiting. Review it here") { useId = waiting.rowId }.buttonStyle(OutlineButton()).accessibilityIdentifier("add-use")
                }
                if let use {
                    Text("First use").sectionTitle()
                    Note("The same computer wants to use this key now.")
                    RequestedUse(request: use, meta: hint == nil ? deposit["suggested"] as? JSON : draft)
                }
                if hint == nil && problem == nil {
                    // Opening it uses the vault's device key, so the phone asks for its unlock.
                    Button("Open on this phone") { open(deposit) }.buttonStyle(SolidButton())
                } else if hint != nil {
                    Text("Storage policy").sectionTitle()
                    Note("Review the computer’s suggested settings before saving.")
                    if let item {
                        Text(itemLabel(["type": item.type ?? "", "fields": item.fields]) ?? "Unsupported item").font(mono)
                        Note(item.type == "ssh" ? "The computer signs in with this key for one approved command. The key never reaches the agent." : "The whole file is passed to the approved command.")
                    } else {
                        PolicyFields(hosts: $hosts, header: $header, maxSecs: $maxSecs, allowRun: $allowRun)
                    }
                    if exists { Text("Saving replaces the existing key with this name.").foregroundStyle(Palette.danger) }
                    let solid = exists ? SolidButton(fill: Palette.danger, ink: Palette.ground) : SolidButton()
                    if let use {
                        let limit = policy.maxSecs, chosen = pick ?? GrantDuration.asked(use, limit)
                        if let refusal = model.phone?.refusal(use, meta: draft) {
                            Notice(text: refusal)
                        } else {
                            GrantDuration(maxSecs: limit, chosen: chosen) { pick = $0 }
                            Button("\(exists ? "Replace" : "Save") key and allow \(chosen == 0 ? "one use" : duration(chosen))") {
                                store(deposit, granting: use, chosen == 0 ? .once : .seconds(chosen))
                            }.buttonStyle(solid).disabled(model.busy).accessibilityIdentifier("accept-and-grant")
                        }
                        Button(exists ? "Replace stored key only" : "Save key only") { store(deposit) }
                            .buttonStyle(OutlineButton()).disabled(model.busy).accessibilityIdentifier("accept-key")
                    } else {
                        Button(exists ? "Replace stored key" : "Accept and save key") { store(deposit) }
                            .buttonStyle(solid).disabled(model.busy).accessibilityIdentifier("accept-key")
                    }
                }
                Button("Discard incoming key") {
                    // Without the key its use cannot go on. A stored key with this name can still answer it.
                    let (deposit, request) = (SendableJSON(deposit), exists ? nil : waiting.map(SendableJSON.init))
                    model.act(done: "Incoming key discarded.", then: .post) { try await $0?.rejectDeposit(deposit.value, refusing: request?.value) }
                }.buttonStyle(LinkButton(color: Palette.danger, wide: true, outlined: true)).disabled(model.busy).padding(.top, -4)
            }
            .onAppear { useId = waiting?.rowId }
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
        model.act(done: use == nil ? "Incoming key saved." : "Key saved and access granted.", then: .post) {
            try await $0?.storeDeposit(deposit.value, policy: policy, granting: use.map { ($0.value, choice) }, using: key)
        }
    }

    private func open(_ deposit: JSON) {
        let suggested = deposit["suggested"] as? JSON ?? [:]
        hosts = (suggested["hosts"] as? [String] ?? []).joined(separator: ", ")
        allowRun = (suggested["modes"] as? [String] ?? []).contains("run")
        if let h = suggested["header"] as? String { header = h }
        if let m = (suggested["max_lease_secs"] as? NSNumber)?.intValue, [900, 3600, 28800].contains(m) { maxSecs = m }
        let type = suggested["type"] as? String
        if let type { item = Policy(type: type, fields: suggested["fields"] as? [String: String] ?? [:]) }
        let session = model.phone?.encKey.session()
        key = session
        let (deposit, phone) = (SendableJSON(deposit), model.phone)
        Task.detached {
            let value = try? phone?.openDeposit(deposit.value, using: session)
            let text = value.flatMap { value in type.map { try? itemHint($0, value) } ?? valueHint(value) }
            await MainActor.run {
                if let text { hint = text } else { problem = value == nil ? "This was not sealed for this phone." : "This does not read as the kind of item the computer named." }
            }
        }
    }
}

// MARK: - post controls

struct KeyInventory: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Sheet(back: ("Back to post", .post)) {
            Heading("Key inventory")
            let secrets = model.list("secrets")
            if secrets.isEmpty { EmptyRow(text: "The vault has no keys. Save one here or send one from a paired computer.") }
            ForEach(secrets, id: \.rowId) { secret in
                let meta = ((try? JSONSerialization.jsonObject(with: Data(secret.s("meta").utf8))) as? JSON) ?? [:]
                let parts = meta["type"] != nil ? [itemLabel(meta) ?? "Unsupported item", "Limit " + duration(max(1, meta.i("max_lease_secs")))] : [(meta["modes"] as? [String] ?? []).joined(separator: " / "), (meta["hosts"] as? [String]).map { $0.isEmpty ? "any host" : $0.joined(separator: ", ") } ?? "", "Limit " + duration(max(1, meta.i("max_lease_secs")))]
                Entry {
                    HStack(spacing: 10) {
                        Image(systemName: "key").foregroundStyle(Palette.action).accessibilityHidden(true)
                        Text(secret.rowId).font(.system(.headline, design: .monospaced))
                    }
                    Text(parts.filter { !$0.isEmpty }.joined(separator: " · ")).font(.system(.footnote, design: .monospaced)).foregroundStyle(Palette.muted)
                    Button("Delete key") {
                        let id = secret.rowId
                        model.ask("Delete this key?", "\(id) will be erased. Its open leases will be revoked.", "Permanently delete key", done: "Key erased.", from: .keys) { try await $0?.deleteSecret(id) }
                    }.buttonStyle(LinkButton(color: Palette.danger))
                }
            }
            Button("Enter a new key") { model.message = ""; model.route = .newKey }.buttonStyle(SolidButton())
        }
    }
}

struct NewKey: View {
    @EnvironmentObject var model: AppModel
    @State private var name = ""
    @State private var value = ""
    @State private var hosts = ""
    @State private var header = "Authorization: Bearer {}"
    @State private var maxSecs = 3600
    @State private var allowRun = false

    var body: some View {
        Sheet(back: ("Back to inventory", .keys)) {
            Heading("New vault key")
            Field(label: "Key identifier") { input("stripe.prod", text: $name).font(mono).textInputAutocapitalization(.never).autocorrectionDisabled() }
            Field(label: "Secret value") { SecureField("", text: $value) }
            PolicyFields(hosts: $hosts, header: $header, maxSecs: $maxSecs, allowRun: $allowRun)
            Button("Save new key") {
                let (n, v, policy) = (name.trimmingCharacters(in: .whitespaces), Data(value.utf8), Policy(hosts: PolicyFields.hostList(hosts), allowRun: allowRun, header: header, maxSecs: maxSecs))
                let save: @Sendable (Phone?) async throws -> Void = { phone in
                    guard !v.isEmpty else { throw KitError.message("Enter the value to save.") }
                    try await phone?.addSecret(name: n, policy: policy, value: v)
                }
                if model.list("secrets").contains(where: { $0.rowId == n }) {
                    model.ask("Replace this key?", "Saving will overwrite the value and policy for \(n).", "Replace stored key", done: "Key replaced.", from: .keys, save)
                } else {
                    model.act(done: "New key saved.", then: .keys, save)
                }
            }.buttonStyle(SolidButton()).disabled(model.busy || name.trimmingCharacters(in: .whitespaces).isEmpty)
        }
    }
}

struct Roster: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Sheet(back: ("Back to post", .post)) {
            Heading("Device roster")
            ForEach(model.list("devices"), id: \.rowId) { device in
                let (phone, pending) = (device.s("kind") == "phone", device.s("status") == "pending")
                let changed = !phone && !pending && model.phone?.keyChanged(device) == true
                Entry {
                    Legend(phone ? "Vault phone" : pending ? "Waiting for comparison" : changed ? "Key mismatch · unverified" : device["admitted"] as? Bool == false ? "Paired · waiting for the hub’s host" : "Paired keys match", color: changed ? Palette.danger : pending ? Palette.muted : Palette.action,
                           icon: phone ? "iphone" : changed ? "exclamationmark.shield" : pending ? "clock" : "laptopcomputer")
                    Text(device.s("name")).font(.headline)
                    Text(device.rowId).font(.system(.caption, design: .monospaced)).foregroundStyle(Palette.muted)
                    if pending {
                        Button("Compare fingerprint") { model.message = ""; model.route = .pairing(device.rowId) }.buttonStyle(LinkButton())
                    } else if !phone {
                        if device["mac_approval"] as? Bool == true {
                            Text("Mac approval enabled").font(.subheadline.bold())
                            Button("Turn off Mac approval") {
                                let id = device.rowId
                                model.ask("Turn off Mac approval?", "New requests will need this phone. The Mac stays paired.", "Turn off", done: "Mac approval turned off.", from: .roster) {
                                    try await $0?.disableMacApproval(id)
                                }
                            }.buttonStyle(LinkButton(color: Palette.danger))
                        }
                        Button("Remove computer") {
                            let (id, name) = (device.rowId, device.s("name"))
                            model.ask("Remove this computer?", "\(name) must pair again. Removing it also revokes every open lease.", "Remove and revoke leases", done: "Computer removed.", from: .roster) { try await $0?.removeDevice(id) }
                        }.buttonStyle(LinkButton(color: Palette.danger))
                    }
                }
            }
            Button("Scan a computer’s code") { model.message = ""; model.route = .scan }.buttonStyle(SolidButton()).accessibilityIdentifier("scan-computer")
            Button("Use a typed invite instead") {
                if let invite = model.phone?.invite() { model.message = ""; model.route = .invite("secret-agent join " + invite) }
            }.buttonStyle(OutlineButton())
        }
    }
}

// MARK: - pairing by scanning the code a computer shows

struct ScanView: View {
    @EnvironmentObject var model: AppModel
    @State private var pasted = ""
    @State private var cameraProblem: String?

    private func read(_ text: String) {
        do {
            if text.hasPrefix("sa-mac1."), let code = try model.phone?.readMacCode(text) {
                model.message = ""
                model.route = .macApproval(code)
                return
            }
            guard let code = try model.phone?.readPairCode(text) else { return }
            model.message = ""
            model.route = .scanned(code)
        } catch {
            model.message = error.localizedDescription
            model.messageOK = false
        }
    }

    var body: some View {
        Sheet(back: ("Back to roster", .roster)) {
            Legend("Pair a computer")
            Heading("Scan its code")
            Text("On the computer, run “secret-agent pair” or open the desktop app. Point this phone at the code it shows.")
            if let cameraProblem {
                Notice(text: cameraProblem)
            } else {
                CodeCamera(found: { text in if text.hasPrefix("sa2.") || text.hasPrefix("sa-mac1.") { read(text) } }, problem: { cameraProblem = $0 })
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
        Sheet(back: ("Back to roster", .roster)) {
            Heading("Let this Mac approve requests?")
            Text(model.phone?.computerName(code.computer) ?? "").font(.title3.bold())
            Text("This gives the Mac access to the vault key after local authentication. It can approve its own requests without this phone. Only continue if you opened the code in Secret Agent on a Mac you trust.")
            Receipt(label: "Match this fingerprint on the Mac", icon: "touchid") {
                Text(code.fingerprint).font(.system(.headline, design: .monospaced))
            }
            Toggle("I checked every group on my Mac", isOn: $matched)
            Button("Allow Mac approval") {
                model.act(done: "Mac approval enabled.", then: .roster) { try await $0?.enableMacApproval(code) }
            }.buttonStyle(SolidButton()).disabled(model.busy || !matched)
            Button("Cancel") { model.route = .roster }.buttonStyle(OutlineButton())
        }
    }
}

struct ScannedReview: View {
    @EnvironmentObject var model: AppModel
    let code: PairCode
    var body: some View {
        Sheet(back: ("Back to roster", .roster)) {
            Legend("Read from its screen")
            Heading("Pair this computer?")
            Receipt(label: "Name supplied by computer", icon: "laptopcomputer") { Text(code.name).fontWeight(.semibold).accessibilityIdentifier("scanned-name") }
            Text("The code carried this computer’s keys, so there is no fingerprint to compare. Pair it only if you just scanned the screen of a computer you control.")
            Receipt(label: "Key fingerprint", icon: "checkmark.seal") { Text(code.fingerprint).font(.system(.body, design: .monospaced).weight(.semibold)) }
            Button("Pair this computer") {
                let code = code
                model.act(done: "Computer paired.", then: .roster) { try await $0?.pairScanned(code) }
            }.buttonStyle(SolidButton()).disabled(model.busy).accessibilityIdentifier("pair-scanned")
            Button("Scan a different code") { model.message = ""; model.route = .scan }.buttonStyle(OutlineButton())
        }
    }
}

struct InviteView: View {
    @EnvironmentObject var model: AppModel
    let command: String
    var body: some View {
        Sheet(back: ("Back to roster", .roster)) {
            Legend("Pair a computer")
            Heading("Run the invite")
            Text("Run this command on the computer you want to pair. Return to the post to compare fingerprints.")
            Text(command).font(.system(.footnote, design: .monospaced)).lineSpacing(4)
                .textSelection(.enabled).foregroundStyle(Palette.signal).padding(16)
                .surface(radius: 12, fill: Palette.terminal, border: Palette.metal).accessibilityIdentifier("invite")
            Button("Copy join command") { UIPasteboard.general.string = command; model.message = "Join command copied."; model.messageOK = true }.buttonStyle(SolidButton())
            Button("Return to post") { model.message = ""; model.route = .post }.buttonStyle(OutlineButton())
        }
    }
}

struct SettingsView: View {
    @EnvironmentObject var model: AppModel
    @ObservedObject private var alerts = Alerts.shared
    var body: some View {
        Sheet(back: ("Back to post", .post)) {
            Heading("Phone settings")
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
                    case .on: Text("On. An alert says only that something is waiting. Names and commands stay in the app.")
                    case .off: Text("Off. Keep the app open to see requests arrive.")
                    case .blocked: Text("Allow notifications for Secret Agent in this phone’s settings to receive requests.")
                    }
                    if alerts.state == .blocked {
                        Button("Open phone settings") {
                            if let url = URL(string: UIApplication.openNotificationSettingsURLString) { UIApplication.shared.open(url) }
                        }.buttonStyle(LinkButton()).accessibilityIdentifier("open-phone-settings")
                    } else {
                        let on = alerts.state == .on
                        Button(on ? "Disable request alerts" : "Enable request alerts") {
                            model.act(done: on ? "Request alerts are off." : "Request alerts are on.") { phone in
                                guard let phone else { return }
                                if on { try await Alerts.shared.disable(phone) } else { try await Alerts.shared.enable(phone) }
                            }
                        }.buttonStyle(LinkButton()).disabled(model.busy).accessibilityIdentifier("toggle-push")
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
    @ScaledMetric(relativeTo: .caption) private var dateWidth: CGFloat = 84
    private static let names = ["request_created": "Access requested", "request_approved": "Access granted", "request_denied": "Access refused",
        "request_cancelled": "Request closed", "lease_used": "Lease used", "lease_ended": "Lease closed", "lease_revoked": "Lease revoked",
        "secret_saved": "Key saved", "secret_deleted": "Key erased", "deposit_created": "Incoming key received", "device_pending": "Pairing requested",
        "mac_approval_changed": "Mac approval changed", "device_approved": "Computer paired", "device_admitted": "Computer admitted by hub host", "device_removed": "Computer removed", "vault_created": "Vault registered", "vault_recovered": "Vault recovered"]
    private static let day: DateFormatter = { let f = DateFormatter(); f.setLocalizedDateFormatFromTemplate("MMMd"); return f }()
    private static let hour: DateFormatter = { let f = DateFormatter(); f.timeStyle = .short; return f }()

    var body: some View {
        Sheet(back: ("Back to post", .post)) {
            Heading("Event journal")
            let recent = Array(model.events.suffix(120).reversed())
            if recent.isEmpty { EmptyRow(text: "The hub has recorded no events.") }
            ForEach(Array(recent.enumerated()), id: \.offset) { _, e in
                let date = Date(timeIntervalSince1970: TimeInterval(e.i("at")))
                let subject = e["all"] as? Bool == true ? "All leases" : [e.s("secret_id"), e.s("name"), e.s("lease_id")].first { !$0.isEmpty } ?? ""
                let layout = typeSize.isAccessibilitySize
                    ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8))
                    : AnyLayout(HStackLayout(alignment: .top, spacing: 12))
                layout {
                    Text("\(Self.day.string(from: date))\n\(Self.hour.string(from: date))").font(.system(.caption, design: .monospaced)).foregroundStyle(Palette.muted).frame(width: typeSize.isAccessibilitySize ? nil : dateWidth, alignment: .leading)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(Self.names[e.s("type")] ?? e.s("type")).fontWeight(.semibold).foregroundStyle(e.s("type") == "request_denied" ? Palette.danger : Palette.ink)
                        Text([subject, e.s("mode"), oneLine(e.s("target"), 60), oneLine(e.s("detail"), 80)].filter { !$0.isEmpty }.joined(separator: " · ")).font(.system(.footnote, design: .monospaced)).foregroundStyle(Palette.muted)
                    }
                }
                .padding(.top, 16).frame(maxWidth: .infinity, alignment: .leading)
                .overlay(alignment: .top) { Rule() }
            }
        }
    }
}
