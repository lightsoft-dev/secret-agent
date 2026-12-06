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

private let modeLabels = ["http": "Send an HTTP header", "ssh": "Connect over SSH", "fill": "Fill a password", "run": "Pass the value to a command"]

/// JSON values cross to the background task that talks to the hub.
struct SendableJSON: @unchecked Sendable {
    let value: JSON
    init(_ value: JSON) { self.value = value }
}

// MARK: - parts

private let mono = Font.system(.body, design: .monospaced)

/// A small uppercase caption in the monospace face.
struct Legend: View {
    let text: String
    var color: Color = Palette.muted
    init(_ text: String, color: Color = Palette.muted) { self.text = text; self.color = color }
    var body: some View {
        Text(text.uppercased()).font(.system(size: 11, weight: .semibold, design: .monospaced)).kerning(1).foregroundStyle(color)
    }
}

struct Heading: View {
    let text: String
    var monospaced = false
    init(_ text: String, monospaced: Bool = false) { self.text = text; self.monospaced = monospaced }
    var body: some View {
        Text(text).font(.system(size: monospaced ? 28 : 36, weight: .semibold, design: monospaced ? .monospaced : .default))
            .kerning(monospaced ? 0 : -1.4).lineSpacing(-4).frame(maxWidth: .infinity, alignment: .leading).fixedSize(horizontal: false, vertical: true)
    }
}

struct Note: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View { Text(text).font(.footnote).foregroundStyle(Palette.muted).fixedSize(horizontal: false, vertical: true) }
}

struct SolidButton: ButtonStyle {
    var fill = Palette.action, ink = Palette.actionInk
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.body.weight(.semibold)).frame(maxWidth: .infinity, minHeight: 48)
            .background(fill).foregroundStyle(ink).clipShape(RoundedRectangle(cornerRadius: 3))
            .opacity(!enabled ? 0.5 : configuration.isPressed ? 0.75 : 1)
    }
}

struct OutlineButton: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.body.weight(.semibold)).frame(maxWidth: .infinity, minHeight: 46).foregroundStyle(Palette.ink)
            .overlay(RoundedRectangle(cornerRadius: 3).stroke(Palette.line)).opacity(configuration.isPressed ? 0.6 : 1)
    }
}

/// A text-only control: blue for routine routes, red for anything that takes access away.
struct LinkButton: ButtonStyle {
    var color = Palette.action
    var wide = false
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.body.weight(.semibold)).foregroundStyle(color)
            .frame(maxWidth: wide ? .infinity : nil, minHeight: 44).contentShape(Rectangle())
            .opacity(!enabled ? 0.5 : configuration.isPressed ? 0.6 : 1)
    }
}

/// A fact between two rules.
struct Receipt<Content: View>: View {
    let label: String
    var color: Color = Palette.muted
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            Legend(label, color: color)
            content
        }
        .padding(.vertical, 14).frame(maxWidth: .infinity, alignment: .leading)
        .overlay(alignment: .top) { Rectangle().fill(Palette.line).frame(height: 1) }
        .overlay(alignment: .bottom) { Rectangle().fill(Palette.line).frame(height: 1) }
    }
}

/// Text set apart with a bar on its leading edge: codes, commands, fingerprints.
struct Marked<Content: View>: View {
    var fill: Color = Palette.field
    @ViewBuilder var content: Content
    var body: some View {
        content.padding(14).frame(maxWidth: .infinity, alignment: .leading).background(fill)
            .overlay(alignment: .leading) { Rectangle().fill(Palette.accent).frame(width: 3) }
    }
}

/// One entry in a ruled list.
struct Entry<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 5) { content }
            .padding(.vertical, 14).frame(maxWidth: .infinity, alignment: .leading)
            .overlay(alignment: .bottom) { Rectangle().fill(Palette.line).frame(height: 1) }
    }
}

struct SectionHead<Trailing: View>: View {
    let title: String
    @ViewBuilder var trailing: Trailing
    var body: some View {
        HStack {
            Text(title).font(.system(size: 21, weight: .semibold)).kerning(-0.6)
            Spacer()
            trailing
        }
        .frame(minHeight: 44).overlay(alignment: .bottom) { Rectangle().fill(Palette.ink).frame(height: 1) }
    }
}

struct Field<Content: View>: View {
    let label: String
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(label).font(.subheadline.weight(.semibold))
            content.padding(.horizontal, 12).frame(minHeight: 48).background(Palette.field)
                .overlay(RoundedRectangle(cornerRadius: 2).stroke(Palette.line))
        }
    }
}

struct Check: View {
    let label: String
    @Binding var on: Bool
    var body: some View {
        Button { on.toggle() } label: {
            HStack(spacing: 10) {
                Image(systemName: on ? "checkmark.square.fill" : "square").font(.system(size: 22)).foregroundStyle(on ? Palette.action : Palette.muted)
                Text(label).foregroundStyle(Palette.ink)
                Spacer()
            }.frame(minHeight: 46).contentShape(Rectangle())
        }.buttonStyle(.plain).accessibilityAddTraits(on ? .isSelected : [])
    }
}

/// The gate drawing: a shutter in a frame, lifted while any lease is open. Its caption says the same in words.
struct Gate: View {
    let open: Bool, waiting: Bool
    let caption: String
    var body: some View {
        VStack(spacing: 8) {
            GeometryReader { geo in
                let (w, h) = (geo.size.width * 0.68, geo.size.height)
                ZStack(alignment: .top) {
                    VStack { Spacer(); Rectangle().fill(Palette.etch).frame(height: 2) }
                    ZStack(alignment: .top) {
                        Path { p in
                            p.move(to: CGPoint(x: 0, y: h)); p.addLine(to: .zero); p.addLine(to: CGPoint(x: w, y: 0)); p.addLine(to: CGPoint(x: w, y: h))
                        }.stroke(Palette.etch, lineWidth: 5)
                        HStack(spacing: 0) {
                            ForEach(0..<12, id: \.self) { _ in Rectangle().fill(Palette.panel).overlay(Rectangle().stroke(Palette.metal, lineWidth: 1)) }
                        }
                        .frame(width: w - 14, height: h * (open ? 0.35 : 0.92))
                        .overlay(alignment: .bottom) { Rectangle().fill(Palette.signal).frame(height: waiting ? 7 : 3) }
                        .padding(.top, 3)
                    }.frame(width: w, height: h)
                }.frame(maxWidth: .infinity)
            }.frame(height: 96).accessibilityHidden(true)
            HStack {
                Text(open ? "Access open" : "Access closed")
                Spacer()
                Text(caption)
            }.font(.system(size: 11, design: .monospaced)).textCase(.uppercase).kerning(0.6).foregroundStyle(Palette.panelInk)
        }
    }
}

/// The dark signal plate at the top of the post and of setup.
struct Plate<Content: View>: View {
    let legend: String
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Rectangle().fill(Palette.signal).frame(width: 8, height: 8)
                Legend(legend, color: Palette.signal)
            }
            content
        }
        .padding(22).frame(maxWidth: .infinity, alignment: .leading)
        .background(Palette.panel).foregroundStyle(Palette.panelInk).clipShape(RoundedRectangle(cornerRadius: 3))
    }
}

struct Mast: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        HStack(spacing: 10) {
            // The mark: a gate frame with three bars.
            HStack(spacing: 4) { ForEach(0..<3, id: \.self) { _ in Rectangle().fill(Palette.ink).frame(width: 3, height: 14) } }
                .frame(width: 26, height: 23, alignment: .top)
                .overlay { Path { p in p.move(to: CGPoint(x: 1.5, y: 23)); p.addLine(to: CGPoint(x: 1.5, y: 1.5)); p.addLine(to: CGPoint(x: 24.5, y: 1.5)); p.addLine(to: CGPoint(x: 24.5, y: 23)) }.stroke(Palette.ink, lineWidth: 3) }
                .accessibilityHidden(true)
            Text("secret-agent").font(.system(size: 18, weight: .bold)).kerning(-0.6)
            Spacer()
            Legend(model.phone?.state.name ?? "Unregistered")
        }
        .padding(.bottom, 10).overlay(alignment: .bottom) { Rectangle().fill(Palette.ink).frame(height: 1) }
    }
}

/// Every screen: the mast, any notice, then the content.
struct Sheet<Content: View>: View {
    @EnvironmentObject var model: AppModel
    var back: (label: String, to: Route)? = nil
    @ViewBuilder var content: Content
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Mast().padding(.bottom, 8)
                if !model.message.isEmpty {
                    Text(model.message).font(.callout).foregroundStyle(model.messageOK ? Palette.ink : Palette.danger)
                        .padding(.vertical, 10).padding(.horizontal, 14).frame(maxWidth: .infinity, alignment: .leading).background(Palette.field)
                        .overlay(alignment: .leading) { Rectangle().fill(model.messageOK ? Palette.action : Palette.danger).frame(width: 3) }
                        .accessibilityIdentifier("message")
                }
                if let back {
                    Button("← " + back.label) { model.message = ""; model.route = back.to }.buttonStyle(LinkButton())
                }
                content
            }.padding(.horizontal, 20).padding(.top, 12).padding(.bottom, 32)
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
                TextField("Any host", text: $hosts).font(mono).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
            }
            Field(label: "HTTP header template") {
                TextField("Authorization: Bearer {}", text: $header).font(mono).textInputAutocapitalization(.never).autocorrectionDisabled()
            }
            VStack(alignment: .leading, spacing: 5) {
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
    var body: some View {
        HStack(spacing: 6) {
            ForEach(options, id: \.self) { secs in
                Button(secs == 0 ? "One use" : duration(secs)) { pick(secs) }
                    .font(.body.weight(.semibold)).frame(maxWidth: .infinity, minHeight: 46)
                    .foregroundStyle(selected == secs ? Palette.action : Palette.ink)
                    .overlay(RoundedRectangle(cornerRadius: 3).stroke(selected == secs ? Palette.action : Palette.line, lineWidth: selected == secs ? 2 : 1))
                    .accessibilityAddTraits(selected == secs ? .isSelected : [])
            }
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
                    Legend("One-time record")
                    Heading("Keep this code")
                    Text("Write down every group in order. You’ll need them if this phone is lost.")
                    Marked { Text(code.replacingOccurrences(of: "-", with: " ")).font(.system(size: 19, weight: .semibold, design: .monospaced)).lineSpacing(9).accessibilityIdentifier("recovery") }
                    Note("Closing this screen hides the code for good.")
                    Button("I saved the code") { model.recovery = nil; model.route = .post }.buttonStyle(SolidButton())
                }
            } else if let confirm = model.confirm {
                Sheet {
                    Legend("Confirm change")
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

    private var needsAccount: Bool { accountRequired && !restoring }

    var body: some View {
        Sheet {
            Plate(legend: "Vault setup") {
                Heading(restoring ? "Recover your post" : "Set up your post")
                Text(restoring ? "This phone takes control of the vault. Each computer will need to pair again."
                               : "Keep keys on this phone. Decide which computers can use them, and for how long.").font(.subheadline)
                Gate(open: false, waiting: false, caption: "Unregistered").padding(.top, 10)
            }
            if !KeyStore.hardware { Note("This device has no hardware key store (Simulator): the keys are software keys.") }
            Text(restoring ? "Recovery details" : "Phone registration").font(.system(size: 21, weight: .semibold)).kerning(-0.6).padding(.top, 8)
            Field(label: "Phone name") { TextField("My phone", text: $name) }
            if advanced {
                Field(label: "Hub URL") {
                    TextField("https://secret-agent.dev", text: $hub).font(mono).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL).accessibilityIdentifier("hub")
                }
            }
            if restoring {
                Field(label: "Saved recovery code") {
                    TextEditor(text: $code).font(mono).frame(height: 96).scrollContentBackground(.hidden).textInputAutocapitalization(.characters).autocorrectionDisabled()
                }
            }
            if needsAccount {
                Field(label: "Account email") {
                    TextField("you@example.com", text: $email).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.emailAddress).textContentType(.emailAddress).disabled(codeSent)
                }
                if codeSent {
                    Field(label: "Code from your inbox") { TextField("000000", text: $emailCode).font(mono).keyboardType(.numberPad).textContentType(.oneTimeCode) }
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
            Button(advanced ? "Hide hub address" : "Configure hub address") { advanced.toggle() }.buttonStyle(LinkButton(wide: true))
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
        let items = list("requests").map { Waiting(route: .access($0.rowId), kind: "Key access", name: $0.s("secret_id"), created: $0.i("created")) }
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
    var body: some View {
        let waiting = model.queue
        let leases = liveLeases(model.events, now: Int(model.now.timeIntervalSince1970))
        Sheet {
            Plate(legend: "Decision queue") {
                HStack(alignment: .firstTextBaseline, spacing: 12) {
                    Text(String(format: "%02d", waiting.count)).font(.system(size: 64, weight: .medium, design: .monospaced)).kerning(-4).accessibilityIdentifier("waiting-count")
                    Text("waiting").font(.system(size: 32, weight: .semibold)).kerning(-1.2)
                }
                Text(waiting.first.map { "\($0.kind) · \($0.name)" } ?? "No decisions pending.").font(.subheadline)
                Gate(open: !leases.isEmpty, waiting: !waiting.isEmpty, caption: "\(leases.count) lease\(leases.count == 1 ? "" : "s")").padding(.top, 10)
                if let next = waiting.first {
                    Button("Review next item") { model.message = ""; model.route = next.route }
                        .buttonStyle(SolidButton(fill: Palette.signal, ink: Palette.panel)).accessibilityIdentifier("review-next")
                }
            }
            SectionHead(title: "Open leases") {
                if !leases.isEmpty {
                    Button("End all leases") {
                        model.ask("End every lease?", "Every computer loses its current access to every key.", "End every lease", done: "All leases revoked.", from: .post) { try await $0?.revoke(["all": true]) }
                    }.buttonStyle(LinkButton(color: Palette.danger))
                }
            }.padding(.top, 14)
            if leases.isEmpty { Text("All leases are closed.").foregroundStyle(Palette.muted).padding(.vertical, 6) }
            ForEach(leases) { LeaseEntry(lease: $0) }
            SectionHead(title: "Post controls") { EmptyView() }.padding(.top, 18)
            ForEach([("Key inventory", Route.keys), ("Device roster", .roster), ("Event journal", .journal), ("Phone settings", .settings)], id: \.0) { label, route in
                Button { model.message = ""; model.route = route } label: {
                    HStack { Text(label).fontWeight(.semibold); Spacer(); Text("↗").font(.system(size: 18, design: .monospaced)).foregroundStyle(Palette.muted) }
                        .frame(minHeight: 52).contentShape(Rectangle())
                        .overlay(alignment: .bottom) { Rectangle().fill(Palette.line).frame(height: 1) }
                }.buttonStyle(.plain)
            }
        }
    }
}

struct LeaseEntry: View {
    @EnvironmentObject var model: AppModel
    let lease: LiveLease
    var body: some View {
        let left = max(0, lease.expiresAt - Int(model.now.timeIntervalSince1970))
        let computer = model.phone?.computerName(lease.computer) ?? ""
        Entry {
            HStack(alignment: .firstTextBaseline) {
                Text(lease.secret).font(.system(.headline, design: .monospaced))
                Spacer()
                Text(String(format: "%d:%02d", left / 60, left % 60)).font(.system(size: 26, design: .monospaced)).kerning(-1.5).foregroundStyle(Palette.accent)
                    .accessibilityLabel("Time remaining \(left / 60) minutes \(left % 60) seconds")
            }
            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Rectangle().fill(Palette.line)
                    Rectangle().fill(Palette.accent).frame(width: geo.size.width * min(1, Double(left) / Double(max(1, lease.expiresAt - lease.issuedAt))))
                }
            }.frame(height: 6)
            Text("\(computer)\(lease.session.isEmpty ? "" : " · " + oneLine(lease.session, 60))").font(.system(.footnote, design: .monospaced)).foregroundStyle(Palette.muted)
            Text("\(modeLabels[lease.mode] ?? lease.mode)\(lease.target.isEmpty ? "" : " · " + oneLine(lease.target, 80))").font(.footnote).foregroundStyle(Palette.muted)
            Text("\(lease.uses) use\(lease.uses == 1 ? "" : "s")\(lease.maxUses.map { " of \($0)" } ?? "")\(lease.last.isEmpty ? "" : " · " + oneLine(lease.last, 60))").font(.footnote).foregroundStyle(Palette.muted)
            Button("End lease") {
                let id = lease.id
                model.ask("End this lease?", "Close access to \(lease.secret) for \(computer).", "End this lease", done: "Lease revoked.", from: .post) { try await $0?.revoke(["lease_id": id]) }
            }.buttonStyle(LinkButton(color: Palette.danger))
        }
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
        let options = [0] + Array(Set([900, 3600, maxSecs].filter { $0 > 0 && $0 <= maxSecs })).sorted()
        let once = request["once"] as? Bool == true
        let asked = once ? 0 : (options.last { $0 <= min(request.i("secs"), maxSecs) } ?? 0)
        let chosen = pick ?? asked
        let mode = request.s("mode")
        return Sheet(back: ("Back to post", .post)) {
            Legend("Access request")
            Heading(request.s("secret_id"), monospaced: true)
            Receipt(label: match ? "Paired keys match" : "Computer unverified", color: match ? Palette.muted : Palette.danger) {
                Text(model.phone?.computerName(request.s("computer")) ?? "").fontWeight(.semibold)
                Text("Session · \(oneLine(request.s("session")).isEmpty ? "unspecified" : oneLine(request.s("session")))").font(.system(.footnote, design: .monospaced)).foregroundStyle(Palette.muted)
            }
            Legend(modeLabels[mode] ?? mode)
            Text(oneLine(request.s("target"))).font(.system(.callout, design: .monospaced))
            if mode != "run", (meta?["hosts"] as? [String])?.isEmpty == true {
                Text("This key has no host limit. Check the destination yourself.").font(.footnote).foregroundStyle(Palette.danger)
            }
            Note("Requested duration · \(once ? "one use" : duration(request.i("secs")))")
            // What the agent wrote is a claim, not a fact the phone checked.
            VStack(alignment: .leading, spacing: 4) {
                Legend("Agent’s words")
                Text(request.s("reason").isEmpty ? "(No reason supplied)" : oneLine(request.s("reason"), 600)).accessibilityIdentifier("agent-reason")
            }
            .padding(.leading, 14).padding(.vertical, 2).frame(maxWidth: .infinity, alignment: .leading)
            .overlay(alignment: .leading) { Rectangle().fill(Palette.accent).frame(width: 3) }
            if let refusal {
                Marked { Text(refusal).foregroundStyle(Palette.danger) }
            } else {
                Text("Grant duration").font(.subheadline.weight(.semibold)).padding(.top, 4)
                Choices(options: options, selected: chosen) { pick = $0 }
                Note("Key limit · \(duration(maxSecs))" + (chosen == 0 ? ". One use expires after \(duration(min(300, maxSecs)))." : ""))
                Button(chosen == 0 ? "Grant one use" : "Grant \(duration(chosen))") {
                    let request = SendableJSON(request)
                    model.act(done: "Access granted.", then: .post) { _ = try await $0?.decide(request.value, chosen == 0 ? .once : .seconds(chosen)) }
                }.buttonStyle(SolidButton()).disabled(model.busy).accessibilityIdentifier("grant")
            }
            Button("Refuse access") {
                let request = SendableJSON(request)
                model.act(done: "Access refused.", then: .post) { _ = try await $0?.decide(request.value, .deny) }
            }.buttonStyle(LinkButton(color: Palette.danger, wide: true)).disabled(model.busy)
        }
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
                Receipt(label: "Name supplied by computer") { Text(device.s("name")).fontWeight(.semibold) }
                Text("Read the fingerprint on the computer that ran the join command. Every group must match before you pair it.")
                Marked { Text(fingerprint(signPub: device.s("sign_pub"), encPub: device.s("enc_pub"))).font(.system(size: 20, weight: .semibold, design: .monospaced)).lineSpacing(8).accessibilityIdentifier("fingerprint") }
                Check(label: "I compared every group", on: $matched)
                Button("Pair this computer") {
                    let device = SendableJSON(device)
                    model.act(done: "Computer paired.", then: .post) { try await $0?.approveDevice(device.value) }
                }.buttonStyle(SolidButton()).disabled(model.busy || !matched).accessibilityIdentifier("pair")
                Note("Refusing this computer also revokes all open leases.")
                Button("Refuse pairing") {
                    let id = device.rowId
                    model.act(done: "Pairing refused.", then: .post) { try await $0?.removeDevice(id) }
                }.buttonStyle(LinkButton(color: Palette.danger, wide: true)).disabled(model.busy)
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
    @State private var hint: String?
    @State private var problem: String?

    var body: some View {
        if let deposit = model.list("deposits").first(where: { $0.rowId == id }) {
            let exists = model.list("secrets").contains { $0.rowId == deposit.s("name") }
            Sheet(back: ("Back to post", .post)) {
                Legend("Incoming key")
                Heading(deposit.s("name"), monospaced: true)
                Text("Submitted by \(model.phone?.computerName(deposit.s("computer")) ?? ""). Compare this hint with the original value.")
                Receipt(label: "Opened on this phone", color: problem == nil ? Palette.muted : Palette.danger) {
                    Text(hint ?? problem ?? "Sealed").font(.system(.body, design: .monospaced).weight(.semibold)).accessibilityIdentifier("value-hint")
                }
                if hint == nil && problem == nil {
                    // Opening it uses the vault's device key, so the phone asks for its unlock.
                    Button("Open on this phone") { open(deposit) }.buttonStyle(SolidButton())
                } else if hint != nil {
                    Text("Storage policy").font(.system(size: 21, weight: .semibold)).kerning(-0.6)
                    Note("Review the computer’s suggested settings before saving.")
                    PolicyFields(hosts: $hosts, header: $header, maxSecs: $maxSecs, allowRun: $allowRun)
                    if exists { Text("Saving replaces the existing key with this name.").foregroundStyle(Palette.danger) }
                    Button(exists ? "Replace stored key" : "Accept and save key") {
                        let (deposit, policy) = (SendableJSON(deposit), Policy(hosts: PolicyFields.hostList(hosts), allowRun: allowRun, header: header, maxSecs: maxSecs))
                        model.act(done: "Incoming key saved.", then: .post) { try await $0?.storeDeposit(deposit.value, policy: policy) }
                    }.buttonStyle(exists ? SolidButton(fill: Palette.danger, ink: Palette.ground) : SolidButton()).disabled(model.busy).accessibilityIdentifier("accept-key")
                }
                Button("Discard incoming key") {
                    let deposit = SendableJSON(deposit)
                    model.act(done: "Incoming key discarded.", then: .post) { try await $0?.rejectDeposit(deposit.value) }
                }.buttonStyle(LinkButton(color: Palette.danger, wide: true)).disabled(model.busy)
            }
        } else { ReviewEnded() }
    }

    private func open(_ deposit: JSON) {
        let suggested = deposit["suggested"] as? JSON ?? [:]
        hosts = (suggested["hosts"] as? [String] ?? []).joined(separator: ", ")
        allowRun = (suggested["modes"] as? [String] ?? []).contains("run")
        if let h = suggested["header"] as? String { header = h }
        if let m = (suggested["max_lease_secs"] as? NSNumber)?.intValue, [900, 3600, 28800].contains(m) { maxSecs = m }
        let (deposit, phone) = (SendableJSON(deposit), model.phone)
        Task.detached {
            let text = (try? phone?.openDeposit(deposit.value)).map { valueHint($0) }
            await MainActor.run { if let text { hint = text } else { problem = "This was not sealed for this phone." } }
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
            if secrets.isEmpty { Text("The vault has no keys. Save one here or send one from a paired computer.") }
            ForEach(secrets, id: \.rowId) { secret in
                let meta = ((try? JSONSerialization.jsonObject(with: Data(secret.s("meta").utf8))) as? JSON) ?? [:]
                let parts = [(meta["modes"] as? [String] ?? []).joined(separator: " / "), (meta["hosts"] as? [String]).map { $0.isEmpty ? "any host" : $0.joined(separator: ", ") } ?? "", "Limit " + duration(max(1, meta.i("max_lease_secs")))]
                Entry {
                    Text(secret.rowId).font(.system(.headline, design: .monospaced))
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
            Field(label: "Key identifier") { TextField("stripe.prod", text: $name).font(mono).textInputAutocapitalization(.never).autocorrectionDisabled() }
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
                    Legend(phone ? "Vault phone" : pending ? "Waiting for comparison" : changed ? "Key mismatch · unverified" : device["admitted"] as? Bool == false ? "Paired · waiting for the hub’s host" : "Paired keys match", color: changed ? Palette.danger : Palette.muted)
                    Text(device.s("name")).font(.headline)
                    Text(device.rowId).font(.system(.caption, design: .monospaced)).foregroundStyle(Palette.muted)
                    if pending {
                        Button("Compare fingerprint") { model.message = ""; model.route = .pairing(device.rowId) }.buttonStyle(LinkButton())
                    } else if !phone {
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
                Marked { Text(cameraProblem).foregroundStyle(Palette.danger) }
            } else {
                CodeCamera(found: { text in if text.hasPrefix("sa2.") { read(text) } }, problem: { cameraProblem = $0 })
                    .aspectRatio(1, contentMode: .fit).frame(maxWidth: .infinity).background(Palette.panel)
                    .overlay(alignment: .leading) { Rectangle().fill(Palette.accent).frame(width: 3) }
                    .accessibilityLabel("Camera view")
            }
            Field(label: "No camera? Paste the code") {
                TextField("sa2.…", text: $pasted).font(.system(.body, design: .monospaced)).textInputAutocapitalization(.never).autocorrectionDisabled()
            }
            Button("Read pasted code") { read(pasted) }.buttonStyle(OutlineButton()).disabled(pasted.isEmpty)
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
            Receipt(label: "Name supplied by computer") { Text(code.name).fontWeight(.semibold).accessibilityIdentifier("scanned-name") }
            Text("The code carried this computer’s keys, so there is no fingerprint to compare. Pair it only if you just scanned the screen of a computer you control.")
            Receipt(label: "Key fingerprint") { Text(code.fingerprint).font(.system(.body, design: .monospaced).weight(.semibold)) }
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
            Text(command).font(.system(size: 12, design: .monospaced)).textSelection(.enabled).padding(12).frame(maxWidth: .infinity, alignment: .leading).background(Palette.field).accessibilityIdentifier("invite")
            Button("Copy join command") { UIPasteboard.general.string = command; model.message = "Join command copied."; model.messageOK = true }.buttonStyle(SolidButton())
            Button("Return to post") { model.message = ""; model.route = .post }.buttonStyle(OutlineButton())
        }
    }
}

struct SettingsView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Sheet(back: ("Back to post", .post)) {
            Heading("Phone settings")
            Receipt(label: "Connected hub") { Text(model.phone?.state.hub ?? "").font(.system(.callout, design: .monospaced)) }
            Receipt(label: "Vault protection") {
                Text(KeyStore.hardware ? "This phone’s hardware key store holds the vault key. Using it asks for the device unlock."
                                       : "Software keys (Simulator). Nothing here is protected by hardware.")
            }
            Receipt(label: "Request notifications") { Text("Not available in this build. Keep the app open to see requests arrive.") }
        }
    }
}

struct Journal: View {
    @EnvironmentObject var model: AppModel
    private static let names = ["request_created": "Access requested", "request_approved": "Access granted", "request_denied": "Access refused",
        "request_cancelled": "Request closed", "lease_used": "Lease used", "lease_ended": "Lease closed", "lease_revoked": "Lease revoked",
        "secret_saved": "Key saved", "secret_deleted": "Key erased", "deposit_created": "Incoming key received", "device_pending": "Pairing requested",
        "device_approved": "Computer paired", "device_admitted": "Computer admitted by hub host", "device_removed": "Computer removed", "vault_created": "Vault registered", "vault_recovered": "Vault recovered"]
    private static let day: DateFormatter = { let f = DateFormatter(); f.setLocalizedDateFormatFromTemplate("MMMd"); return f }()
    private static let hour: DateFormatter = { let f = DateFormatter(); f.timeStyle = .short; return f }()

    var body: some View {
        Sheet(back: ("Back to post", .post)) {
            Heading("Event journal")
            let recent = Array(model.events.suffix(120).reversed())
            if recent.isEmpty { Text("The hub has recorded no events.") }
            ForEach(Array(recent.enumerated()), id: \.offset) { _, e in
                let date = Date(timeIntervalSince1970: TimeInterval(e.i("at")))
                let subject = e["all"] as? Bool == true ? "All leases" : [e.s("secret_id"), e.s("name"), e.s("lease_id")].first { !$0.isEmpty } ?? ""
                HStack(alignment: .top, spacing: 16) {
                    Text("\(Self.day.string(from: date))\n\(Self.hour.string(from: date))").font(.system(.caption, design: .monospaced)).foregroundStyle(Palette.muted).frame(width: 76, alignment: .leading)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(Self.names[e.s("type")] ?? e.s("type")).fontWeight(.semibold).foregroundStyle(e.s("type") == "request_denied" ? Palette.danger : Palette.ink)
                        Text([subject, e.s("mode"), oneLine(e.s("target"), 60), oneLine(e.s("detail"), 80)].filter { !$0.isEmpty }.joined(separator: " · ")).font(.system(.footnote, design: .monospaced)).foregroundStyle(Palette.muted)
                    }
                }
                .padding(.vertical, 10).frame(maxWidth: .infinity, alignment: .leading)
                .overlay(alignment: .top) { Rectangle().fill(Palette.line).frame(height: 1) }
            }
        }
    }
}
