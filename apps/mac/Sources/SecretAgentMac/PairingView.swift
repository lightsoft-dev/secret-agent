import SwiftUI

/// A QR code drawn by Core Image, always dark on white so any phone camera reads it.
struct CodeImage: View, Equatable {
    private static let context = CIContext()
    static let pairingSize: CGFloat = 480
    @Environment(\.displayScale) private var displayScale
    let text: String
    var size: CGFloat = 288

    static func == (lhs: Self, rhs: Self) -> Bool { lhs.text == rhs.text && lhs.size == rhs.size }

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

struct PairingView: View {
    @ObservedObject var model: Model
    @State private var invite = ""
    @State private var expanded = false
    @State private var typed = false

    private var nameOK: Bool { !model.pairingName.trimmingCharacters(in: .whitespaces).isEmpty }
    private var hubOK: Bool {
        guard let url = URL(string: model.pairingHub.trimmingCharacters(in: .whitespaces)),
              let scheme = url.scheme, ["http", "https"].contains(scheme), let host = url.host else { return false }
        return !host.isEmpty
    }

    var body: some View {
        switch model.pairState {
        case .idle: form
        case .starting:
            ProgressView("Creating pairing code…").frame(maxWidth: .infinity)
            stop
        case .showing(let code, _):
            heading("Scan with your phone")
            Text("On your phone, open **Device roster** and choose **Scan a computer’s code**.")
                .multilineTextAlignment(.center).foregroundStyle(Color.muted).frame(maxWidth: .infinity)
            stop
            CodeImage(text: code, size: CodeImage.pairingSize).equatable()
        case .expired:
            heading("Code expired")
            Text("Generate a new code to try again.").foregroundStyle(Color.muted)
            Button { model.showPairCode() } label: { Label("Show new code", systemImage: "arrow.clockwise") }
                .buttonStyle(SolidButton())
            stop
        }
    }

    private func heading(_ title: String) -> some View {
        HStack {
            Text(title).font(.panelTitle).kerning(-0.7)
            Spacer()
            Text(clock(model.pairState.remaining(at: model.now)))
                .font(.system(.body, design: .monospaced)).foregroundStyle(Color.action)
                .padding(.horizontal, 8).padding(.vertical, 5)
                .background(Color.actionTint, in: RoundedRectangle(cornerRadius: 6))
                .accessibilityLabel("Pairing time left")
                .accessibilityValue(clock(model.pairState.remaining(at: model.now)))
        }
    }

    private var stop: some View {
        Button { model.cancelPairing() } label: {
            if model.pairState == .expired { Text("Back") }
            else { Label("Stop showing code", systemImage: "xmark") }
        }.buttonStyle(LinkButton(color: .ink, outlined: true)).keyboardShortcut(.cancelAction)
    }

    @ViewBuilder private var form: some View {
        PairingIllustration()
        VStack(alignment: .leading, spacing: 4) {
            Text("Pair this Mac").font(.brandTitle).kerning(-0.7)
            Text("Scan a code with your phone to connect your vault.").foregroundStyle(Color.muted)
        }
        InputField(label: "Mac name on your phone", prompt: "My Mac", text: $model.pairingName, icon: "laptopcomputer")
        if model.pairingHub != Model.defaultHub && !expanded {
            Text("Hub · \(model.pairingHub)").font(.callout).foregroundStyle(Color.muted)
        }
        Button { model.showPairCode() } label: {
            Label("Show pairing code", systemImage: "qrcode")
        }.buttonStyle(SolidButton()).keyboardShortcut(.defaultAction)
            .disabled(model.busy || !nameOK || !hubOK || (expanded && typed))
        Button { expanded.toggle() } label: {
            Label("More pairing options", systemImage: expanded ? "chevron.up" : "chevron.down")
                .frame(maxWidth: .infinity)
        }.buttonStyle(LinkButton(color: .muted))
        if expanded {
            Picker("Pairing options", selection: $typed) {
                Text("Self-hosted hub").tag(false)
                Text("Use a typed invite").tag(true)
            }.pickerStyle(.segmented).labelsHidden()
            if typed {
                InputField(label: "Invite from your phone", prompt: "sa1.…", text: $invite, monospaced: true)
                Button("Request pairing") { model.join(invite: invite, name: model.pairingName) }
                    .buttonStyle(SolidButton()).disabled(model.busy || !invite.contains("sa1.") || !nameOK)
            } else {
                InputField(label: "Hub URL", prompt: Model.defaultHub, text: $model.pairingHub, monospaced: true)
                Button("Use the default hub") { model.pairingHub = Model.defaultHub }
                    .buttonStyle(LinkButton()).disabled(model.pairingHub == Model.defaultHub)
            }
        }
    }
}

private struct PairingIllustration: View {
    private let blue = Color(light: 0x0689dc)
    private let outline = Color(light: 0x2476b0)

    var body: some View {
        ZStack {
            Canvas { context, size in
                var dots = Path()
                for y in stride(from: 2, to: size.height, by: 10) {
                    for x in stride(from: 2, to: size.width, by: 10) {
                        dots.addEllipse(in: CGRect(x: x, y: y, width: 1.6, height: 1.6))
                    }
                }
                context.fill(dots, with: .color(.inactive))
                let link = Path { p in
                    p.move(to: CGPoint(x: 164, y: 60))
                    p.addLine(to: CGPoint(x: 233, y: 60))
                }
                context.stroke(link, with: .color(.detail), style: StrokeStyle(lineWidth: 1.5, dash: [2, 5]))
            }
            // Use the same 344 × 125 coordinate system as the pairing panel.
            RoundedRectangle(cornerRadius: 5).fill(Color(light: 0x9edcff))
                .overlay(RoundedRectangle(cornerRadius: 5).stroke(outline, lineWidth: 1.5))
                .frame(width: 95, height: 62).position(x: 103, y: 60)
            RoundedRectangle(cornerRadius: 2).fill(.white).frame(width: 86, height: 53)
                .overlay {
                    Circle().trim(from: 0, to: 0.75)
                        .stroke(blue, style: StrokeStyle(lineWidth: 4, lineCap: .round))
                        .rotationEffect(.degrees(-90)).frame(width: 24, height: 24)
                    Circle().fill(blue).frame(width: 7, height: 7)
                    Circle().stroke(Color(light: 0xd9f1ff)).frame(width: 38, height: 38)
                }.position(x: 103, y: 60)
            let base = Path { path in
                path.addLines([CGPoint(x: 56, y: 89), CGPoint(x: 151, y: 89), CGPoint(x: 161, y: 95),
                               CGPoint(x: 155, y: 99), CGPoint(x: 51, y: 99), CGPoint(x: 45, y: 95)])
                path.closeSubpath()
            }
            base.fill(Color(light: 0x85cdff)).overlay(base.stroke(outline))
            Rectangle().fill(outline).frame(width: 114, height: 1).position(x: 103, y: 95)
            Capsule().fill(outline).frame(width: 16, height: 1.5).position(x: 103, y: 92)
            Image(systemName: "lock.fill").foregroundStyle(blue)
                .frame(width: 24, height: 24).background(.white, in: Circle()).overlay(Circle().stroke(blue))
                .position(x: 197, y: 60)
            RoundedRectangle(cornerRadius: 9).fill(.white)
                .overlay(RoundedRectangle(cornerRadius: 9).stroke(outline, lineWidth: 1.7))
                .shadow(color: outline.opacity(0.55), radius: 0, x: 4)
                .frame(width: 47, height: 80)
                .overlay {
                    VStack {
                        Capsule().fill(outline).frame(width: 12, height: 2)
                        Spacer()
                        Image(systemName: "viewfinder").font(.system(size: 32, weight: .light)).foregroundStyle(blue)
                            .overlay(Rectangle().fill(blue.opacity(0.25)).frame(width: 28, height: 8).rotationEffect(.degrees(-15)))
                        Spacer()
                        Capsule().fill(outline).frame(width: 12, height: 2)
                    }.padding(.vertical, 6)
                }.position(x: 265, y: 60)
        }
        .frame(width: 344, height: 125).background(Color.panel)
        .clipShape(RoundedRectangle(cornerRadius: 13)).accessibilityHidden(true)
    }
}
