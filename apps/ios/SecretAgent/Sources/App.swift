import SwiftUI

@main
struct SecretAgentApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var model = AppModel()
    @ObservedObject private var alerts = Alerts.shared
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        WindowGroup {
            RootView().environmentObject(model).tint(Palette.action).onAppear { model.start() }
                .onChange(of: alerts.tapped, initial: true) { _, tapped in if tapped { model.openFromAlert() } }
                .onChange(of: phase) { _, phase in if phase == .active { Task { await alerts.resume(model.phone) } } }
        }
    }
}

// Guard post tokens: the same values as the web app (design/NOTES-v2.md).
enum Palette {
    static func dynamic(_ light: UInt32, _ dark: UInt32? = nil) -> Color {
        Color(uiColor: UIColor { traits in
            let hex = traits.userInterfaceStyle == .dark ? (dark ?? light) : light
            return UIColor(red: CGFloat((hex >> 16) & 255) / 255, green: CGFloat((hex >> 8) & 255) / 255, blue: CGFloat(hex & 255) / 255, alpha: 1)
        })
    }
    static let ground = dynamic(0xf8faf9, 0x0b1414)
    static let field = dynamic(0xffffff, 0x142221)
    static let ink = dynamic(0x102220, 0xf0f8f5)
    static let muted = dynamic(0x506360, 0xadc0bc)
    static let line = dynamic(0xd6e0dd, 0x2d403e)
    static let edge = dynamic(0x798c88, 0x768c88)
    static let action = dynamic(0x006c51, 0x92f1c4)
    static let actionInk = dynamic(0xffffff, 0x0b3027)
    static let accent = action
    static let tint = dynamic(0xe2f4ed, 0x17382e)
    static let danger = dynamic(0xb02c34, 0xff9c9f)

    // The instrument and terminal keep their dark finish in both appearances.
    static let panel = dynamic(0x102625)
    static let panelInk = dynamic(0xf3fbf8)
    static let panelDim = dynamic(0xb3c9c5)
    static let terminal = dynamic(0x0c1c1d)
    static let metal = dynamic(0x395653)
    static let etch = dynamic(0x86a8a1)
    static let rail = dynamic(0x577872)
    static let gate = dynamic(0x203e3b)
    static let signal = dynamic(0x92f1c4)
    static let waiting = dynamic(0xffd28d)
}
