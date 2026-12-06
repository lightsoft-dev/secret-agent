import SwiftUI

@main
struct SecretAgentApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            RootView().environmentObject(model).tint(Palette.action).onAppear { model.start() }
        }
    }
}

// Guard post tokens: the same values as the web app (design/NOTES-v2.md).
enum Palette {
    static func dynamic(_ light: UInt32, _ dark: UInt32) -> Color {
        Color(uiColor: UIColor { traits in
            let hex = traits.userInterfaceStyle == .dark ? dark : light
            return UIColor(red: CGFloat((hex >> 16) & 255) / 255, green: CGFloat((hex >> 8) & 255) / 255, blue: CGFloat(hex & 255) / 255, alpha: 1)
        })
    }
    static let ground = dynamic(0xf3f2ed, 0x181b1c)
    static let field = dynamic(0xfdfcf8, 0x222728)
    static let ink = dynamic(0x222627, 0xf2f2ed)
    static let muted = dynamic(0x555e60, 0xb0b6b6)
    static let line = dynamic(0xc2c6c2, 0x464d4e)
    static let panel = dynamic(0x252b2c, 0x292f30)
    static let panelInk = dynamic(0xfaf9f2, 0xfaf9f2)
    static let etch = dynamic(0x82908e, 0x82908e)
    static let metal = dynamic(0x424b4b, 0x424b4b)
    static let signal = dynamic(0xffb057, 0xffb057)
    static let accent = dynamic(0x894800, 0xffb057)
    static let action = dynamic(0x203dce, 0xadbaff)
    static let actionInk = dynamic(0xffffff, 0x122167)
    static let danger = dynamic(0xac3027, 0xff968c)
}
