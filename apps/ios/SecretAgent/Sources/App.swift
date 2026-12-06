import SwiftUI

@main
struct SecretAgentApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            RootView().environmentObject(model).tint(Palette.active).onAppear { model.start() }
        }
    }
}

enum Palette {
    static func dynamic(_ light: UInt32, _ dark: UInt32) -> Color {
        Color(uiColor: UIColor { traits in
            let hex = traits.userInterfaceStyle == .dark ? dark : light
            return UIColor(red: CGFloat((hex >> 16) & 255) / 255, green: CGFloat((hex >> 8) & 255) / 255, blue: CGFloat(hex & 255) / 255, alpha: 1)
        })
    }
    static let bg = dynamic(0xf7f7f2, 0x131b16)
    static let paper = dynamic(0xfffffb, 0x1b261e)
    static let ink = dynamic(0x192820, 0xf0f4e9)
    static let muted = dynamic(0x556459, 0xb1c1b3)
    static let rule = dynamic(0xcbd2c8, 0x3b4b40)
    static let active = dynamic(0x136649, 0xa6f2c3)
    static let button = dynamic(0xa6f2c3, 0xa6f2c3)
    static let onButton = dynamic(0x153624, 0x153624)
    static let warn = dynamic(0x8a4b13, 0xf5be81)
    static let warm = dynamic(0xfff0d9, 0x382c1e)
    static let danger = dynamic(0xa1321f, 0xff9d8a)
}
