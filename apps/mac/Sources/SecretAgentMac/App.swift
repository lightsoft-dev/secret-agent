import SwiftUI

@main
struct SecretAgentApp: App {
    @StateObject private var model = Model()

    init() {
        // `--snapshot PATH` draws the popover once into a PNG and exits: for checking the UI.
        if let i = CommandLine.arguments.firstIndex(of: "--snapshot"), CommandLine.arguments.count > i + 1 {
            Snapshot.run(to: CommandLine.arguments[i + 1])
        }
    }

    var body: some Scene {
        MenuBarExtra {
            PopoverView(model: model).onAppear { model.refresh() }
        } label: {
            // The icon shows at a glance whether anything is live or waiting.
            Image(systemName: model.waiting.isEmpty ? (model.leases.isEmpty ? "key" : "key.fill") : "key.radiowaves.forward.fill")
                .task { model.start() }
        }
        .menuBarExtraStyle(.window)
    }
}

enum Snapshot {
    @MainActor static func render(to path: String) {
        let model = Model()
        model.refresh()
        // Give the status call time to come back before drawing.
        RunLoop.main.run(until: Date().addingTimeInterval(2.5))
        model.now = Date()
        let dark = CommandLine.arguments.contains("--dark")
        let host = NSHostingView(rootView: PopoverView(model: model).environment(\.colorScheme, dark ? .dark : .light))
        host.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        let size = host.fittingSize
        host.frame = NSRect(origin: .zero, size: size)
        let window = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
        window.appearance = host.appearance
        window.contentView = host
        host.layoutSubtreeIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.3))
        guard let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { exit(1) }
        host.cacheDisplay(in: host.bounds, to: rep)
        try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: path))
    }

    static func run(to path: String) -> Never {
        _ = NSApplication.shared
        MainActor.assumeIsolated { render(to: path) }
        exit(0)
    }
}
