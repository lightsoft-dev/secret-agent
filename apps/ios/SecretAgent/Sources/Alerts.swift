import SecretAgentKit
import SwiftUI
import UserNotifications

/// Request alerts through Apple's push service. An alert says only that something waits or that a key was used without asking;
/// the app fetches what it is from the hub.
@MainActor
final class Alerts: NSObject, ObservableObject {
    static let shared = Alerts()
    enum State { case off, on, blocked }
    @Published private(set) var state: State = .off

    private static let wantedKey = "request-alerts"
    private var wanted: Bool {
        get { UserDefaults.standard.bool(forKey: Self.wantedKey) }
        set { UserDefaults.standard.set(newValue, forKey: Self.wantedKey) }
    }
    private var token: CheckedContinuation<Data, Error>?
    /// Set when an alert is tapped, until the app has shown what waits.
    @Published var tapped = false
    /// The tapped alert was about a key's use: nothing waits, the journal has the details.
    fileprivate(set) var tappedUse = false

    /// Development builds get their alerts from Apple's sandbox.
    private var sandbox: Bool {
        #if DEBUG
        true
        #else
        false
        #endif
    }

    /// On every start: iOS can change the token, and the permission can be withdrawn in Settings.
    func resume(_ phone: Phone?) async {
        guard wanted, let phone else { state = .off; return }
        let status = await UNUserNotificationCenter.current().notificationSettings().authorizationStatus
        guard status == .authorized || status == .provisional else { state = .blocked; return }
        do { try await register(phone); state = .on } catch { state = .off }
    }

    func enable(_ phone: Phone) async throws {
        guard try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) else {
            wanted = true
            state = .blocked
            throw KitError.message("Allow notifications for Secret Agent in this phone’s settings.")
        }
        try await register(phone)
        wanted = true
        state = .on
    }

    func disable(_ phone: Phone) async throws {
        try await phone.unsubscribePush()
        forget()
    }

    func forget() {
        wanted = false
        state = .off
        UIApplication.shared.unregisterForRemoteNotifications()
    }

    private func register(_ phone: Phone) async throws {
        guard token == nil else { throw KitError.message("Alerts are already being set up.") }
        let value = try await withCheckedThrowingContinuation {
            token = $0
            UIApplication.shared.registerForRemoteNotifications()
        }
        try await phone.subscribePush(token: value, sandbox: sandbox)
    }

    fileprivate func registered(_ result: Result<Data, Error>) {
        token?.resume(with: result)
        token = nil
    }
}

final class AppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    func application(_ application: UIApplication, didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        return true
    }
    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken token: Data) {
        Alerts.shared.registered(.success(token))
    }
    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        Alerts.shared.registered(.failure(error))
    }
    /// The banner also shows while the app is open: the screen in front may not be the list of what waits.
    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions { [.banner, .sound] }
    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        let use = response.notification.request.content.userInfo["type"] as? String == "lease_used"
        await MainActor.run {
            Alerts.shared.tappedUse = use
            Alerts.shared.tapped = true
        }
    }
}
