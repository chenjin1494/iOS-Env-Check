import SwiftUI
import UIKit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?

    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        // Capture exception ports BEFORE any SDK/SwiftUI runtime installs handlers (RT-10)
        env_capture_early_exception_ports()
        MetricKitObserver.shared.start()
        InteractionMonitor.shared.start()

        let win = TelemetryWindow(frame: UIScreen.main.bounds)
        win.rootViewController = UIHostingController(rootView: ContentView())
        win.makeKeyAndVisible()
        self.window = win

        ScanCoordinator.shared.runScan()
        return true
    }

    func applicationWillEnterForeground(_ application: UIApplication) {
        InteractionMonitor.shared.start()
        InteractionMonitor.shared.markScreenAppeared()
        ScanCoordinator.shared.enterForeground()
    }

    func applicationDidEnterBackground(_ application: UIApplication) {
        InteractionMonitor.shared.stop()
        ScanCoordinator.shared.enterBackground()
    }

    func applicationProtectedDataDidBecomeAvailable(_ application: UIApplication) {
        ScanCoordinator.shared.runScan()
    }
}
