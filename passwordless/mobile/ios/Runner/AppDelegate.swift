import Flutter
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate {

    /// Оверлей, скрывающий содержимое при уходе приложения в фон
    /// (эквивалент FLAG_SECURE на Android — iOS такого флага не имеет).
    private var privacyOverlay: UIView?

    override func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
    ) -> Bool {
        GeneratedPluginRegistrant.register(with: self)

        if let registrar = self.registrar(forPlugin: "KeystorePlugin") {
            KeystorePlugin.register(with: registrar)
        }

        return super.application(application, didFinishLaunchingWithOptions: launchOptions)
    }

    override func applicationWillResignActive(_ application: UIApplication) {
        guard let window = self.window else { return }
        let overlay = UIVisualEffectView(effect: UIBlurEffect(style: .systemMaterial))
        overlay.frame = window.bounds
        overlay.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        window.addSubview(overlay)
        privacyOverlay = overlay
    }

    override func applicationDidBecomeActive(_ application: UIApplication) {
        privacyOverlay?.removeFromSuperview()
        privacyOverlay = nil
    }
}
