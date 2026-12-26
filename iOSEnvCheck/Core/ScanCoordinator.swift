import Foundation
import UIKit
import CoreLocation
import Combine
import CryptoKit
import LocalAuthentication
import WebKit

@MainActor
public final class ScanCoordinator: NSObject, ObservableObject, @preconcurrency CLLocationManagerDelegate {
    public static let shared = ScanCoordinator()
    @Published private(set) var report: EnvironmentReport?
    @Published private(set) var isScanning = false
    @Published private(set) var config = ScanConfig()
    @Published private(set) var networkStatus = "未执行"
    @Published private(set) var locationStatus = "未采样"
    @Published private(set) var webStatus = "未执行"
    @Published private(set) var biometryStatus = "未执行"
    @Published private(set) var sampling = false
    @Published private(set) var networking = false
    @Published private(set) var authenticating = false
    @Published private(set) var webRunning = false
    @Published private(set) var exportError: String?
    private var queue = ScanQueue()
    private var worker: Task<ScanOutcome?, Never>?
    private var background = false
    private var exportData: Data?
    private let locationManager = CLLocationManager()
    private var locationSamples: [CLLocation] = []
    private var locationWindow: LocationWindow?
    private var locationTimer: Task<Void, Never>?
    private var networkTask: URLSessionTask?
    private var networkID: UUID?
    private var live: LiveResult?
    private var web: ActiveSample?
    private var webView: WKWebView?
    private var webTimer: Task<Void, Never>?
    private var biometry: ActiveSample?
    private var authTask: Task<Void, Never>?

    var canShare: Bool {
        !background && !isScanning && !sampling && !networking && !authenticating && !webRunning && exportData != nil
    }

    private override init() {
        super.init()
        ExportFiles.removeAbandoned()
        locationManager.delegate = self
        locationManager.desiredAccuracy = kCLLocationAccuracyBest
    }

    func apply(_ newConfig: ScanConfig) throws {
        let next = newConfig.normalized()
        try next.validate()
        if next.enableNetworkProbes != config.enableNetworkProbes ||
            next.certificatePin != config.certificatePin || next.optionalServerBaseURL != config.optionalServerBaseURL ||
            next.dnsProbeHost != config.dnsProbeHost {
            stopNetwork()
        }
        config = next
        runScan()
    }

    func runScan() {
        guard !background else { return }
        isScanning = true
        exportData = nil
        exportError = nil
        guard queue.request() else { worker?.cancel(); return }
        launchWorker()
    }

    private func launchWorker() {
        guard let id = queue.running else { return }
        let now = Date()
        locationSamples.removeAll { !ActiveSample.isFresh($0.timestamp, now: now) }
        if !locationAuthorized { locationSamples.removeAll() }
        let input = ScanInput(ui: DeviceUIState(), id: id, config: config, systemVersion: UIDevice.current.systemVersion,
            protectedData: UIApplication.shared.isProtectedDataAvailable,
            locations: sampling ? [] : locationSamples, locationAuthorized: locationAuthorized,
            live: live?.matches(config, now: now) == true ? live : nil,
            web: web?.current, biometry: biometry?.current, stats: InteractionMonitor.shared.snapshot())
        let task = Task.detached(priority: .userInitiated) { ScanWorker.perform(input) }
        worker = task
        Task {
            let result = await task.value
            guard queue.running == id else { return }
            worker = nil
            if !queue.finish(id) {
                if background { queue.clear(); isScanning = false }
                else { launchWorker() }
                return
            }
            if !background, !task.isCancelled, let result {
                report = result.report
                exportData = result.exportData
                if exportData == nil { exportError = "检测目录或报告编码异常，无法导出。" }
            }
            isScanning = false
        }
    }

    func prepareExportFile(for id: UUID) throws -> URL {
        guard canShare, id == report?.scanID, let exportData else {
            throw ProbeError("扫描状态已变化，请确认最新报告后再次分享")
        }
        return try ExportFiles.write(exportData)
    }

    func enterBackground() {
        background = true
        worker?.cancel()
        exportData = nil
        stopNetwork()
        if sampling { finishLocation("采样已中止", discard: true) }
        locationSamples.removeAll()
        authTask?.cancel()
        authenticating = false
        biometry = nil
        webTimer?.cancel()
        webView?.stopLoading()
        webView = nil
        webRunning = false
        web = nil
        webStatus = "未执行"
        biometryStatus = "未执行"
        locationStatus = "未采样"
    }

    func enterForeground() {
        background = false
        runScan()
    }

    private var locationAuthorized: Bool {
        let status = locationManager.authorizationStatus
        return status == .authorizedAlways || status == .authorizedWhenInUse
    }

    func requestLocationAndSample() {
        guard !sampling else { return }
        locationSamples.removeAll()
        sampling = true
        if locationManager.authorizationStatus == .notDetermined {
            locationStatus = "等待定位授权"
            locationManager.requestWhenInUseAuthorization()
        } else {
            locationManagerDidChangeAuthorization(locationManager)
        }
    }

    public func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        guard manager.authorizationStatus != .notDetermined else { return }
        if !locationAuthorized {
            let refresh = sampling || !locationSamples.isEmpty
            locationSamples.removeAll()
            if refresh { finishLocation("未获定位权限", discard: true) }
            else { locationStatus = "未获定位权限" }
            return
        }
        guard sampling, locationWindow == nil, !background else { return }
        locationWindow = LocationWindow(start: Date())
        locationStatus = "已授权，正在采样 3 秒"
        manager.startUpdatingLocation()
        locationTimer = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 3_000_000_000)
            guard let self, !Task.isCancelled, self.sampling else { return }
            self.finishLocation("本批取得 \(self.locationSamples.count) 个有效点", discard: false)
        }
    }

    public func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {
        guard sampling, locationAuthorized, locationWindow != nil else { return }
        for loc in locations.sorted(by: { $0.timestamp < $1.timestamp }) {
            guard CLLocationCoordinate2DIsValid(loc.coordinate),
                  locationWindow?.accept(loc.timestamp, accuracy: loc.horizontalAccuracy) == true else { continue }
            locationSamples.append(loc)
        }
        locationSamples = Array(locationSamples.suffix(20))
    }

    public func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {
        guard sampling else { return }
        finishLocation("定位失败 · \(error.localizedDescription)", discard: true)
    }

    private func finishLocation(_ message: String, discard: Bool) {
        locationTimer?.cancel()
        locationTimer = nil
        locationManager.stopUpdatingLocation()
        locationWindow = nil
        if discard { locationSamples.removeAll() }
        sampling = false
        locationStatus = message
        runScan()
    }

    private func stopNetwork() {
        networkID = nil
        networkTask?.cancel()
        networkTask = nil
        live = nil
        networking = false
        networkStatus = "未执行"
    }

    func runLiveNetworkProbe() {
        guard !networking else { return }
        do {
            let target = try config.httpsTarget()
            stopNetwork()
            let id = UUID()
            networkID = id
            networking = true
            networkStatus = "正在检查 \(target.host ?? "")"
            networkTask = LiveNetworkProbe(target: target, pin: config.certificatePin) { [weak self] result in
                Task { @MainActor [weak self] in
                    guard let self, self.networkID == id else { return }
                    self.networkID = nil
                    self.networkTask = nil
                    self.networking = false
                    self.live = result
                    self.networkStatus = result.summary
                    self.runScan()
                }
            }.start()
        } catch {
            networkStatus = (error as? ProbeError)?.reason ?? "配置无效"
        }
    }

    func runBiometry() {
        guard !authenticating else { return }
        biometry = nil
        authenticating = true
        biometryStatus = "等待生物识别授权"
        authTask = Task {
            let result = await Task.detached(priority: .userInitiated) { Self.challenge() }.value
            guard !Task.isCancelled else { return }
            authenticating = false
            biometry = result
            biometryStatus = result.summary
            runScan()
        }
    }

    nonisolated private static func challenge() -> ActiveSample {
        let context = LAContext()
        defer { context.invalidate() }
        guard SecureEnclave.isAvailable, context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else {
            return ActiveSample(.unavailable, "未设置生物识别或安全隔区不可用")
        }
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                           [.privateKeyUsage, .biometryCurrentSet], nil) else {
            return ActiveSample(.errorAPI, "无法设置生物识别访问控制")
        }
        do {
            context.localizedReason = "确认使用本次临时密钥完成设备自检"
            let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access, authenticationContext: context)
            let nonce = Data(UUID().uuidString.utf8)
            let proof = try key.signature(for: nonce)
            guard key.publicKey.isValidSignature(proof, for: nonce) else {
                return ActiveSample(.errorAPI, "挑战验签失败，请重试")
            }
            return ActiveSample(.clean, "生物识别授权、签名与本地验签完成")
        } catch {
            return ActiveSample(.unavailable, "认证取消、未成功或硬件签名不可用")
        }
    }

    func runWebProbe() {
        guard !webRunning else { return }
        web = nil
        webRunning = true
        webStatus = "正在检查本地空白页面"
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .nonPersistent()
        let view = WKWebView(frame: .zero, configuration: configuration)
        webView = view
        webTimer = Task { [weak self, weak view] in
            try? await Task.sleep(nanoseconds: 5_000_000_000)
            guard !Task.isCancelled, let self, let view, self.webView === view else { return }
            self.finishWeb(ActiveSample(.errorAPI, "WebView 超时"))
        }
        let script = """
        (() => JSON.stringify({
            webdriver: !!navigator.webdriver,
            timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone || '',
            fetchNative: Function.prototype.toString.call(window.fetch).includes('[native code]'),
            xhrNative: Function.prototype.toString.call(window.XMLHttpRequest).includes('[native code]')
        }))()
        """
        view.evaluateJavaScript(script) { [weak self, weak view] object, error in
            guard let self, let view, self.webView === view else { return }
            guard error == nil, let string = object as? String else {
                self.finishWeb(ActiveSample(.errorAPI, "无法执行 WebView 脚本"))
                return
            }
            self.finishWeb(ActiveSample(.observation, "已取得 JS 样本，详见 VM-13", data: Data(string.utf8)))
        }
    }

    private func finishWeb(_ sample: ActiveSample) {
        webTimer?.cancel()
        webTimer = nil
        webView?.stopLoading()
        webView = nil
        web = sample
        webStatus = sample.summary
        webRunning = false
        runScan()
    }
}
