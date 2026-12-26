import Foundation
import CoreLocation
import UIKit

// UIKit access is confined to the main actor. Multiple checks share the same readings.
struct DeviceUIState: Sendable {
    let isPhone, captured, switchControl, assistiveTouch, voiceOver, guidedAccess: Bool
    let screens, nativeWidth, nativeHeight, maxFPS: Int
    let scale, safeTop, safeBottom, pointWidth, pointHeight, uiScale: Double
    let sceneCapture, gamut, bounds, nativeBounds: String
    let batteryState: UIDevice.BatteryState
    let batteryLevel: Float
    let availableSchemes: Set<String>
    let elapsedUs: UInt64

    @MainActor init() {
        let started = DispatchTime.now().uptimeNanoseconds
        let device = UIDevice.current
        isPhone = device.userInterfaceIdiom == .phone
        let monitoring = device.isBatteryMonitoringEnabled
        device.isBatteryMonitoringEnabled = true
        batteryLevel = device.batteryLevel
        batteryState = device.batteryState
        device.isBatteryMonitoringEnabled = monitoring
        let sc = UIScreen.main
        captured = sc.isCaptured
        screens = UIScreen.screens.count
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        let window = scenes.flatMap(\.windows).first(where: \.isKeyWindow) ?? UIApplication.shared.delegate?.window ?? nil
        if #available(iOS 17.0, *), let ws = window?.windowScene {
            sceneCapture = String(ws.traitCollection.sceneCaptureState.rawValue)
        } else { sceneCapture = "n/a" }
        safeTop = Double(window?.safeAreaInsets.top ?? 0)
        safeBottom = Double(window?.safeAreaInsets.bottom ?? 0)
        bounds = NSCoder.string(for: sc.bounds)
        nativeBounds = NSCoder.string(for: sc.nativeBounds)
        nativeWidth = Int(min(sc.nativeBounds.width, sc.nativeBounds.height).rounded())
        nativeHeight = Int(max(sc.nativeBounds.width, sc.nativeBounds.height).rounded())
        scale = Double(sc.nativeScale)
        pointWidth = Double(sc.bounds.width)
        pointHeight = Double(sc.bounds.height)
        uiScale = Double(sc.scale)
        maxFPS = sc.maximumFramesPerSecond
        gamut = sc.traitCollection.displayGamut == .P3 ? "P3" : "sRGB"
        switchControl = UIAccessibility.isSwitchControlRunning
        assistiveTouch = UIAccessibility.isAssistiveTouchRunning
        voiceOver = UIAccessibility.isVoiceOverRunning
        guidedAccess = UIAccessibility.isGuidedAccessEnabled
        let schemes = Set(JailbreakDetector.jbSchemes + TrollStoreDetector.trollSchemes + ["apple-magnifier://"])
        availableSchemes = Set(schemes.filter { scheme in
            guard let url = URL(string: scheme) else { return false }
            return UIApplication.shared.canOpenURL(url)
        })
        elapsedUs = NativeJSON.elapsedUs(since: started)
    }
}

struct ScanInput: Sendable {
    let ui: DeviceUIState
    let id: UUID
    let config: ScanConfig
    let systemVersion: String
    let protectedData: Bool
    let locations: [CLLocation]
    let locationAuthorized: Bool
    let live: LiveResult?
    let attest: AttestationSample?
    let managedChallenge: ManagedChallenge?
    let web: ActiveSample?
    let biometry: ActiveSample?
    let stats: InteractionStatsSnapshot
}

// Constructed and consumed on the same worker. Untyped native JSON never crosses actors.
public struct DetectorContext {
    let ui: DeviceUIState
    let attest: AttestationSample?
    let managedChallenge: ManagedChallenge?
    let history: HistoryState
    let stats: InteractionStatsSnapshot
    let isSimulator: Bool
    let isMac: Bool
    let goldenManifest: GoldenManifest?
    let dyld, environ, hwSysctl, sysreg, mg, csops, mounts, ports: ProbeSample
    let carrierEntitlementKeys: [String]
    let entitlementsReadable: Bool
    let systemVersion: String
    let protectedData: Bool
    let locationAuthorized: Bool
    let locationSamples: [CLLocation]
    var lastLocation: CLLocation? { locationSamples.last }
    let lastWebViewProbe: [String: Any]?
    let web: ActiveSample?
    let biometry: ActiveSample?

    func hasCarrierEntitlement(_ key: String) -> Bool { carrierEntitlementKeys.contains(key) }

    var sharedProbeUs: [String: UInt64] {
        ["UIKit": ui.elapsedUs, "dyld": dyld.durationUs, "environ": environ.durationUs, "hwSysctl": hwSysctl.durationUs,
         "sysreg": sysreg.durationUs, "mobileGestalt": mg.durationUs, "csops": csops.durationUs,
         "mounts": mounts.durationUs, "ports": ports.durationUs]
    }

    init(_ input: ScanInput) {
        #if targetEnvironment(simulator)
        isSimulator = true
        #else
        isSimulator = false
        #endif
        isMac = ProcessInfo.processInfo.isiOSAppOnMac || ProcessInfo.processInfo.isMacCatalystApp
        ui = input.ui
        attest = input.attest
        managedChallenge = input.managedChallenge
        history = HistoryVault.load(protectedData: input.protectedData)
        stats = input.stats
        systemVersion = input.systemVersion
        protectedData = input.protectedData
        locationAuthorized = input.locationAuthorized
        locationSamples = input.locationAuthorized ? input.locations : []
        biometry = input.biometry
        web = input.web
        lastWebViewProbe = input.web?.data.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
        goldenManifest = GoldenManifest.loadFromBundle()
        dyld = ProbeSample {
            let data = try NativeJSON.consume(env_dyld_audit_json(Bundle.main.bundlePath),
                requiring: ["dyld_count", "task_dyld_ok", "task_dyld_count", "count_mismatch", "suspicious",
                            "has_developer_image", "unwhitelisted", "hook_symbols"])
            guard let count = data["dyld_count"] as? Int, count > 0,
                  data["suspicious"] is [String], data["unwhitelisted"] is [String] else {
                throw ProbeError("镜像列表无有效数据")
            }
            return data
        }
        environ = ProbeSample {
            let data = try NativeJSON.consume(env_environ_scan_json(), requiring: ["entries", "hit_count"])
            guard let entries = data["entries"] as? [String], entries.count == data["hit_count"] as? Int else {
                throw ProbeError("环境变量列表不完整")
            }
            return data
        }
        hwSysctl = ProbeSample {
            try NativeJSON.consume(env_hardware_sysctl_json(), requiring: [
                "hw_machine", "hw_model", "memsize", "ncpu", "osversion", "osrelease", "uname_machine",
                "l1icachesize", "l1dcachesize", "l2cachesize", "physicalcpu", "logicalcpu",
                "pagesize", "cachelinesize", "p_cores", "e_cores", "features", "kern_version", "mach_freq_hz"
            ])
        }
        sysreg = ProbeSample { try NativeJSON.consume(env_arm64_sysreg_probe_json(), requiring: ["cntfrq_ok", "cntfrq"]) }
        mg = ProbeSample {
            try NativeJSON.consume(env_mobilegestalt_probe_json(), requiring: ["answers", "got_count", "plist_readable"])
        }
        csops = ProbeSample {
            try NativeJSON.consume(env_csops_audit_json(), requiring: ["raw_ok", "raw_status", "libc_ok",
                "libc_status", "ent_ok", "ent_xml", "cdhash_ok", "cdhash", "mismatch"])
        }
        if csops.data["ent_ok"] as? Bool == true, let xml = csops.data["ent_xml"] as? String,
           let dict = (try? PropertyListSerialization.propertyList(from: Data(xml.utf8), format: nil)) as? [String: Any] {
            entitlementsReadable = true
            carrierEntitlementKeys = dict.compactMap { ($1 as? Bool) == false ? nil : $0 }.sorted()
        } else {
            entitlementsReadable = false
            carrierEntitlementKeys = []
        }
        let notDevice = isSimulator || isMac
        mounts = ProbeSample {
            guard !notDevice else { throw ProbeError("仅适用于 iOS 设备", .notApplicable) }
            return try ProbeValidation.mounts(NativeJSON.consume(env_mounts_audit_json(), requiring: ["root_seen", "count", "root_ro", "root_snapshot", "anomalous_count"]))
        }
        ports = ProbeSample {
            let data = try NativeJSON.consume(env_local_ports_probe_json(80), requiring: ["open_count", "confirmed_count", "unknown_count", "ports"])
            guard let rows = data["ports"] as? [[String: Any]], rows.count == data["open_count"] as? Int else {
                throw ProbeError("回环服务统计不完整")
            }
            return data
        }
    }
}

enum ScanWorker {
    static func perform(_ input: ScanInput) -> ScanOutcome? {
        guard !Task.isCancelled else { return nil }
        let context = DetectorContext(input)
        let config = input.config
        var carrier = CarrierProfile()
        var hardware = HardwareSnapshot()
        var rows: [CheckResult] = []
        guard !Task.isCancelled else { return nil }
        rows += JailbreakDetector.runAll(config: config, context: context)
        rows += HardwareDetector.runAll(config: config, context: context, snapshot: &hardware)
        guard !Task.isCancelled else { return nil }
        rows += RuntimeDetector.runAll(config: config, context: context, carrier: &carrier)
        let distribution = TrollStoreDetector.runAll(config: config, context: context, carrier: &carrier)
        rows.append(RuntimeDetector.externalManifest(config: config, carrier: carrier))
        rows += distribution
        rows += OSIntegrityDetector.runAll(config: config, context: context, carrier: carrier, snapshot: &hardware)
        guard !Task.isCancelled else { return nil }
        rows += NetworkProxyDetector.runAll(config: config, live: input.live, attestation: input.attest)
        rows += VirtualizationDetector.runAll(context: context, stats: input.stats)
        rows += AutomationDetector.runAll(context: context, stats: input.stats)
        let reading = DeviceReading(hardware)
        let eligible = context.history.mayEnroll && DeviceHistoryDetector.eligible(reading, prior: rows)
        rows += DeviceHistoryDetector.runAll(state: context.history, reading: reading, eligible: eligible)
        rows += SelfIntegrityDetector.runAll(priorResults: rows, config: config, carrier: carrier)
        guard !Task.isCancelled else { return nil }
        var outcome = ReportExporter.finalize(rows, scanID: input.id, config: config, carrier: carrier,
            hardware: hardware, sharedProbeUs: context.sharedProbeUs, protectedData: input.protectedData)
        outcome.historyState = context.history
        outcome.reading = reading
        outcome.canEnroll = eligible && outcome.report.coverage.validIDs &&
            rows.filter { ["SELF-01", "SELF-08"].contains($0.id) && $0.status == .clean }.count == 2
        return outcome
    }
}
