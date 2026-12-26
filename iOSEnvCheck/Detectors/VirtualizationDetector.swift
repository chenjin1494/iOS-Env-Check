import Foundation
import UIKit
import CoreLocation
import AVFoundation
import CoreMotion

public enum VirtualizationDetector {
    public static func runAll(context: DetectorContext, stats: InteractionStatsSnapshot) -> [CheckResult] {
        var out: [CheckResult] = []
        out.append(.run("VM-01", "Xcode iOS Simulator 检测", inputs: [context.hwSysctl]) { try checkVM01Simulator(context: context) })
        out.append(.run("VM-02", "iOS App on Mac / Mac Catalyst", inputs: [context.hwSysctl]) { try checkVM02iOSOnMac(context: context) })
        out.append(.run("VM-03", "虚拟机 / Hypervisor (Corellium/QEMU/vphone)", inputs: [context.hwSysctl]) { try checkVM03Hypervisor(context: context) })
        out.append(.run("VM-04", "云真机 / 真机矩阵农场综合特征") { try checkVM04CloudPhone(context: context, stats: stats) })
        out.append(.run("VM-05", "模拟定位官方标志 (CLLocationSourceInformation)") { try checkVM05SimulatedLocation(context: context) })
        out.append(.run("VM-06", "定位运动学与多源物理矛盾") { try checkVM06LocationKinematics(context: context) })
        out.append(.run("VM-07", "改机指纹多通道交叉对账", inputs: [context.hwSysctl, context.mg]) { try checkVM07SpoofedFingerprintCrossCheck(context: context) })
        out.append(.run("VM-08", "摄像头设备枚举") { try checkVM08VirtualCamera(context: context) })
        out.append(.run("VM-09", "当前音频输入路由") { try checkVM09AudioInput(context: context) })
        out.append(.run("VM-10", "CoreMotion MEMS 热噪声与 1g 校验") { try checkVM10CoreMotionNoise(context: context, stats: stats) })
        out.append(.run("VM-11", "生物识别与 SEP 签名挑战") { try checkVM11BiometrySEP(context: context) })
        out.append(.run("VM-12", "屏幕视口与时间上下文复核") { try checkVM12Viewport(context: context) })
        out.append(.run("VM-13", "WKWebView / JS 环境一致性探测") { try checkVM13WebViewProbe(context: context) })
        return out
    }

    private static func checkVM01Simulator(context: DetectorContext) throws -> CheckResult {
        let env = ProcessInfo.processInfo.environment
        let simKeys = ["SIMULATOR_DEVICE_NAME", "SIMULATOR_ROOT", "SIMULATOR_RUNTIME_VERSION", "SIMULATOR_UDID", "SIMULATOR_HOST_HOME"]
        let hitKeys = simKeys.filter { env[$0] != nil }
        let pathHit = Bundle.main.bundlePath.contains("/CoreSimulator/")
        let archHit = {
            let m = (context.hwSysctl.data["hw_machine"] as? String) ?? ""
            return m == "x86_64" || m == "i386"
        }()
        let hit = context.isSimulator || !hitKeys.isEmpty || pathHit || archHit
        return CheckResult(
            id: "VM-01", title: "Xcode iOS Simulator 检测", category: .virtualizationSpoof,
            status: hit ? .hit : .clean, strength: hit ? .critical : .info,
            score: hit ? 90 : 0, confidence: 0.99, layer: "Public / LowLevel",
            summary: hit ? "运行在 Xcode iOS Simulator 中" : "非 Xcode 模拟器",
            evidence: ["sim_env": hitKeys.joined(separator: ","), "path_hit": "\(pathHit)", "arch_hit": "\(archHit)"],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkVM02iOSOnMac(context: DetectorContext) throws -> CheckResult {
        let onMac = ProcessInfo.processInfo.isiOSAppOnMac
        let catalyst = ProcessInfo.processInfo.isMacCatalystApp
        let model = (context.hwSysctl.data["hw_model"] as? String) ?? ""
        let macModel = model.hasPrefix("Mac")
        let hit = onMac || catalyst || macModel
        return CheckResult(
            id: "VM-02", title: "iOS App on Mac / Mac Catalyst", category: .virtualizationSpoof,
            status: hit ? .hit : .clean, strength: hit ? .medium : .info,
            score: hit ? 20 : 0, confidence: 0.99, layer: "Public",
            summary: hit ? "应用运行在 macOS (Designed for iPad / Catalyst)" : "非 macOS 桌面兼容层",
            evidence: ["is_ios_on_mac": "\(onMac)", "is_catalyst": "\(catalyst)", "hw_model": model],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkVM03Hypervisor(context: DetectorContext) throws -> CheckResult {
        let hvPresent = (context.hwSysctl.data["hv_vmm_present"] as? Int) ?? 0
        let hvKeyOk = (context.hwSysctl.data["hv_vmm_key_ok"] as? Bool) ?? false
        let kv = ((context.hwSysctl.data["kern_version"] as? String) ?? "").lowercased()
        let badTok = ["qemu", "virtio", "corellium", "paravirt", "hypervisor", "vma2"].first { kv.contains($0) }
        let hit = (hvKeyOk && hvPresent != 0) || badTok != nil
        return CheckResult(
            id: "VM-03", title: "虚拟机 / Hypervisor (Corellium/QEMU/vphone)", category: .virtualizationSpoof,
            status: hit ? .hit : .clean, strength: hit ? .critical : .info,
            score: hit ? 95 : 0, confidence: 0.97, layer: "LowLevel / Public",
            summary: hit ? "检测到 Hypervisor 标志或虚拟化内核特征" : "未发现 Hypervisor/QEMU/Corellium 标志",
            evidence: ["hv_vmm_key_ok": "\(hvKeyOk)", "hv_vmm_present": "\(hvPresent)", "kern_hit": badTok ?? ""],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkVM04CloudPhone(context: DetectorContext, stats: InteractionStatsSnapshot) throws -> CheckResult {
        let captured = context.ui.captured, multiScreen = context.ui.screens > 1
        let fullCharging = context.ui.batteryState == .charging || context.ui.batteryState == .full
        guard stats.couplingSamples >= 12 else { throw ProbeError("至少需要 12 组触控与运动样本", .insufficientData) }
        let decoupled = stats.couplingRatio < 1.03
        let signals = (captured ? 1 : 0) + (multiScreen ? 1 : 0) + (decoupled ? 1 : 0) + (fullCharging ? 1 : 0)
        let hit = signals >= 3
        return CheckResult(
            id: "VM-04", title: "云真机 / 真机矩阵农场综合特征", category: .virtualizationSpoof,
            status: .observation, strength: .info,
            score: 0, confidence: 0.50, layer: "Public+Perm / Opt-Server",
            summary: hit ? "多项上下文同时出现，投屏或充电也可能产生相同现象" : "未达云真机复合告警阈值（\(signals)/4 弱特征）",
            evidence: ["captured": "\(captured)", "multi_screen": "\(multiScreen)", "full_charging": "\(fullCharging)", "motion_decoupled": "\(decoupled)"],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkVM05SimulatedLocation(context: DetectorContext) throws -> CheckResult {
        guard context.locationAuthorized else { throw ProbeError("未获定位权限", .skippedPermission) }
        guard let loc = context.lastLocation else { throw ProbeError("请在工具页采集有效定位", .insufficientData) }
        guard let source = loc.sourceInformation else { throw ProbeError("系统未提供定位来源", .unavailable) }
        let simSoft = source.isSimulatedBySoftware
        let simAcc = source.isProducedByAccessory
        let hit = simSoft
        return CheckResult(
            id: "VM-05", title: "模拟定位官方标志 (CLLocationSourceInformation)", category: .virtualizationSpoof,
            status: hit ? .hit : .clean,
            strength: simSoft ? .strong : .info,
            score: simSoft ? 55 : 0, confidence: 0.99, layer: "Public+Perm",
            summary: simSoft ? "系统确认定位为软件模拟 (Fake GPS/GPX/DVT)" : (simAcc ? "定位来自外置配件 GPS" : "系统定位来源正常"),
            evidence: ["simulated_by_software": "\(simSoft)", "produced_by_accessory": "\(simAcc)", "h_acc": String(format: "%.2f", loc.horizontalAccuracy)],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkVM06LocationKinematics(context: DetectorContext) throws -> CheckResult {
        guard context.locationAuthorized else { throw ProbeError("未获定位权限", .skippedPermission) }
        let locs = context.locationSamples.filter { $0.horizontalAccuracy <= 100 }
        var speeds: [Double] = []
        for (first, next) in zip(locs, locs.dropFirst()) {
            let dt = next.timestamp.timeIntervalSince(first.timestamp)
            guard dt >= 0.5 else { continue }
            let distance = next.distance(from: first) - first.horizontalAccuracy - next.horizontalAccuracy
            speeds.append(max(distance, 0) / dt)
        }
        guard let maxSpeed = speeds.max() else {
            throw ProbeError("至少需要两个精度在 100 米内且间隔 ≥0.5 秒的位置点", .insufficientData)
        }
        let hit = maxSpeed > 350.0
        return CheckResult(
            id: "VM-06", title: "相邻定位速度与精度", category: .virtualizationSpoof,
            status: hit ? .hit : .clean, strength: hit ? .medium : .info,
            score: hit ? 25 : 0, confidence: 0.7, layer: "Public+Perm",
            summary: hit ? "扣除定位误差后仍出现大幅跳变，建议复测" : "有效定位点未见大幅跳变",
            evidence: ["pairs": "\(speeds.count)", "max_speed_lower_bound_mps": String(format: "%.1f", maxSpeed)],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkVM07SpoofedFingerprintCrossCheck(context: DetectorContext) throws -> CheckResult {
        let sysMachine = (context.hwSysctl.data["hw_machine"] as? String) ?? ""
        let unameMach = (context.hwSysctl.data["uname_machine"] as? String) ?? ""
        let idCC = try NativeJSON.consume(env_crosscheck_identity_syscalls_json(), requiring: ["svc_available", "mismatch", "raw_machine"])
        let rawMach = (idCC["raw_machine"] as? String) ?? ""
        let mgProd = ((context.mg.data["answers"] as? [String: String])?["ProductType"]) ?? ""

        guard !sysMachine.isEmpty, !unameMach.isEmpty || !rawMach.isEmpty || !mgProd.isEmpty else {
            throw ProbeError("可用的独立机型通道不足", .insufficientData)
        }
        var mismatches: [String] = []
        if !sysMachine.isEmpty && !unameMach.isEmpty && sysMachine != unameMach {
            mismatches.append("sysctl:\(sysMachine)!=uname:\(unameMach)")
        }
        if !sysMachine.isEmpty && !rawMach.isEmpty && sysMachine != rawMach {
            mismatches.append("sysctl:\(sysMachine)!=svc:\(rawMach)")
        }
        if !sysMachine.isEmpty && !mgProd.isEmpty && sysMachine != mgProd {
            mismatches.append("sysctl:\(sysMachine)!=MG:\(mgProd)")
        }
        return CheckResult(
            id: "VM-07", title: "改机指纹多通道交叉对账", category: .virtualizationSpoof,
            status: mismatches.isEmpty ? .clean : .hit, strength: mismatches.isEmpty ? .info : .critical,
            score: mismatches.isEmpty ? 0 : 90, confidence: 0.99, layer: "Public / LowLevel",
            summary: mismatches.isEmpty ? "已取得的机型读数相符" : "多通道设备指纹相互矛盾，疑有改机 Hook",
            evidence: ["mismatches": mismatches.joined(separator: "; "), "sysctl": sysMachine, "uname": unameMach, "svc": rawMach, "mg": mgProd],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkVM08VirtualCamera(context: DetectorContext) throws -> CheckResult {
        guard !context.isSimulator, !context.isMac else { throw ProbeError("仅适用于 iOS 设备", .notApplicable) }
        let session = AVCaptureDevice.DiscoverySession(
            deviceTypes: [.builtInWideAngleCamera, .builtInUltraWideCamera, .builtInTelephotoCamera, .builtInTrueDepthCamera],
            mediaType: .video, position: .unspecified
        )
        let names = session.devices.map { "\($0.localizedName)(\($0.position == .front ? "F" : "B"))" }
        guard !names.isEmpty else { throw ProbeError("未枚举到镜头，请检查设备及系统限制", .unavailable) }
        return .note("VM-08", "摄像头设备枚举", .observation, "枚举到 \(names.count) 个摄像头，未采集图像",
                     evidence: ["devices": names.joined(separator: ", ")])
    }

    private static func checkVM09AudioInput(context: DetectorContext) throws -> CheckResult {
        let inputs = AVAudioSession.sharedInstance().currentRoute.inputs.map { "\($0.portType.rawValue):\($0.portName)" }
        guard !inputs.isEmpty else { throw ProbeError("当前没有活动的输入路由，未启动录音", .unavailable) }
        let bad = inputs.filter { let l = $0.lowercased(); return l.contains("virtual") || l.contains("loopback") || l.contains("blackhole") }
        return CheckResult(
            id: "VM-09", title: "当前音频输入路由", category: .virtualizationSpoof,
            status: bad.isEmpty ? .clean : .hit, strength: bad.isEmpty ? .info : .weak,
            score: bad.isEmpty ? 0 : 5, confidence: 0.86, layer: "Public+Perm",
            summary: bad.isEmpty ? "当前路由未见已知虚拟输入名称，未采集音频" : "检测到可疑虚拟音频输入设备",
            evidence: ["inputs": inputs.joined(separator: "; "), "suspicious": bad.joined(separator: "; ")],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkVM10CoreMotionNoise(context: DetectorContext, stats: InteractionStatsSnapshot) throws -> CheckResult {
        if context.isSimulator || context.isMac {
            return CheckResult(
                id: "VM-10", title: "CoreMotion MEMS 热噪声与 1g 校验", category: .virtualizationSpoof,
                status: .notApplicable, strength: .info, score: 0, confidence: 0.5, layer: "Public",
                summary: "模拟器/Mac 环境跳过 MEMS 校验", evidence: [:], timestampMs: NativeJSON.nowMs()
            )
        }
        guard stats.motionSamples >= 15 else {
            return CheckResult(
                id: "VM-10", title: "CoreMotion MEMS 热噪声与 1g 校验", category: .virtualizationSpoof,
                status: .insufficientData, strength: .info, score: 0, confidence: 0.5, layer: "Public",
                summary: "运动样本积累中（当前 \(stats.motionSamples) 帧，请稍候重扫）",
                evidence: ["samples": "\(stats.motionSamples)"], timestampMs: NativeJSON.nowMs()
            )
        }
        let zeroAccel = stats.accelMagnitudeMean < 0.05
        let badG = stats.accelMagnitudeMean < 0.75 || stats.accelMagnitudeMean > 1.35
        let deadNoise = stats.accelStdDevMax == 0.0 || stats.accelExactRepeatCount > stats.motionSamples / 2
        let hit = zeroAccel || badG || deadNoise
        return CheckResult(
            id: "VM-10", title: "CoreMotion MEMS 热噪声与 1g 校验", category: .virtualizationSpoof,
            status: hit ? .hit : .clean, strength: (zeroAccel || deadNoise) ? .strong : (hit ? .medium : .info),
            score: (zeroAccel || deadNoise) ? 60 : (hit ? 25 : 0), confidence: 0.9, layer: "Public",
            summary: hit ? "加速度计缺失噪声、全零或偏离 1g" : "MEMS 加速度模长与热噪声特征正常",
            evidence: [
                "samples": "\(stats.motionSamples)",
                "accel_mag_mean": String(format: "%.4f", stats.accelMagnitudeMean),
                "accel_std_max": String(format: "%.6f", stats.accelStdDevMax),
                "exact_repeats": "\(stats.accelExactRepeatCount)"
            ],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkVM11BiometrySEP(context: DetectorContext) throws -> CheckResult {
        guard let sample = context.biometry else { throw ProbeError("请在工具页主动验证，结果保留 60 秒", .notRun) }
        return .note("VM-11", "生物识别与 SEP 签名挑战", sample.status, sample.summary,
                     evidence: ["sampled_at": ISO8601DateFormatter().string(from: sample.timestamp)], layer: "Public+Perm")
    }

    private static func checkVM12Viewport(context: DetectorContext) throws -> CheckResult {
        let screenBounds = context.ui.bounds, nativeBounds = context.ui.nativeBounds
        return CheckResult(
            id: "VM-12", title: "屏幕视口与时间上下文复核", category: .virtualizationSpoof,
            status: .observation, strength: .info, score: 0, confidence: 0.75, layer: "Public",
            summary: "已记录视口几何（时间一致性详见 OS-07）",
            evidence: ["bounds": screenBounds, "native_bounds": nativeBounds],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkVM13WebViewProbe(context: DetectorContext) throws -> CheckResult {
        if let sample = context.web, sample.status == .errorAPI { throw ProbeError(sample.summary) }
        guard let js = context.lastWebViewProbe else {
            return CheckResult(
                id: "VM-13", title: "WKWebView / JS 环境一致性探测", category: .virtualizationSpoof,
                status: .notRun, strength: .info, score: 0, confidence: 0.5, layer: "Public",
                summary: "尚未执行 WebView JS 探针（可在工具页点击触发）",
                evidence: [:], timestampMs: NativeJSON.nowMs()
            )
        }
        guard let webdriver = js["webdriver"] as? Bool, let fetchNative = js["fetchNative"] as? Bool,
              let xhrNative = js["xhrNative"] as? Bool, let jsTZ = js["timeZone"] as? String,
              !jsTZ.isEmpty else { throw ProbeError("WebView 返回字段不完整") }
        let tzMismatch = TimeZone(identifier: jsTZ)?.secondsFromGMT() != TimeZone.current.secondsFromGMT()
        let hit = webdriver || !fetchNative || !xhrNative
        return CheckResult(
            id: "VM-13", title: "WKWebView / JS 环境一致性探测", category: .virtualizationSpoof,
            status: hit ? .hit : (tzMismatch ? .observation : .clean), strength: hit ? .medium : .info,
            score: hit ? 25 : 0, confidence: 0.75, layer: "Public",
            summary: hit ? "WebView 出现 webdriver 或非原生 API 标记" : (tzMismatch ? "JS 时区偏移与系统不同，需核对设置" : "已检查的 JS 属性未见异常"),
            evidence: js.mapValues { "\($0)" }.merging([
                "sampled_at": context.web.map { ISO8601DateFormatter().string(from: $0.timestamp) } ?? ""
            ]) { _, new in new }, timestampMs: NativeJSON.nowMs()
        )
    }
}
