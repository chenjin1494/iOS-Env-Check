import Foundation
import UIKit
import Metal
import Security
import CryptoKit
import DeviceCheck
import CoreMotion
import CoreHaptics
import CoreNFC
import CoreTelephony
import AVFoundation
import LocalAuthentication

public enum HardwareDetector {
    public static func runAll(config: ScanConfig, context: DetectorContext, snapshot: inout HardwareSnapshot) -> [CheckResult] {
        var out: [CheckResult] = []
        let hw = context.hwSysctl.data
        let sysreg = context.sysreg.data

        snapshot.hwMachine = (hw["hw_machine"] as? String) ?? ""
        snapshot.hwModel = (hw["hw_model"] as? String) ?? ""
        snapshot.marketingName = DeviceSpecs.table[snapshot.hwMachine]?.marketingName ?? snapshot.hwMachine
        snapshot.osVersion = context.systemVersion
        snapshot.buildVersion = (hw["osversion"] as? String) ?? ""
        snapshot.darwinRelease = (hw["osrelease"] as? String) ?? ""
        snapshot.kernVersion = (hw["kern_version"] as? String) ?? ""
        snapshot.memBytes = (hw["memsize"] as? NSNumber)?.uint64Value ?? 0
        snapshot.pageSize = (hw["pagesize"] as? NSNumber)?.uint64Value ?? 0
        snapshot.cacheLineSize = (hw["cachelinesize"] as? NSNumber)?.uint64Value ?? 0
        snapshot.ncpu = (hw["ncpu"] as? Int) ?? 0
        snapshot.pCores = (hw["p_cores"] as? Int) ?? -1
        snapshot.eCores = (hw["e_cores"] as? Int) ?? -1
        snapshot.machFreqHz = (hw["mach_freq_hz"] as? Double) ?? 0
        snapshot.cntfrqHz = (sysreg["cntfrq"] as? NSNumber)?.uint64Value ?? 0

        out.append(.run("HW-01", "Apple App Attest 硬件信任根", inputs: [context.csops]) { try checkHW01AppAttest(config: config, context: context) })
        out.append(.run("HW-02", "Secure Enclave (SEP) 硬件密钥能力") { try checkHW02SEP(context: context) })
        out.append(.run("HW-03", "机型、主板、内存与 CPU 规格", inputs: [context.hwSysctl]) { try checkHW03SpecsMatrix(context: context) })
        out.append(.run("HW-04", "ARM64 时钟一致性与指令集", inputs: [context.hwSysctl, context.sysreg]) { try checkHW04SysregAndISA(context: context) })
        out.append(.run("HW-05", "kern.bootargs 异常暴露与调试参数") { try checkHW05Bootargs(snapshot: &snapshot) })
        out.append(.run("HW-06", "IOKit / IORegistry 平台与驱动探测") { try checkHW06IOKit(snapshot: &snapshot) })
        out.append(.run("HW-07", "Metal GPU 栈能力与驱动名称") { try checkHW07MetalGPU(context: context, snapshot: &snapshot) })
        out.append(.run("HW-08", "显示屏分辨率/色域/刷新率/安全区") { try checkHW08Display(context: context, snapshot: &snapshot) })
        out.append(.run("HW-09", "专有外设与传感器生态核验", inputs: [context.hwSysctl]) { try checkHW09Peripherals(context: context, snapshot: &snapshot) })
        out.append(.run("HW-10", "iOS 版本 ↔ Build ↔ Darwin 内核映射", inputs: [context.hwSysctl]) { try checkHW10VersionDarwinMap(context: context) })
        out.append(.run("HW-11", "电池与热状态驱动真实性") { try checkHW11BatteryThermal(context: context) })
        out.append(.run("HW-12", "Data Protection / Keychain 硬件语义") { try checkHW12DataProtection(context: context) })
        out.append(.run("HW-13", "工程机 / 内部固件 / Dev-Fused 探测", inputs: [context.hwSysctl, context.mg]) { try checkHW13EngineeringDevice(context: context) })
        out.append(.run("HW-14", "存储 SKU 档位与改码补偿检查") { try checkHW14StorageAndMod(context: context, snapshot: &snapshot) })
        out.append(.run("HW-15", "机型规格库覆盖", inputs: [context.hwSysctl]) { try FactoryChecks.coverage(context) })
        out.append(.run("HW-16", "芯片平台与板号", inputs: [context.hwSysctl]) { try FactoryChecks.chip(context) })
        out.append(.run("HW-17", "CPU 缓存层级", inputs: [context.hwSysctl]) { try FactoryChecks.caches(context) })
        out.append(.run("HW-18", "CPU 指令集能力", inputs: [context.hwSysctl]) { try FactoryChecks.instructionSet(context) })
        out.append(.run("HW-19", "容量、内存与 CPU 组合", inputs: [context.hwSysctl]) { try FactoryChecks.combination(context, snapshot) })
        out.append(.run("HW-20", "Metal GPU Family", inputs: [context.hwSysctl]) { try FactoryChecks.family(context, snapshot) })
        out.append(.run("HW-21", "GPU 硬件能力上限", inputs: [context.hwSysctl]) { try FactoryChecks.gpuLimit(context, snapshot) })
        out.append(.run("HW-22", "蜂窝基带与机型", inputs: [context.hwSysctl]) { try FactoryChecks.modem(context) })
        out.append(.run("HW-23", "屏幕缩放与分辨率", inputs: [context.hwSysctl]) { try FactoryChecks.display(context) })
        let cameras = CameraInventory()
        out.append(.run("HW-24", "后摄数量与镜头组合", inputs: [context.hwSysctl]) { try FactoryChecks.cameras(context, cameras, &snapshot) })
        out.append(.run("HW-25", "LiDAR 硬件", inputs: [context.hwSysctl]) { try FactoryChecks.depth(context, cameras, lidar: true) })
        out.append(.run("HW-26", "TrueDepth 硬件", inputs: [context.hwSysctl]) { try FactoryChecks.depth(context, cameras, lidar: false) })
        out.append(.run("HW-27", "运动传感器组合", inputs: [context.hwSysctl]) { try FactoryChecks.motion(context) })
        out.append(.run("HW-28", "视频编解码硬件", inputs: [context.hwSysctl]) { try FactoryChecks.video(context) })
        out.append(.run("HW-29", "接口与外设能力", inputs: [context.hwSysctl]) { try FactoryChecks.accessories(context) })
        out.append(.run("HW-30", "硬件参数长期稳定性") { try DeviceHistoryDetector.historySummary("HW-30", title: "硬件参数长期稳定性", state: context.history, current: DeviceReading(snapshot), previous: false) })
        out.append(.run("HW-31", "重复采样一致性", inputs: [context.hwSysctl]) { try FactoryChecks.repeatability(context, snapshot) })
        out.append(.run("HW-32", "电源与热状态对性能的影响") { try FactoryChecks.energy(context) })
        out.append(.run("HW-33", "部件与维修记录辅助核验") { try FactoryChecks.repairs(context) })
        out.append(.run("HW-34", "运动采样时差与物理一致性") { try FactoryChecks.motionTiming(context) })
        return out
    }

    private static func checkHW01AppAttest(config: ScanConfig, context: DetectorContext) throws -> CheckResult {
        guard context.entitlementsReadable else { throw ProbeError("生效权限不可读", .unavailable) }
        if let proof = context.attest, proof.matches(config),
           context.hasCarrierEntitlement("com.apple.developer.devicecheck.appattest-environment") {
            return proof.result("HW-01", "App Attest 应用密钥证明")
        }
        let res = { () -> (CheckStatus, String, [String: String]) in
            let hasEnt = context.hasCarrierEntitlement("com.apple.developer.devicecheck.appattest-environment")
            let supported = DCAppAttestService.shared.isSupported
            var ev: [String: String] = ["has_entitlement": "\(hasEnt)", "is_supported": "\(supported)"]
            if !hasEnt {
                return (.skippedEntitlement, "重签载体未包含 App Attest Entitlement，已优雅降级跳过", ev)
            }
            if !supported {
                return (.unavailable, "系统不支持 App Attest", ev)
            }
            if !config.enableNetworkProbes || config.optionalServerBaseURL.isEmpty {
                ev["mode"] = "offline"
                return (.skippedOffline, "App Attest 硬件可用，但未配置后端验签服务", ev)
            }
            return (.notRun, "设备支持 App Attest，需在工具页手动请求新的服务端证明", ev)
        }()
        return CheckResult(
            id: "HW-01", title: "Apple App Attest 硬件信任根", category: .unofficialHardware,
            status: res.0, strength: res.0 == .hit ? .critical : .info,
            score: res.0 == .hit ? 85 : 0, confidence: 0.96, layer: "Opt-Ent+Opt-Server",
            summary: res.1, evidence: res.2, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkHW02SEP(context: DetectorContext) throws -> CheckResult {
        try ProbeValidation.requireProtectedData(context.protectedData)
        guard SecureEnclave.isAvailable else { throw ProbeError("安全隔区不可用", .unavailable) }
        do {
            let key = try SecureEnclave.P256.Signing.PrivateKey()
            let payload = Data(UUID().uuidString.utf8)
            let proof = try key.signature(for: payload)
            guard key.publicKey.isValidSignature(proof, for: payload) else {
                throw ProbeError("本次安全隔区签名自验失败")
            }
            return .note("HW-02", "安全隔区硬件密钥", .clean, "已完成临时密钥创建、签名与验签",
                         evidence: ["verified": "true", "der_bytes": "\(proof.derRepresentation.count)"])
        } catch let error as ProbeError { throw error }
        catch { throw ProbeError("无法完成安全隔区密钥操作，请解锁后重试", .unavailable) }
    }

    private static func checkHW03SpecsMatrix(context: DetectorContext) throws -> CheckResult {
        let res = try { () throws -> (Bool, SignalStrength, String, [String: String]) in
            let hw = context.hwSysctl.data
            let machine = (hw["hw_machine"] as? String) ?? ""
            let model = (hw["hw_model"] as? String) ?? ""
            let memBytes = (hw["memsize"] as? NSNumber)?.uint64Value ?? 0
            let memGB = Double(memBytes) / (1024.0 * 1024.0 * 1024.0)
            let pageSize = (hw["pagesize"] as? NSNumber)?.uint64Value ?? 0
            let cacheLine = (hw["cachelinesize"] as? NSNumber)?.uint64Value ?? 0
            let ncpu = (hw["ncpu"] as? Int) ?? 0
            let pCores = (hw["p_cores"] as? Int) ?? -1
            let eCores = (hw["e_cores"] as? Int) ?? -1

            var ev: [String: String] = [
                "hw_machine": machine, "hw_model": model,
                "mem_gb": String(format: "%.2f", memGB),
                "pagesize": "\(pageSize)", "cacheline": "\(cacheLine)",
                "ncpu": "\(ncpu)", "p_cores": "\(pCores)", "e_cores": "\(eCores)"
            ]

            if context.isSimulator || context.isMac {
                ev["note"] = "skipped_sim_or_mac"
                throw ProbeError("模拟器或 Mac 不适用真机规格", .notApplicable)
            }

            guard !machine.isEmpty, !model.isEmpty, memBytes > 0, pageSize > 0, cacheLine > 0, ncpu > 0 else {
                throw ProbeError("型号、内存、页大小、缓存行或 CPU 读数缺失", .insufficientData)
            }
            guard let spec = DeviceSpecs.table[machine] else {
                throw ProbeError("机型 \(machine) 暂未收录", .unavailable)
            }
            var diffs: [String] = []
            if pageSize != 16384 { diffs.append("pagesize=\(pageSize)") }
            if ![64, 128].contains(cacheLine) { diffs.append("cacheline=\(cacheLine)") }
            if !model.isEmpty && !spec.boardModels.isEmpty && !spec.boardModels.contains(model.uppercased()) {
                diffs.append("board=\(model)")
            }
            if !spec.matches(ramGiB: memGB, cores: ncpu, performance: pCores, efficiency: eCores) {
                if !spec.ramOfficial && diffs.isEmpty && spec.configurations.contains(where: {
                    $0.cores == ncpu || (spec.isFusion && $0.performance == ncpu)
                }) {
                    throw ProbeError("内存或核心分组与实测参考不同，需复核机型", .insufficientData)
                }
                diffs.append("RAM/CPU 组合与已知配置不同")
            }
            if !diffs.isEmpty {
                ev["mismatches"] = diffs.joined(separator: "; ")
                return (true, .medium, "硬件读数偏离已知规格，请复核具体配置", ev)
            }
            return (false, .info, "可读硬件规格与已知机型配置一致", ev)
        }()
        return CheckResult(
            id: "HW-03", title: "机型、主板、内存与 CPU 规格", category: .unofficialHardware,
            status: res.0 ? .hit : .clean, strength: res.1,
            score: res.0 ? 25 : 0, confidence: 0.8, layer: "Public / LowLevel",
            summary: res.2, evidence: res.3, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkHW04SysregAndISA(context: DetectorContext) throws -> CheckResult {
        guard !context.isSimulator, !context.isMac else { throw ProbeError("当前平台不适用", .notApplicable) }
        guard context.sysreg.data["cntfrq_ok"] as? Bool == true,
              let machNum = context.hwSysctl.data["mach_freq_hz"] as? NSNumber,
              CFGetTypeID(machNum) != CFBooleanGetTypeID(), machNum.doubleValue.isFinite, machNum.doubleValue > 0,
              let counterNum = context.sysreg.data["cntfrq"] as? NSNumber,
              CFGetTypeID(counterNum) != CFBooleanGetTypeID(), counterNum.doubleValue.isFinite, counterNum.doubleValue > 0 else {
            throw ProbeError("缺少有效时钟读数", .unavailable)
        }
        let mach = machNum.doubleValue
        let counter = counterNum.doubleValue
        let hit = abs(counter - mach) / mach > 0.01
        let features = context.hwSysctl.data["features"] as? [String: Int] ?? [:]
        return CheckResult(id: "HW-04", title: "ARM64 时钟一致性与指令集", category: .unofficialHardware,
            status: hit ? .hit : .clean, strength: hit ? .medium : .info, score: hit ? 20 : 0,
            confidence: 0.8, layer: "LowLevel", summary: hit ? "两种时钟频率不同，请复核平台" : "两种时钟读数一致",
            evidence: ["mach_freq_hz": "\(mach)", "cntfrq": "\(counter)", "feature_count": "\(features.count)"],
            timestampMs: NativeJSON.nowMs())
    }

    private static func checkHW05Bootargs(snapshot: inout HardwareSnapshot) throws -> CheckResult {
        let j = try NativeJSON.consume(env_bootargs_probe_json(), requiring: ["ok", "value"])
        let ok = (j["ok"] as? Bool) ?? false
        let val = (j["value"] as? String) ?? ""
        snapshot.bootargsStatus = val.isEmpty ? "可读，内容为空" : "可读，已隐藏原始参数"

        let lowered = val.lowercased()
        let tokens = lowered.split(whereSeparator: \.isWhitespace).map(String.init)
        let exactFlags = ["-v", "-s", "wdt=-1"]
        let prefixes = ["amfi=", "debug=", "serial=", "rootdev=", "rd="]
        let keywords = ["amfi_get_out_of_my_way", "cs_enforcement_disable", "kext-dev-mode", "pmap_cs", "unixnu", "hackios"]
        let matched = exactFlags.filter { tokens.contains($0) } +
            prefixes.filter { p in tokens.contains { $0.hasPrefix(p) } } +
            keywords.filter { lowered.contains($0) }
        let hit = ok && !matched.isEmpty
        let status: CheckStatus = hit ? .hit : (val.isEmpty ? .clean : .observation)
        return CheckResult(
            id: "HW-05", title: "kern.bootargs 异常暴露与调试参数", category: .unofficialHardware,
            status: status, strength: hit ? .medium : .info,
            score: hit ? 25 : 0, confidence: 0.70, layer: "LowLevel / NonRoot-Limit",
            summary: hit ? "启动参数包含需复核的标记" : "未见已知异常参数标记",
            evidence: ["ok": "\(ok)", "errno": "\(j["errno"] ?? 0)", "matched": matched.joined(separator: ", ")],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkHW06IOKit(snapshot: inout HardwareSnapshot) throws -> CheckResult {
        let j = try NativeJSON.consume(env_iokit_probe_json(), requiring: ["ok", "read_count", "properties", "apple_services"])
        let readCount = (j["read_count"] as? Int) ?? 0
        let props = (j["properties"] as? [String: String]) ?? [:]
        let svcs = (j["apple_services"] as? [String]) ?? []
        snapshot.iokitReadCount = readCount
        snapshot.iokitServices = svcs

        let badWords = ["unixnu", "hackios", "generic-arm", "simplefb", "pl011", "qcom", "mtk", "exynos",
                        "rockchip", "android", "uboot", "edk2", "uefi", "qemu", "virtio", "corellium",
                        "paravirt", "vma2", "apple,virtualization", "openiboot", "pongo", "m1n1",
                        "amfi=", "-v", "cs_enforcement_disable"]
        var hits: [String] = []
        for (k, v) in props {
            let low = v.lowercased()
            for w in badWords where low.contains(w) {
                hits.append("\(k):\(w)")
            }
        }
        var ev = props.filter { !$0.key.lowercased().contains("boot") }
        ev["read_count"] = "\(readCount)"
        ev["apple_services"] = svcs.joined(separator: ", ")
        if !hits.isEmpty { ev["bad_hits"] = hits.joined(separator: "; ") }

        let status: CheckStatus = !hits.isEmpty ? .hit : (readCount == 0 && svcs.isEmpty ? .sandboxBlocked : .clean)
        return CheckResult(
            id: "HW-06", title: "IOKit / IORegistry 平台与驱动探测", category: .unofficialHardware,
            status: status, strength: !hits.isEmpty ? .critical : .info,
            score: !hits.isEmpty ? 95 : 0, confidence: 0.99, layer: "LowLevel / NonRoot-Limit",
            summary: !hits.isEmpty ? "IOKit 读出非 Apple 平台/虚拟化/调试参数" :
                (status == .sandboxBlocked ? "IOKit 属性受沙盒拦截（预期正常）" : "可读 IOKit 节点正常"),
            evidence: ev, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkHW07MetalGPU(context: DetectorContext, snapshot: inout HardwareSnapshot) throws -> CheckResult {
        let res = try { () throws -> (Bool, SignalStrength, String, [String: String]) in
            guard let dev = MTLCreateSystemDefaultDevice() else {
                throw ProbeError("未取得 Metal 设备", .unavailable)
            }
            snapshot.gpuName = dev.name
            var families: [String] = []
            if dev.supportsFamily(.apple2) { families.append("apple2") }
            if dev.supportsFamily(.apple3) { families.append("apple3") }
            if dev.supportsFamily(.apple4) { families.append("apple4") }
            if dev.supportsFamily(.apple5) { families.append("apple5") }
            if dev.supportsFamily(.apple6) { families.append("apple6") }
            if dev.supportsFamily(.apple7) { families.append("apple7") }
            if dev.supportsFamily(.apple8) { families.append("apple8") }
            if #available(iOS 17.0, *), dev.supportsFamily(.apple9) { families.append("apple9") }
            if #available(iOS 26.0, *), dev.supportsFamily(.apple10) { families.append("apple10") }
            snapshot.maxGPUFamily = families.last.flatMap { Int($0.dropFirst(5)) }
            snapshot.gpuMemoryLimit = dev.maxThreadgroupMemoryLength
            snapshot.gpuFamily = families.joined(separator: ",")

            let badTokens = ["swiftshader", "virgl", "llvmpipe", "moltenvk", "mesa", "adreno", "mali", "virtual", "qemu"]
            let low = dev.name.lowercased()
            let bad = badTokens.first { low.contains($0) }
            let ev: [String: String] = [
                "gpu_name": dev.name,
                "families": snapshot.gpuFamily,
                "unified_memory": "\(dev.hasUnifiedMemory)",
                "max_threads_w": "\(dev.maxThreadsPerThreadgroup.width)"
            ]
            if context.isSimulator || context.isMac { throw ProbeError("当前平台不适用 GPU 名称检查", .notApplicable) }
            if let bad = bad {
                return (true, .critical, "GPU 名称命中非 Apple/虚拟渲染器: \(bad)", ev)
            }
            if !context.isSimulator && !context.isMac && !low.contains("apple") {
                return (true, .strong, "真机 GPU 名称不含 Apple", ev)
            }
            return (false, .info, "Metal GPU 正常: \(dev.name)", ev)
        }()
        return CheckResult(
            id: "HW-07", title: "Metal GPU 栈能力与驱动名称", category: .unofficialHardware,
            status: res.0 ? .hit : .clean, strength: res.1,
            score: res.0 ? 85 : 0, confidence: 0.95, layer: "Public",
            summary: res.2, evidence: res.3, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkHW08Display(context: DetectorContext, snapshot: inout HardwareSnapshot) throws -> CheckResult {
        let res = try { () throws -> (Bool, String, [String: String]) in
            let lowPower = ProcessInfo.processInfo.isLowPowerModeEnabled
            let nativeW = context.ui.nativeWidth, nativeH = context.ui.nativeHeight, maxFPS = context.ui.maxFPS
            let scale = context.ui.scale, gamutStr = context.ui.gamut
            let safeTop = context.ui.safeTop, safeBottom = context.ui.safeBottom
            guard nativeW > 0, nativeH > 0, scale > 0, maxFPS > 0 else { throw ProbeError("屏幕指标无效") }
            snapshot.screenNativeBounds = "\(nativeW)x\(nativeH)"
            snapshot.screenScale = scale
            snapshot.maxFPS = maxFPS
            snapshot.displayGamut = gamutStr

            var ev: [String: String] = [
                "native_bounds": "\(nativeW)x\(nativeH)", "native_scale": "\(scale)",
                "max_fps": "\(maxFPS)", "low_power": "\(lowPower)", "gamut": gamutStr,
                "safe_top": "\(safeTop)", "safe_bottom": "\(safeBottom)"
            ]
            if context.isSimulator || context.isMac { throw ProbeError("当前平台不适用屏幕查表", .notApplicable) }
            guard let spec = DeviceSpecs.table[snapshot.hwMachine] else { throw ProbeError("屏幕规格未收录", .unavailable) }
            do {
                var issues: [String] = []
                if !spec.panel(width: nativeW, height: nativeH) {
                    issues.append("resolution=\(nativeW)x\(nativeH)")
                }
                if spec.supportsP3 && gamutStr != "P3" {
                    issues.append("missing_P3")
                }
                if !lowPower && maxFPS > spec.maxFPS {
                    issues.append("fps=\(maxFPS)!=\(spec.maxFPS)")
                }
                if !issues.isEmpty {
                    ev["issues"] = issues.joined(separator: "; ")
                    return (true, "屏幕读数与 \(spec.marketingName) 不同，请复核缩放与外接屏幕", ev)
                }
            }
            return (false, "分辨率、色域及刷新率上限与规格相容", ev)
        }()
        return CheckResult(
            id: "HW-08", title: "显示屏分辨率/色域/刷新率/安全区", category: .unofficialHardware,
            status: res.0 ? .observation : .clean, strength: .info,
            score: 0, confidence: 0.8, layer: "Public",
            summary: res.1, evidence: res.2, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkHW09Peripherals(context: DetectorContext, snapshot: inout HardwareSnapshot) throws -> CheckResult {
        let res = try { () throws -> (Bool, String, [String: String]) in
            let la = LAContext()
            var authErr: NSError?
            _ = la.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &authErr)
            let bioStr: String
            switch la.biometryType {
            case .faceID: bioStr = "faceID"
            case .touchID: bioStr = "touchID"
            case .opticID: bioStr = "opticID"
            default: bioStr = "none"
            }
            if bioStr != "none" { snapshot.biometry = bioStr }
            let haptics = CHHapticEngine.capabilitiesForHardware().supportsHaptics
            let nfc = NFCNDEFReaderSession.readingAvailable
            let mm = CMMotionManager()
            let accel = mm.isAccelerometerAvailable
            let gyro = mm.isGyroAvailable
            let mag = mm.isMagnetometerAvailable
            let alt = CMAltimeter.isRelativeAltitudeAvailable()
            let netInfo = CTTelephonyNetworkInfo()
            let radios = netInfo.serviceCurrentRadioAccessTechnology ?? [:]

            let ev: [String: String] = [
                "biometry": bioStr, "haptics": "\(haptics)", "nfc": "\(nfc)",
                "accel": "\(accel)", "gyro": "\(gyro)", "mag": "\(mag)",
                "altimeter": "\(alt)", "radio_slots": "\(radios.count)"
            ]
            if context.isSimulator || context.isMac { throw ProbeError("当前平台不适用外设查表", .notApplicable) }
            let machine = (context.hwSysctl.data["hw_machine"] as? String) ?? ""
            guard let spec = DeviceSpecs.table[machine] else { throw ProbeError("外设规格未收录", .unavailable) }
            do {
                var missing: [String] = []
                if spec.supportsHaptics && !haptics { missing.append("haptics") }
                // NFC and biometry availability can reflect entitlements or user policy.
                if !accel || !gyro { throw ProbeError("运动能力暂不可读", .insufficientData) }
                if spec.hasBiometry != "none" && bioStr != "none" && bioStr != spec.hasBiometry {
                    missing.append("biometry(\(bioStr)!=\(spec.hasBiometry))")
                }
                if !missing.isEmpty {
                    var e2 = ev
                    e2["missing"] = missing.joined(separator: ", ")
                    return (true, "缺失机型必备硬件能力: \(missing.joined(separator: ", "))", e2)
                }
            }
            if (spec.hasBiometry != "none" && bioStr == "none") || (spec.supportsNFC && !nfc) {
                throw ProbeError("系统暂未开放 NFC 或生物识别能力，无法完成交叉验证", .insufficientData)
            }
            return (false, "可比较的外设能力与已知配置一致", ev)
        }()
        return CheckResult(
            id: "HW-09", title: "专有外设与传感器生态核验", category: .unofficialHardware,
            status: res.0 ? .hit : .clean, strength: res.0 ? .strong : .info,
            score: res.0 ? 45 : 0, confidence: 0.9, layer: "Public",
            summary: res.1, evidence: res.2, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkHW10VersionDarwinMap(context: DetectorContext) throws -> CheckResult {
        let res = try { () throws -> (Bool, String, [String: String]) in
            let hw = context.hwSysctl.data
            let sysname = (hw["uname_sysname"] as? String) ?? ""
            let osrel = (hw["osrelease"] as? String) ?? ""
            let osv = (hw["osversion"] as? String) ?? ""
            let kernv = (hw["kern_version"] as? String) ?? ""
            let osMajor = ProcessInfo.processInfo.operatingSystemVersion.majorVersion
            let darwinMajor = Int(osrel.split(separator: ".").first ?? "") ?? 0

            var ev: [String: String] = [
                "sysname": sysname, "os_major": "\(osMajor)",
                "osversion": osv, "darwin_release": osrel, "kern_version": kernv
            ]
            var issues: [String] = []
            guard !sysname.isEmpty, !osv.isEmpty, !kernv.isEmpty, darwinMajor > 0 else { throw ProbeError("系统版本读数不完整", .insufficientData) }
            guard !context.isSimulator, !context.isMac else { throw ProbeError("仅核对 iOS 设备版本", .notApplicable) }
            guard DeviceSpecs.expectedDarwinMajor(forOSMajor: osMajor) != nil else { throw ProbeError("未收录该系统版本", .unavailable) }
            if sysname != "Darwin" { issues.append("sysname=\(sysname)") }
            let low = kernv.lowercased()
            for tok in ["development", "debug", "kasan", "unixnu", "hackios", "custom"] {
                if low.contains(tok) { issues.append("kern_token=\(tok)") }
            }
            if !context.isSimulator && !context.isMac {
                if !kernv.contains("RELEASE_ARM64_") {
                    issues.append("missing_RELEASE_ARM64")
                }
                if let expected = DeviceSpecs.expectedDarwinMajor(forOSMajor: osMajor), !expected.contains(darwinMajor) {
                    issues.append("darwin_\(darwinMajor)_vs_iOS_\(osMajor)")
                }
            }
            if !issues.isEmpty {
                ev["issues"] = issues.joined(separator: "; ")
                return (true, "系统版本/Darwin 内核映射或构建签名异常", ev)
            }
            return (false, "系统版本与 Darwin 内核映射自洽", ev)
        }()
        return CheckResult(
            id: "HW-10", title: "iOS 版本 ↔ Build ↔ Darwin 内核映射", category: .unofficialHardware,
            status: res.0 ? .hit : .clean, strength: res.0 ? .critical : .info,
            score: res.0 ? 85 : 0, confidence: 0.97, layer: "Public / LowLevel",
            summary: res.1, evidence: res.2, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkHW11BatteryThermal(context: DetectorContext) throws -> CheckResult {
        guard !context.isSimulator && !context.isMac else { throw ProbeError("仅适用于 iOS 设备", .notApplicable) }
        let level = context.ui.batteryLevel, state = context.ui.batteryState
        guard (0...1).contains(level), state != .unknown else { throw ProbeError("电池状态暂不可用", .insufficientData) }
        return .note("HW-11", "电池与热状态", .observation, "已读取当前电池和热状态",
                     evidence: ["battery_level": String(format: "%.2f", level), "battery_state": "\(state.rawValue)",
                                "thermal_state": "\(ProcessInfo.processInfo.thermalState.rawValue)"])
    }

    private static func checkHW12DataProtection(context: DetectorContext) throws -> CheckResult {
        try ProbeValidation.requireProtectedData(context.protectedData)
        let fm = FileManager.default
        let account = UUID().uuidString
        let url = fm.temporaryDirectory.appendingPathComponent("envcheck-\(account).tmp")
        try Data("dp".utf8).write(to: url, options: [.withoutOverwriting, .completeFileProtection])
        defer { try? fm.removeItem(at: url) }
        let attributes = try fm.attributesOfItem(atPath: url.path)
        guard let protection = attributes[.protectionKey] as? FileProtectionType, protection == .complete else {
            throw ProbeError("未能确认完整文件保护", .unavailable)
        }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account, kSecAttrService as String: "envcheck.dp"
        ]
        let payload = Data(UUID().uuidString.utf8)
        var add = query
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        add[kSecValueData as String] = payload
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else {
            let reason: CheckStatus = status == errSecMissingEntitlement ? .skippedEntitlement :
                (status == errSecInteractionNotAllowed ? .unavailable : .errorAPI)
            throw ProbeError("Keychain 添加失败 · \(status)", reason)
        }
        var read = query
        read[kSecReturnData as String] = true
        var result: CFTypeRef?
        let readStatus = SecItemCopyMatching(read as CFDictionary, &result)
        let deletion = SecItemDelete(query as CFDictionary)
        guard deletion == errSecSuccess else { throw ProbeError("Keychain 测试项清理失败 · \(deletion)") }
        guard readStatus == errSecSuccess, result as? Data == payload else { throw ProbeError("Keychain 回读失败 · \(readStatus)") }
        return .note("HW-12", "文件保护与 Keychain", .clean, "已核对完整文件保护和 ThisDeviceOnly 临时项的写入、回读与删除")
    }

    private static func checkHW13EngineeringDevice(context: DetectorContext) throws -> CheckResult {
        let res = try { () throws -> (Bool, [String: String]) in
            let cc = try NativeJSON.consume(env_crosscheck_path_json("/AppleInternal"), requiring: ["raw_access", "libc_access", "libc_stat", "raw_stat", "raw_open_ok", "mismatch"])
            let hasInternal = (cc["raw_access"] as? Int) == 0 || (cc["libc_access"] as? Int) == 0
            let kv = ((context.hwSysctl.data["kern_version"] as? String) ?? "").lowercased()
            let devKern = kv.contains("development") || kv.contains("debug") || kv.contains("internal") || kv.contains("nonui")
            let fuse = ((context.mg.data["answers"] as? [String: String])?["SigningFuse"]) ?? ""
            let hit = hasInternal || devKern || fuse == "false" || fuse == "0"
            return (hit, ["apple_internal": "\(hasInternal)", "dev_kernel": "\(devKern)", "signing_fuse": fuse])
        }()
        return CheckResult(
            id: "HW-13", title: "工程机 / 内部固件 / Dev-Fused 探测", category: .unofficialHardware,
            status: res.0 ? .hit : .clean, strength: res.0 ? .strong : .info,
            score: res.0 ? 55 : 0, confidence: 0.94, layer: "LowLevel",
            summary: res.0 ? "检测到 /AppleInternal 或非量产内核/熔丝特征" : "未发现工程机/内部固件特征",
            evidence: res.1, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkHW14StorageAndMod(context: DetectorContext, snapshot: inout HardwareSnapshot) throws -> CheckResult {
        let spec = try FactoryChecks.spec(context)
        let url = URL(fileURLWithPath: NSHomeDirectory())
        let attrs = try FileManager.default.attributesOfFileSystem(forPath: url.path)
        guard let bytes = (attrs[.systemSize] as? NSNumber)?.doubleValue, bytes > 0 else {
            throw ProbeError("存储容量不可读", .insufficientData)
        }
        let decimalGB = bytes / 1_000_000_000.0
        snapshot.storageDecimalGB = decimalGB
        let second = try? url.resourceValues(forKeys: [.volumeTotalCapacityKey]).volumeTotalCapacity
        var ev = ["apfs_gb": String(format: "%.1f", decimalGB),
                  "official_gb": spec.storageTiers.map(String.init).joined(separator: " / ")]
        guard let tier = DeviceSpecs.storageTier(decimalGB: decimalGB),
              second.map({ DeviceSpecs.storageTier(decimalGB: Double($0) / 1e9) == tier }) ?? true else {
            return .note("HW-14", "存储容量档位", .insufficientData, "卷容量无法可靠映射标称档位", evidence: ev)
        }
        snapshot.storageGB = tier
        ev["estimated_gb"] = String(tier)
        let match = spec.storageTiers.contains(tier)
        return .note("HW-14", "存储容量档位", match ? .clean : .observation,
                     match ? "本机卷容量接近 \(tier) GB 配置" : "该机型未列出 \(tier) GB，需核对实际存储与卷划分", evidence: ev)
    }
}
