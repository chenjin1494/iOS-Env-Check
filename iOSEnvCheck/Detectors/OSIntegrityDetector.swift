import Foundation
import Darwin
import UIKit
import ExternalAccessory
import MetricKit
import CryptoKit

public enum OSIntegrityDetector {
    public static func runAll(config: ScanConfig, context: DetectorContext, carrier: CarrierProfile, snapshot: inout HardwareSnapshot) -> [CheckResult] {
        var out: [CheckResult] = []
        out.append(.run("OS-01", "根卷只读与快照挂载特征", inputs: [context.mounts]) { try checkOS01SSV(context: context) })
        out.append(.run("OS-02", "开发者模式 (Developer Mode) 侧面线索", inputs: [context.dyld]) { try checkOS02DeveloperMode(carrier: carrier, context: context) })
        out.append(.run("OS-03", "MobileGestalt (MGCopyAnswer) 一致性", inputs: [context.hwSysctl, context.mg]) { try checkOS03MobileGestalt(context: context, snapshot: &snapshot) })
        out.append(.run("OS-04", "沙盒边界反向探测 (只开不读)") { try checkOS04SandboxBoundary(context: context) })
        out.append(.run("OS-05", "进程内 TLS 相关符号") { try checkOS05TLSAndCA() })
        out.append(.run("OS-06", "MDM / 企业托管配置线索") { try checkOS06MDM(carrier: carrier) })
        out.append(.run("OS-07", "系统时钟 ↔ boottime ↔ 单调时钟一致性") { try checkOS07ClockConsistency() })
        out.append(.run("OS-08", "区域 / 语言 / 时区一致性上下文") { try checkOS08RegionLocale() })
        let reading = DeviceReading(snapshot)
        out.append(.run("OS-09", "本地硬件快照变化") {
            try DeviceHistoryDetector.historySummary("OS-09", title: "与上次扫描比较", state: context.history, current: reading, previous: true)
        })
        out.append(.run("OS-10", "外接配件 (MFi/USB) 与机房线索") { try checkOS10AccessoriesAndUptime() })
        out.append(.run("OS-11", "自身异常退出与崩溃遥测 (MetricKit)") { try checkOS11MetricKitCrashes() })
        let firmware = FirmwareChecks(machine: snapshot.hwMachine, version: snapshot.osVersion,
                                      build: snapshot.buildVersion, applicable: !context.isMac && !context.isSimulator)
        out.append(.run("OS-12", "机型最低出厂版本", inputs: [context.hwSysctl]) { try firmware.launchVersion() })
        out.append(.run("OS-13", "系统版本与 Build", inputs: [context.hwSysctl]) { try firmware.versionBuild() })
        out.append(.run("OS-14", "构建支持机型", inputs: [context.hwSysctl]) { try firmware.modelBuild() })
        out.append(.run("OS-15", "系统发布渠道", inputs: [context.hwSysctl]) { try firmware.channel() })
        out.append(.run("OS-16", "离线安全更新参考", inputs: [context.hwSysctl]) { try firmware.updates() })
        out.append(.run("OS-17", "系统框架与版本声明") {
            try firmware.framework(process: ProcessInfo.processInfo.operatingSystemVersion) { NSClassFromString($0) != nil }
        })
        out.append(.run("OS-18", "系统更新前后硬件变化") {
            try DeviceHistoryDetector.historySummary("OS-18", title: "系统更新前后硬件变化", state: context.history,
                                                     current: reading, previous: true, requireUpgrade: true)
        })
        out.append(.run("OS-19", "历史时间连续性") { try FirmwareChecks.clock(state: context.history, current: reading) })
        out.append(.run("OS-20", "企业托管设备证明") {
            try ManagedEvidence.check(config: config, machine: reading.machine, challenge: context.managedChallenge)
        })
        return out
    }

    private static func checkOS01SSV(context: DetectorContext) throws -> CheckResult {
        let j = context.mounts.data
        guard !context.isSimulator, !context.isMac else { throw ProbeError("仅适用于 iOS 设备", .notApplicable) }
        let ok = j["root_ro"] as? Bool == true
        guard !ok || j["root_snapshot"] as? Bool == true else {
            throw ProbeError("根卷只读，未识别快照命名格式", .insufficientData)
        }
        return CheckResult(
            id: "OS-01", title: "根卷只读与快照挂载特征", category: .osIntegrity,
            status: ok ? .clean : .hit, strength: ok ? .info : .critical,
            score: ok ? 0 : 80, confidence: 0.96, layer: "LowLevel",
            summary: ok ? "根卷只读且挂载来源符合快照命名规则" : "根卷未设为只读",
            evidence: ["root_ro": "\(j["root_ro"] ?? false)", "root_snapshot": "\(j["root_snapshot"] ?? false)"],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkOS02DeveloperMode(carrier: CarrierProfile, context: DetectorContext) throws -> CheckResult {
        let isDevSigned = carrier.signingMode == "development_or_personal"
        let hasDevImg = (context.dyld.data["has_developer_image"] as? Bool) ?? false
        let suspected = isDevSigned || hasDevImg
        return CheckResult(
            id: "OS-02", title: "开发者模式 (Developer Mode) 侧面线索", category: .osIntegrity,
            status: .observation, strength: .info,
            score: 0, confidence: 0.72, layer: "LowLevel / NonRoot-Limit",
            summary: suspected ? "存在开发签名或开发镜像，无法据此确定系统模式" : "未检测到开发者模式启用副作用",
            evidence: ["carrier_mode": carrier.signingMode, "has_developer_image": "\(hasDevImg)"],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkOS03MobileGestalt(context: DetectorContext, snapshot: inout HardwareSnapshot) throws -> CheckResult {
        let j = context.mg.data
        let answers = (j["answers"] as? [String: String]) ?? [:]
        let plistReadable = (j["plist_readable"] as? Bool) ?? false
        snapshot.mgAnswers = answers

        var mismatches: [String] = []
        let sysMachine = (context.hwSysctl.data["hw_machine"] as? String) ?? ""
        if let mgProd = answers["ProductType"], !sysMachine.isEmpty, mgProd != sysMachine {
            mismatches.append("ProductType:\(mgProd)!=sysctl:\(sysMachine)")
        }
        let sysBuild = (context.hwSysctl.data["osversion"] as? String) ?? ""
        if let mgBuild = answers["BuildVersion"], !sysBuild.isEmpty, mgBuild != sysBuild {
            mismatches.append("BuildVersion:\(mgBuild)!=sysctl:\(sysBuild)")
        }
        let board = context.hwSysctl.data["hw_model"] as? String ?? ""
        if let model = answers["HWModelStr"], !model.isEmpty, !board.isEmpty, model.uppercased() != board.uppercased() {
            mismatches.append("HWModelStr")
        }
        if let value = answers["ProductVersion"], let deviceVersion = OSVersion(value),
           let uiVersion = OSVersion(context.systemVersion), deviceVersion != uiVersion { mismatches.append("ProductVersion") }
        let comparable = (!sysMachine.isEmpty && answers["ProductType"] != nil) ||
                         (!sysBuild.isEmpty && answers["BuildVersion"] != nil)
        guard plistReadable || comparable else {
            throw ProbeError("无可比较的机型或构建版本", .unavailable)
        }
        let hit = plistReadable || !mismatches.isEmpty
        var ev = answers
        ev["plist_readable"] = "\(plistReadable)"
        if !mismatches.isEmpty { ev["mismatches"] = mismatches.joined(separator: "; ") }
        return CheckResult(
            id: "OS-03", title: "MobileGestalt (MGCopyAnswer) 一致性", category: .osIntegrity,
            status: hit ? .hit : (answers.isEmpty ? .sandboxBlocked : .clean),
            strength: plistReadable ? .critical : (!mismatches.isEmpty ? .strong : .info),
            score: plistReadable ? 80 : (!mismatches.isEmpty ? 55 : 0),
            confidence: 0.94, layer: "LowLevel / NonRoot-Limit",
            summary: hit ? "MobileGestalt.plist 异常可读或 MGCopyAnswer 与 sysctl 矛盾" :
                (answers.isEmpty ? "MGCopyAnswer 受沙盒限制未返回敏感键" : "MGCopyAnswer 返回值与 sysctl 一致"),
            evidence: ev, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkOS04SandboxBoundary(context: DetectorContext) throws -> CheckResult {
        guard !context.isSimulator, !context.isMac else { throw ProbeError("仅适用于 iOS 设备", .notApplicable) }
        let j = try NativeJSON.consume(env_sandbox_boundary_probe_json(), requiring: ["opened", "opened_count"])
        let opened = (j["opened"] as? [String]) ?? []
        let carrierNoSandbox = context.hasCarrierEntitlement("com.apple.private.security.no-sandbox")
        let hit = !opened.isEmpty && !context.isSimulator && !context.isMac
        let status: CheckStatus = hit ? (carrierNoSandbox ? .carrierNote : .hit) : .sandboxBlocked
        return CheckResult(
            id: "OS-04", title: "沙盒边界反向探测 (只开不读)", category: .osIntegrity,
            status: status, strength: status == .hit ? .critical : .info,
            score: status == .hit ? 90 : 0, confidence: 0.99, layer: "LowLevel",
            summary: status == .hit ? "受保护系统隐私数据库竟可被打开（已立即关闭）" :
                (status == .carrierNote ? "载体含 no-sandbox，可打开受保护路径" : "无法打开受保护路径，可能受沙盒限制"),
            evidence: ["opened": opened.joined(separator: ", "), "carrier_no_sandbox": "\(carrierNoSandbox)"],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkOS05TLSAndCA() throws -> CheckResult {
        let observed = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "SSLKillSwitch") != nil
        return .note("OS-05", "进程内 TLS 相关符号", .observation,
                     observed ? "发现相关符号，请结合 NET-02 复查实际 TLS 连接" : "未见相关符号，在线证书检查见 NET-02",
                     evidence: ["sslkillswitch_sym": String(observed)])
    }

    private static func checkOS06MDM(carrier: CarrierProfile) throws -> CheckResult {
        let res = { () -> (Bool, [String: String]) in
            let managed = UserDefaults.standard.dictionary(forKey: "com.apple.configuration.managed")
            let hasManaged = (managed != nil && !(managed?.isEmpty ?? true))
            let hit = hasManaged || carrier.provisionsAllDevices
            return (hit, ["has_managed_config": "\(hasManaged)", "enterprise_provision": "\(carrier.provisionsAllDevices)"])
        }()
        return CheckResult(
            id: "OS-06", title: "MDM / 企业托管配置线索", category: .osIntegrity,
            status: .observation, strength: .info,
            score: 0, confidence: 0.7, layer: "Public / NonRoot-Limit",
            summary: res.0 ? "存在 MDM Managed Config 或企业分发特征（正常办公设备可见）" : "未发现 MDM 托管配置",
            evidence: res.1, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkOS07ClockConsistency() throws -> CheckResult {
        let res = try { () throws -> (Bool, [String: String]) in
            let s1 = try NativeJSON.consume(env_clock_snapshot_json(), requiring: ["wall_s", "uptime_s", "monotonic_s", "boottime_s"])
            usleep(100_000) // 100ms active sample
            let s2 = try NativeJSON.consume(env_clock_snapshot_json(), requiring: ["wall_s", "uptime_s", "monotonic_s", "boottime_s"])
            let dw = ((s2["wall_s"] as? Double) ?? 0) - ((s1["wall_s"] as? Double) ?? 0)
            let du = ((s2["uptime_s"] as? Double) ?? 0) - ((s1["uptime_s"] as? Double) ?? 0)
            let dm = ((s2["monotonic_s"] as? Double) ?? 0) - ((s1["monotonic_s"] as? Double) ?? 0)
            guard du > 0.01, dm > 0.01 else { throw ProbeError("单调时钟采样间隔无效") }
            let ratio = dw / du
            let bt = (s2["boottime_s"] as? Double) ?? 0
            let now = (s2["wall_s"] as? Double) ?? 0
            let btJump = abs(((s2["boottime_s"] as? Double) ?? 0) - ((s1["boottime_s"] as? Double) ?? 0))
            let hit = (ratio < 0.85 || ratio > 1.15) || abs(dm - du) > 0.03 || bt > now + 60 || btJump > 2.0
            return (hit, [
                "delta_wall_ms": String(format: "%.2f", dw * 1000),
                "delta_uptime_ms": String(format: "%.2f", du * 1000),
                "delta_monotonic_ms": String(format: "%.2f", dm * 1000),
                "wall_uptime_ratio": String(format: "%.4f", ratio),
                "boottime_jump_s": String(format: "%.3f", btJump)
            ])
        }()
        return CheckResult(
            id: "OS-07", title: "系统时钟 ↔ boottime ↔ 单调时钟一致性", category: .osIntegrity,
            status: res.0 ? .hit : .clean, strength: res.0 ? .strong : .info,
            score: res.0 ? 50 : 0, confidence: 0.9, layer: "Public / LowLevel",
            summary: res.0 ? "短时采样时钟流速异常或 boottime 发生跳变" : "单调时钟与系统墙上时钟比例正常",
            evidence: res.1, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkOS08RegionLocale() throws -> CheckResult {
        let tz = TimeZone.current.identifier
        let region: String
        if #available(iOS 16.0, *) {
            region = Locale.current.region?.identifier ?? ""
        } else {
            region = Locale.current.regionCode ?? ""
        }
        let langs = Locale.preferredLanguages.prefix(3).joined(separator: ",")
        return CheckResult(
            id: "OS-08", title: "区域 / 语言 / 时区一致性上下文", category: .osIntegrity,
            status: .observation, strength: .info, score: 0, confidence: 0.6, layer: "Public / Opt-Server",
            summary: "已采集地理上下文（完整交叉需结合服务端 IP/GPS）",
            evidence: ["timezone": tz, "region": region, "languages": langs],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkOS10AccessoriesAndUptime() throws -> CheckResult {
        let res = { () -> (Bool, [String: String]) in
            let accs = EAAccessoryManager.shared().connectedAccessories
            let names = accs.map { "\($0.manufacturer) \($0.name)" }
            let susp = names.filter { n in
                let l = n.lowercased()
                return l.contains("gps") || l.contains("capture") || l.contains("hdmi") || l.contains("arduino")
            }
            return (!susp.isEmpty, ["connected_count": "\(accs.count)", "accessories": names.joined(separator: "; "), "suspicious": susp.joined(separator: "; ")])
        }()
        return CheckResult(
            id: "OS-10", title: "外接配件 (MFi/USB) 与机房线索", category: .osIntegrity,
            status: res.0 ? .hit : .clean, strength: res.0 ? .medium : .info,
            score: res.0 ? 25 : 0, confidence: 0.72, layer: "Public",
            summary: res.0 ? "检测到可疑外置 GPS/采集/自动化配件" : "未发现异常外接配件",
            evidence: res.1, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkOS11MetricKitCrashes() throws -> CheckResult {
        let count = MetricKitObserver.shared.diagnosticPayloadCount
        return CheckResult(
            id: "OS-11", title: "自身异常退出与崩溃遥测 (MetricKit)", category: .osIntegrity,
            status: .observation, strength: .info, score: 0, confidence: 0.6, layer: "Public / NonRoot-Limit",
            summary: "本次会话已收到 \(count) 份应用诊断数据",
            evidence: ["diagnostic_payloads": "\(count)"],
            timestampMs: NativeJSON.nowMs()
        )
    }
}

public final class MetricKitObserver: NSObject, MXMetricManagerSubscriber, @unchecked Sendable {
    public static let shared = MetricKitObserver()
    private let lock = NSLock()
    private var count = 0
    public var diagnosticPayloadCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return count
    }
    public func start() { MXMetricManager.shared.add(self) }
    public func didReceive(_ payloads: [MXDiagnosticPayload]) {
        lock.lock()
        count += payloads.count
        lock.unlock()
    }
}
