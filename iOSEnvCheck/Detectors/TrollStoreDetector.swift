import Foundation
import UIKit

public enum TrollStoreDetector {
    static let trollSchemes = ["trollstore://", "trollinstaller://", "misaka://", "dirtycow://", "filza://"]
    private static let trollBundles = [
        "com.opa334.TrollStore", "com.opa334.TrollFools", "com.opa334.TrollInstallerX",
        "com.opa334.TrollRestore", "com.tigisoftware.Filza", "com.straight-tamago.misaka"
    ]
    private static let highRiskPrivEnts = [
        "platform-application",
        "com.apple.private.security.no-sandbox",
        "com.apple.private.security.no-container",
        "com.apple.private.security.storage.AppDataContainers",
        "com.apple.private.persona-mgmt",
        "com.apple.private.tcc.allow",
        "com.apple.private.MobileContainerManager.allowed",
        "task_for_pid-allow",
        "com.apple.springboard.launchapplications"
    ]

    public static func runAll(config: ScanConfig, context: DetectorContext, carrier: inout CarrierProfile) -> [CheckResult] {
        var out: [CheckResult] = []
        out.append(.run("TS-01", "_TrollStore / _TrollStoreLite 标记探测") { try checkTS01Marker(config: config, carrier: &carrier) })
        out.append(.run("TS-02", "安装注册类型 (System vs User) 与容器路径") { try checkTS02InstallType(config: config, context: context, carrier: &carrier) })
        out.append(.run("TS-03", "CoreTrust 异常 CMS 双签名特征") { try checkTS03CoreTrustCMS(config: config, carrier: &carrier) })
        out.append(.run("TS-04", "非预期高危私有 Entitlements", inputs: [context.csops]) { try checkTS04HighRiskEntitlements(config: config, context: context) })
        out.append(.run("TS-05", "TrollFools / 插件 dylib 注入校验") { try checkTS05TrollFoolsDylibs(context: context) })
        out.append(.run("TS-06", "JIT 激活态检测 (CS_DEBUGGED)", inputs: [context.csops]) { try checkTS06JITDebugged(config: config, carrier: carrier) })
        out.append(.run("TS-07", "设备侧 TrollStore 生态探测") { try checkTS07Ecosystem(context: context) })
        carrier.baselineChecks["包内框架"] = out.first { $0.id == "TS-05" }?.status ?? .unavailable
        return out
    }

    private static func checkTS01Marker(config: ScanConfig, carrier: inout CarrierProfile) throws -> CheckResult {
        let res = try { () throws -> (String, [String: String]) in
            let parent = Bundle.main.bundleURL.deletingLastPathComponent()
            for m in ["_TrollStore", "_TrollStoreLite"] {
                let path = parent.appendingPathComponent(m).path
                let cc = try NativeJSON.consume(env_crosscheck_path_json(path), requiring: ["raw_access", "libc_access", "libc_stat", "raw_stat", "raw_open_ok", "mismatch"])
                if FileManager.default.fileExists(atPath: path) || (cc["raw_access"] as? Int) == 0 {
                    return (m, ["marker": m, "path": path])
                }
            }
            return ("", ["parent": parent.path])
        }()
        if !res.0.isEmpty {
            carrier.hasTrollStoreMarker = true
            carrier.trollStoreMarkerName = res.0
            carrier.signingMode = "trollstore"
        }
        let hit = !res.0.isEmpty && config.strictBindingMode
        let status: CheckStatus = !res.0.isEmpty ? (hit ? .hit : .carrierNote) : .clean
        return CheckResult(
            id: "TS-01", title: "_TrollStore / _TrollStoreLite 标记探测", category: .trollStore,
            status: status, strength: hit ? .critical : .info,
            score: hit ? 85 : 0, confidence: 0.99, layer: "Public / LowLevel",
            summary: !res.0.isEmpty ? "当前 App 通过 TrollStore 安装（标记: \(res.0)）" : "未发现 TrollStore 安装标记",
            evidence: res.1, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkTS02InstallType(config: ScanConfig, context: DetectorContext, carrier: inout CarrierProfile) throws -> CheckResult {
        let res = { () -> (Bool, String, [String: String]) in
            let bp = Bundle.main.bundlePath
            let validRegex = bp.range(of: #"^/private/var/containers/Bundle/Application/[A-F0-9-]{36}/.*\.app$"#, options: .regularExpression) != nil
            var appType = "sandbox_blocked"
            var signer = ""
            if let proxyCls = NSClassFromString(Obf.lsProxyClass) as? NSObject.Type,
               let bid = Bundle.main.bundleIdentifier {
                let sel = NSSelectorFromString(Obf.proxyForIdSel)
                if proxyCls.responds(to: sel),
                   let proxy = proxyCls.perform(sel, with: bid)?.takeUnretainedValue() as? NSObject {
                    let tSel = NSSelectorFromString("applicationType")
                    if proxy.responds(to: tSel), let v = proxy.perform(tSel)?.takeUnretainedValue() as? String {
                        appType = v
                    }
                    let sSel = NSSelectorFromString("signerIdentity")
                    if proxy.responds(to: sSel), let v = proxy.perform(sSel)?.takeUnretainedValue() as? String {
                        signer = v
                    }
                }
            }
            let abnormalPath = !context.isSimulator && !context.isMac && !validRegex
            let isSystem = (appType == "System")
            return (abnormalPath || isSystem, appType, ["bundle_path": bp, "regex_ok": "\(validRegex)", "app_type": appType, "signer": signer])
        }()
        carrier.launchServicesAppType = res.1
        if res.1 == "System" && carrier.signingMode == "unknown" {
            carrier.signingMode = "trollstore_or_system"
        }
        let status: CheckStatus = res.0 ? (config.strictBindingMode ? .hit : .carrierNote) : (res.1 == "sandbox_blocked" ? .sandboxBlocked : .clean)
        return CheckResult(
            id: "TS-02", title: "安装注册类型 (System vs User) 与容器路径", category: .trollStore,
            status: status, strength: (res.0 && config.strictBindingMode) ? .critical : .info,
            score: (res.0 && config.strictBindingMode) ? 80 : 0, confidence: 0.94, layer: "LowLevel / NonRoot-Limit",
            summary: res.0 ? "容器路径异常或被注册为 System 应用" : "容器路径符合规范（LaunchServices 字段视沙盒可见）",
            evidence: res.2, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkTS03CoreTrustCMS(config: ScanConfig, carrier: inout CarrierProfile) throws -> CheckResult {
        guard carrier.diskSignatureChecked, carrier.cmsSignerCount >= 0 else { throw ProbeError("磁盘签名或 CMS 信息不可用", .unavailable) }
        let combo = !carrier.hasMobileProvision && carrier.appTransactionEnv != "production" &&
                    carrier.appReceiptKind == "none" && carrier.cryptID == 0
        let multiSigner = carrier.cmsSignerCount > 1
        let detected = multiSigner || combo
        if detected && carrier.signingMode == "unknown" {
            carrier.signingMode = "coretrust_bypass_suspected"
        }
        let hit = detected && config.strictBindingMode
        return CheckResult(
            id: "TS-03", title: "CoreTrust 异常 CMS 双签名特征", category: .trollStore,
            status: detected ? (hit ? .hit : .carrierNote) : .clean,
            strength: hit ? .critical : .info,
            score: hit ? 85 : 0, confidence: multiSigner ? 0.97 : 0.82, layer: "LowLevel",
            summary: detected ? "发现多 SignerInfo CMS 或无 Provision/无商店收据且未加密组合" : "CMS 签名结构未现 CoreTrust 双签特征",
            evidence: ["cms_signers": "\(carrier.cmsSignerCount)", "has_provision": "\(carrier.hasMobileProvision)", "receipt": carrier.appReceiptKind, "cryptid": "\(carrier.cryptID)"],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkTS04HighRiskEntitlements(config: ScanConfig, context: DetectorContext) throws -> CheckResult {
        guard context.entitlementsReadable else { throw ProbeError("无法读取生效权限", .unavailable) }
        let hits = context.carrierEntitlementKeys.filter {
            highRiskPrivEnts.contains($0) && !config.customEntitlementAllowlist.contains($0)
        }
        return CheckResult(
            id: "TS-04", title: "非预期高危私有 Entitlements", category: .trollStore,
            status: hits.isEmpty ? .clean : .hit, strength: hits.isEmpty ? .info : .critical,
            score: hits.isEmpty ? 0 : 90, confidence: 0.99, layer: "LowLevel",
            summary: hits.isEmpty ? "未发现越权私有 Entitlements" : "发现非预期私有越权权限: \(hits.joined(separator: ", "))",
            evidence: ["hits": hits.joined(separator: ", "), "total_entitlements": "\(context.carrierEntitlementKeys.count)"],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkTS05TrollFoolsDylibs(context: DetectorContext) throws -> CheckResult {
        let res = try { () throws -> (Bool, [String: String]) in
            guard let gm = context.goldenManifest else {
                throw ProbeError("框架基线缺失或无效", .unavailable)
            }
            var missing = Set(gm.frameworksSHA256.keys)
            var extras: [String] = []
            var tampered: [String] = []
            let fm = FileManager.default
            for sub in ["Frameworks", "PlugIns", ""] {
                let dir = sub.isEmpty ? Bundle.main.bundleURL : Bundle.main.bundleURL.appendingPathComponent(sub)
                guard fm.fileExists(atPath: dir.path) else { continue }
                let items = try fm.contentsOfDirectory(atPath: dir.path)
                for name in items {
                    let isBin = name.hasSuffix(".dylib") || name.hasSuffix(".framework")
                    if !isBin { continue }
                    let rel = sub.isEmpty ? name : "\(sub)/\(name)"
                    let full = dir.appendingPathComponent(name)
                    if name.hasSuffix(".dylib") {
                        let hash = NativeJSON.consumeString(env_file_sha256_hex(full.path))
                        missing.remove(rel)
                        if let exp = gm.frameworksSHA256[rel] {
                            if exp.lowercased() != hash.lowercased() { tampered.append(rel) }
                        } else {
                            extras.append(rel)
                        }
                    } else if name.hasSuffix(".framework") {
                        let fwBinName = String(name.dropLast(".framework".count))
                        let fwRel = "\(rel)/\(fwBinName)"
                        let fwFull = full.appendingPathComponent(fwBinName)
                        if fm.fileExists(atPath: fwFull.path) {
                            let hash = NativeJSON.consumeString(env_file_sha256_hex(fwFull.path))
                            missing.remove(fwRel)
                            if let exp = gm.frameworksSHA256[fwRel] {
                                if exp.lowercased() != hash.lowercased() { tampered.append(fwRel) }
                            } else {
                                extras.append(fwRel)
                            }
                        }
                    }
                }
            }
            return (!extras.isEmpty || !tampered.isEmpty || !missing.isEmpty, [
                "missing": missing.sorted().joined(separator: ", "),
                "extras": extras.joined(separator: ", "),
                "tampered": tampered.joined(separator: ", ")
            ])
        }()
        return CheckResult(
            id: "TS-05", title: "TrollFools / 插件 dylib 注入校验", category: .trollStore,
            status: res.0 ? .hit : .clean, strength: res.0 ? .critical : .info,
            score: res.0 ? 95 : 0, confidence: 0.99, layer: "LowLevel / Public",
            summary: res.0 ? "包内框架或动态库与基线不同" : "包内动态库与 Golden Manifest 一致",
            evidence: res.1, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkTS06JITDebugged(config: ScanConfig, carrier: CarrierProfile) throws -> CheckResult {
        guard carrier.kernelStatusChecked else { throw ProbeError("无内核签名状态", .unavailable) }
        let dbg = carrier.codeSignFlags.contains("CS_DEBUGGED")
        let hit = dbg && !config.allowDebugEnvironment
        return CheckResult(
            id: "TS-06", title: "JIT 激活态检测 (CS_DEBUGGED)", category: .trollStore,
            status: hit ? .hit : .clean, strength: hit ? .strong : .info,
            score: hit ? 55 : 0, confidence: 0.99, layer: "LowLevel",
            summary: hit ? "进程被置位 CS_DEBUGGED（可能开启了外部 JIT 或附加调试器）" : "未发现 CS_DEBUGGED 标志",
            evidence: ["cs_debugged": "\(dbg)", "status_hex": carrier.codeSignStatusHex],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkTS07Ecosystem(context: DetectorContext) throws -> CheckResult {
        let res = { () -> ([String], Bool, [String]) in
            let schemes = trollSchemes.filter(context.ui.availableSchemes.contains)
            let magnifier = context.ui.availableSchemes.contains("apple-magnifier://")
            var bundles: [String] = []
            if let wsClass = NSClassFromString(Obf.lsWorkspaceClass) as? NSObject.Type {
                let defSel = NSSelectorFromString(Obf.defaultWorkspaceSel)
                if wsClass.responds(to: defSel),
                   let ws = wsClass.perform(defSel)?.takeUnretainedValue() as? NSObject {
                    let sel = NSSelectorFromString(Obf.isInstalledSel)
                    typealias IsInstalledIMP = @convention(c) (AnyObject, Selector, NSString) -> ObjCBool
                    if let m = class_getInstanceMethod(type(of: ws), sel) {
                        let imp = unsafeBitCast(method_getImplementation(m), to: IsInstalledIMP.self)
                        for b in trollBundles where imp(ws, sel, b as NSString).boolValue {
                            bundles.append(b)
                        }
                    }
                }
            }
            return (schemes, magnifier, bundles)
        }()
        let hit = !res.0.isEmpty || !res.2.isEmpty
        return CheckResult(
            id: "TS-07", title: "设备侧 TrollStore 生态探测", category: .trollStore,
            status: hit ? .hit : .clean, strength: hit ? .medium : .info,
            score: hit ? 30 : 0, confidence: 0.85, layer: "Public / LowLevel",
            summary: hit ? "检测到 TrollStore 关联工具 Scheme 或 Bundle" : "未命中 TrollStore 专属生态（已排除 apple-magnifier 误报）",
            evidence: [
                "schemes": res.0.joined(separator: ", "),
                "bundles": res.2.joined(separator: ", "),
                "apple_magnifier_info_only": "\(res.1)"
            ],
            timestampMs: NativeJSON.nowMs()
        )
    }
}
