import Foundation
import UIKit

public enum JailbreakDetector {
    private static let rootfulPaths = [
        "/Applications/Cydia.app", "/Applications/Sileo.app", "/Applications/Zebra.app",
        "/Applications/Installer.app", "/Applications/Filza.app", "/Applications/blackra1n.app",
        "/Applications/FakeCarrier.app", "/Applications/Icy.app", "/Applications/IntelliScreen.app",
        "/Applications/MxTube.app", "/Applications/RockApp.app", "/Applications/SBSettings.app",
        "/Applications/WinterBoard.app", "/Library/MobileSubstrate/MobileSubstrate.dylib",
        "/Library/MobileSubstrate/DynamicLibraries", "/bin/bash", "/usr/sbin/sshd",
        "/usr/bin/ssh", "/usr/libexec/ssh-keysign", "/etc/apt", "/var/lib/apt",
        "/var/lib/dpkg", "/var/lib/cydia", "/private/var/stash", "/private/var/lib/apt",
        "/usr/libexec/sftp-server", "/etc/ssh/sshd_config"
    ]

    private static let rootlessPaths = [
        "/var/jb", "/var/jb/usr/bin/su", "/var/jb/usr/bin/bash", "/var/jb/usr/sbin/sshd",
        "/var/jb/Applications/Sileo.app", "/var/jb/Applications/Zebra.app",
        "/var/jb/Library/MobileSubstrate", "/var/jb/Library/TweakInject",
        "/var/jb/basebin", "/var/jb/.installed_dopamine", "/var/jb/.procursus_strapped",
        "/var/Liy", "/var/ulb", "/var/LIB", "/var/binpack"
    ]

    static let jbSchemes = [
        "cydia://", "sileo://", "zbra://", "filza://", "undecimus://",
        "santander://", "dopamine://", "activator://", "installer://", "ssh://"
    ]

    private static let jbBundleIDs = [
        "org.coolstar.SileoStore", "xyz.willy.Zebra", "com.saurik.Cydia",
        "com.tigisoftware.Filza", "com.opa334.Dopamine", "science.xnu.undecimus",
        "com.opa334.TrollStore", "com.opa334.TrollFools"
    ]

    public static func runAll(config: ScanConfig, context: DetectorContext) -> [CheckResult] {
        var out: [CheckResult] = []
        out.append(.run("JB-01", "越狱特征路径探测 (Rootful/Rootless)") { try checkJB01Paths(context: context) })
        out.append(.run("JB-02", "RootHide 随机化 jbroot 探测", inputs: [context.dyld, context.environ]) { try checkJB02RootHide(context: context) })
        out.append(.run("JB-03", "系统符号链接异常探测") { try checkJB03Symlinks() })
        out.append(.run("JB-04", "沙盒逃逸写入测试") { try checkJB04SandboxWrite(context: context) })
        out.append(.run("JB-05", "挂载表与 APFS 快照完整性", inputs: [context.mounts]) { try checkJB05Mounts(context: context) })
        out.append(.run("JB-06", "异常环境变量扫描 (environ)", inputs: [context.environ]) { try checkJB06Environ(context: context, config: config) })
        out.append(.run("JB-07", "沙盒进程创建能力 (fork/posix_spawn/svc)") { try checkJB07ForkSpawn(context: context) })
        out.append(.run("JB-08", "本地敏感端口探测 (SSH/Frida/WDA/VNC)", inputs: [context.ports]) { try checkJB08LocalPorts(context: context) })
        out.append(.run("JB-09", "URL Scheme + LSApplicationWorkspace 枚举") { try checkJB09SchemesAndWorkspace(context: context) })
        out.append(.run("JB-10", "越狱注入库与 Hook 框架符号", inputs: [context.dyld]) { try checkJB10FrameworksAndSymbols(context: context) })
        out.append(.run("JB-11", "/etc/hosts 与敏感系统文件状态") { try checkJB11HostsAndSystemFiles(context: context) })
        out.append(.run("JB-12", "KERN_PROC_ALL 进程列表与 Mach IPC") { try checkJB12ProcAndMachIPC(context: context) })
        return out
    }

    private static func checkJB01Paths(context: DetectorContext) throws -> CheckResult {
        guard !context.isSimulator, !context.isMac else { throw ProbeError("仅适用于 iOS 设备", .notApplicable) }
        let res = try { () throws -> (Bool, Bool, [String: String]) in
            var hits: [String] = []
            var mismatches: [String] = []
            for p in rootfulPaths + rootlessPaths {
                let fmExists = FileManager.default.fileExists(atPath: p)
                let cc = try NativeJSON.consume(env_crosscheck_path_json(p), requiring: ["raw_access", "libc_access", "libc_stat", "raw_stat", "raw_open_ok", "mismatch"])
                let libcOk = (cc["libc_access"] as? Int) == 0 || (cc["libc_stat"] as? Int) == 0
                let rawOk = (cc["raw_access"] as? Int) == 0 || (cc["raw_stat"] as? Int) == 0 || (cc["raw_open_ok"] as? Bool) == true
                if fmExists || libcOk || rawOk {
                    hits.append(p)
                }
                if (cc["mismatch"] as? Bool) == true {
                    mismatches.append(p)
                }
            }
            var ev: [String: String] = ["checked": "\(rootfulPaths.count + rootlessPaths.count)"]
            if !hits.isEmpty { ev["hits"] = hits.joined(separator: ", ") }
            if !mismatches.isEmpty { ev["svc_mismatch"] = mismatches.joined(separator: ", ") }
            return (!hits.isEmpty, !mismatches.isEmpty, ev)
        }()
        let status: CheckStatus = res.0 || res.1 ? .hit : .clean
        let strength: SignalStrength = res.1 ? .critical : (res.0 ? .strong : .info)
        return CheckResult(
            id: "JB-01", title: "越狱特征路径探测 (Rootful/Rootless)", category: .jailbreak,
            status: status, strength: strength, score: status == .hit ? (res.1 ? 65 : 45) : 0,
            confidence: res.1 ? 0.99 : (res.0 ? 0.88 : 0.9), layer: "LowLevel",
            summary: status == .hit ? "命中越狱特征路径或 svc 交叉矛盾" : "未发现已知 Rootful/Rootless 越狱路径",
            evidence: res.2, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkJB02RootHide(context: DetectorContext) throws -> CheckResult {
        let res = try { () throws -> (Bool, [String: String]) in
            var hits: [String] = []
            let bundlePath = Bundle.main.bundlePath
            if bundlePath.lowercased().contains("jbroot-") || bundlePath.lowercased().contains(".jbroot") {
                hits.append("bundlePath:\(bundlePath)")
            }
            if let rp = realpath(bundlePath, nil) {
                let s = String(cString: rp)
                free(rp)
                if s.lowercased().contains("jbroot-") || s.lowercased().contains(".jbroot") {
                    hits.append("realpath:\(s)")
                }
            }
            let envList = (context.environ.data["entries"] as? [String]) ?? []
            for e in envList where e.lowercased().contains("jbroot") || e.lowercased().contains("roothide") {
                hits.append("env:\(e.prefix { $0 != "=" })")
            }
            let suspImgs = (context.dyld.data["suspicious"] as? [String]) ?? []
            for img in suspImgs where img.lowercased().contains("jbroot") || img.lowercased().contains("roothide") {
                hits.append("dyld:\(img)")
            }
            let preboot = try NativeJSON.consume(env_crosscheck_path_json("/private/preboot"), requiring: ["raw_access", "libc_access", "libc_stat", "raw_stat", "raw_open_ok", "mismatch"])
            var ev: [String: String] = [
                "bundle_path": bundlePath,
                "preboot_raw_errno": "\(preboot["raw_access_errno"] as? Int ?? -1)"
            ]
            if !hits.isEmpty { ev["hits"] = hits.joined(separator: "; ") }
            return (!hits.isEmpty, ev)
        }()
        return CheckResult(
            id: "JB-02", title: "RootHide 随机化 jbroot 探测", category: .jailbreak,
            status: res.0 ? .hit : .clean, strength: res.0 ? .critical : .info,
            score: res.0 ? 80 : 0, confidence: res.0 ? 0.99 : 0.75, layer: "LowLevel",
            summary: res.0 ? "发现 RootHide/jbroot 随机根目录特征" : "自身进程视图未见 RootHide 特征",
            evidence: res.1, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkJB03Symlinks() throws -> CheckResult {
        let j = try NativeJSON.consume(env_symlinks_audit_json(), requiring: ["hit_count", "hits"])
        let count = (j["hit_count"] as? Int) ?? 0
        let hits = (j["hits"] as? [[String: Any]]) ?? []
        var ev: [String: String] = ["hit_count": "\(count)"]
        if !hits.isEmpty {
            ev["details"] = hits.compactMap { "\($0["path"] ?? "")->\($0["target"] ?? "")" }.joined(separator: "; ")
        }
        return CheckResult(
            id: "JB-03", title: "系统符号链接异常探测", category: .jailbreak,
            status: count > 0 ? .hit : .clean, strength: count > 0 ? .strong : .info,
            score: count > 0 ? 40 : 0, confidence: 0.9, layer: "LowLevel",
            summary: count > 0 ? "检测到异常或被劫持的系统软链接" : "系统关键目录软链接状态正常",
            evidence: ev, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkJB04SandboxWrite(context: DetectorContext) throws -> CheckResult {
        guard !context.isSimulator, !context.isMac else { throw ProbeError("仅适用于 iOS 设备", .notApplicable) }
        let res = try { () throws -> (Bool, [String]) in
            let uuid = UUID().uuidString
            let targets = [
                "/private/envcheck_\(uuid)",
                "/var/mobile/envcheck_\(uuid)",
                "/envcheck_\(uuid)",
                "/var/jb/tmp/envcheck_\(uuid)",
                "/private/var/tmp/envcheck_\(uuid)"
            ]
            var writable: [String] = []
            for p in targets {
                var err: Int32 = 0
                let fd = env_raw_open(p, O_CREAT | O_WRONLY | O_EXCL, 0o600, &err)
                if fd >= 0 {
                    close(Int32(fd))
                    guard unlink(p) == 0 else { throw ProbeError("测试文件清理失败 · errno=\(errno) · \(p)") }
                    writable.append(p)
                }
            }
            return (!writable.isEmpty, writable)
        }()
        let isSim = context.isSimulator || context.isMac
        let selfNoSandbox = context.hasCarrierEntitlement("com.apple.private.security.no-sandbox")
        let status: CheckStatus
        if res.0 && !isSim {
            status = selfNoSandbox ? .carrierNote : .hit
        } else {
            status = .clean
        }
        return CheckResult(
            id: "JB-04", title: "沙盒逃逸写入测试", category: .jailbreak,
            status: status, strength: status == .hit ? .critical : .info,
            score: status == .hit ? 85 : 0, confidence: 0.99, layer: "LowLevel",
            summary: status == .hit ? "沙盒外写入成功（已立即删除测试文件）" :
                (status == .carrierNote ? "自身载体带 no-sandbox 权限，写入成功（非系统越狱判定）" : "沙盒写入边界正常受控"),
            evidence: ["writable": res.1.joined(separator: ", "), "carrier_no_sandbox": "\(selfNoSandbox)"],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkJB05Mounts(context: DetectorContext) throws -> CheckResult {
        guard !context.isSimulator, !context.isMac else { throw ProbeError("仅适用于 iOS 设备", .notApplicable) }
        let j = context.mounts.data
        let rootSeen = (j["root_seen"] as? Bool) ?? false
        let rootRO = (j["root_ro"] as? Bool) ?? true
        let rootSnap = (j["root_snapshot"] as? Bool) ?? true
        let anomCount = (j["anomalous_count"] as? Int) ?? 0
        let count = (j["count"] as? Int) ?? 0
        let isSim = context.isSimulator || context.isMac
        let bad = !isSim && ((rootSeen && !rootRO) || anomCount > 0)
        var ev: [String: String] = [
            "mount_count": "\(count)", "root_seen": "\(rootSeen)",
            "root_ro": "\(rootRO)", "root_snapshot": "\(rootSnap)", "anomalous_count": "\(anomCount)"
        ]
        if let list = j["mounts"] as? [[String: Any]] {
            if let root = list.first(where: { ($0["mnt"] as? String) == "/" }) {
                ev["root_from"] = "\(root["from"] ?? "")"
            }
            let anoms = list.filter { ($0["anom"] as? Bool) == true }.compactMap { $0["mnt"] as? String }
            if !anoms.isEmpty { ev["anomalous_mounts"] = anoms.joined(separator: ", ") }
        }
        return CheckResult(
            id: "JB-05", title: "挂载表与 APFS 快照完整性", category: .jailbreak,
            status: bad ? .hit : .clean, strength: bad ? .critical : .info,
            score: bad ? 75 : 0, confidence: 0.96, layer: "LowLevel",
            summary: bad ? "根分区非只读或发现异常挂载点" : "根卷只读，未发现异常挂载点",
            evidence: ev, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkJB06Environ(context: DetectorContext, config: ScanConfig) throws -> CheckResult {
        let j = context.environ.data
        let entries = (j["entries"] as? [String]) ?? []
        let filtered = entries.filter { e in
            if config.allowDebugEnvironment && (e.hasPrefix("OS_ACTIVITY_DT_MODE=") || e.hasPrefix("__XCODE_")) {
                return false
            }
            return e.hasPrefix("DYLD_") || e.hasPrefix("JB_ROOT_PATH=") || e.hasPrefix("JBROOT=") ||
                e.hasPrefix("ROOTHIDE=") || e.hasPrefix("_MSSafeMode=") || e.hasPrefix("_SafeMode=") ||
                e.hasPrefix("THEOS=") || e.hasPrefix("PROCURSUS=") || e.hasPrefix("SSH_") ||
                (e.hasPrefix("PATH=") && (e.contains("/var/jb") || e.contains("/procursus")))
        }
        let hasDyldInsert = filtered.contains { $0.hasPrefix("DYLD_INSERT_LIBRARIES=") }
        return CheckResult(
            id: "JB-06", title: "异常环境变量扫描 (environ)", category: .jailbreak,
            status: filtered.isEmpty ? .clean : .hit,
            strength: hasDyldInsert ? .critical : (filtered.isEmpty ? .info : .strong),
            score: hasDyldInsert ? 80 : (filtered.isEmpty ? 0 : 40),
            confidence: 0.95, layer: "LowLevel",
            summary: filtered.isEmpty ? "未发现越狱或注入类环境变量" : "发现 \(filtered.count) 条异常环境变量",
            evidence: ["hits": filtered.map { String($0.prefix { $0 != "=" }) }.joined(separator: ", ")],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkJB07ForkSpawn(context: DetectorContext) throws -> CheckResult {
        guard !context.isSimulator, !context.isMac else { throw ProbeError("仅适用于 iOS 设备", .notApplicable) }
        let j = try NativeJSON.consume(env_fork_spawn_probe_json(), requiring: ["fork_ok", "raw_fork_ok", "spawn_ok"])
        let forkOk = (j["fork_ok"] as? Bool) ?? false
        let rawForkOk = (j["raw_fork_ok"] as? Bool) ?? false
        let spawnOk = (j["spawn_ok"] as? Bool) ?? false
        let isSim = context.isSimulator || context.isMac
        let carrierNoSandbox = context.hasCarrierEntitlement("com.apple.private.security.no-sandbox")
        let hit = !isSim && (forkOk || rawForkOk || spawnOk)
        let status: CheckStatus = hit ? (carrierNoSandbox ? .carrierNote : .hit) : .clean
        return CheckResult(
            id: "JB-07", title: "沙盒进程创建能力 (fork/posix_spawn/svc)", category: .jailbreak,
            status: status, strength: status == .hit ? .critical : .info,
            score: status == .hit ? 85 : 0, confidence: 0.99, layer: "LowLevel",
            summary: status == .hit ? "沙盒异常允许创建子进程" :
                (status == .carrierNote ? "载体含 no-sandbox，允许创建子进程" : "fork/posix_spawn 均被沙盒正确拒绝"),
            evidence: j.mapValues { "\($0)" },
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkJB08LocalPorts(context: DetectorContext) throws -> CheckResult {
        let j = context.ports.data
        let openCount = (j["open_count"] as? Int) ?? 0
        let confirmed = (j["confirmed_count"] as? Int) ?? 0
        let ports = (j["ports"] as? [[String: Any]]) ?? []
        var ev: [String: String] = ["open_count": "\(openCount)", "confirmed_count": "\(confirmed)"]
        if !ports.isEmpty {
            ev["ports"] = ports.map { "\($0["port"] ?? 0)(\($0["label"] ?? ""),confirmed=\($0["confirmed"] ?? false))" }.joined(separator: ", ")
        }
        let unknown = j["unknown_count"] as? Int ?? 0
        if unknown > 0 && openCount == 0 { throw ProbeError("部分回环服务无法确认", .insufficientData) }
        ev["unknown_count"] = String(unknown)
        let strength: SignalStrength = confirmed > 0 ? .medium : (openCount > 0 ? .weak : .info)
        return CheckResult(
            id: "JB-08", title: "本地敏感端口探测 (SSH/Frida/WDA/VNC)", category: .jailbreak,
            status: openCount > 0 ? .hit : .clean, strength: strength,
            score: confirmed > 0 ? 25 : (openCount > 0 ? 5 : 0),
            confidence: confirmed > 0 ? 0.98 : 0.7, layer: "Public+Perm",
            summary: confirmed > 0 ? "本机服务主动提供了可识别的协议标志" : (openCount > 0 ? "发现开放敏感本地端口（未确认 Banner）" : "未发现常见高危回环监听端口"),
            evidence: ev, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkJB09SchemesAndWorkspace(context: DetectorContext) throws -> CheckResult {
        let res = { () -> (Bool, [String], [String], Bool, Int) in
            let hitSchemes = jbSchemes.filter(context.ui.availableSchemes.contains)
            var hitBundles: [String] = []
            var allEnumExposed = false
            var totalApps = 0
            if let wsClass = NSClassFromString(Obf.lsWorkspaceClass) as? NSObject.Type {
                let defSel = NSSelectorFromString(Obf.defaultWorkspaceSel)
                if wsClass.responds(to: defSel),
                   let ws = wsClass.perform(defSel)?.takeUnretainedValue() as? NSObject {
                    let isInstSel = NSSelectorFromString(Obf.isInstalledSel)
                    // Safe typed IMP call for applicationIsInstalled:
                    typealias IsInstalledIMP = @convention(c) (AnyObject, Selector, NSString) -> ObjCBool
                    if let m = class_getInstanceMethod(type(of: ws), isInstSel) {
                        let imp = unsafeBitCast(method_getImplementation(m), to: IsInstalledIMP.self)
                        for bid in jbBundleIDs {
                            if imp(ws, isInstSel, bid as NSString).boolValue {
                                hitBundles.append(bid)
                            }
                        }
                    }
                    let allSel = NSSelectorFromString(Obf.allInstalledSel)
                    if ws.responds(to: allSel),
                       let arr = ws.perform(allSel)?.takeUnretainedValue() as? [NSObject], !arr.isEmpty {
                        totalApps = arr.count
                        allEnumExposed = totalApps > 2
                        for app in arr {
                            let idSel = NSSelectorFromString("applicationIdentifier")
                            if app.responds(to: idSel),
                               let bid = app.perform(idSel)?.takeUnretainedValue() as? String {
                                if jbBundleIDs.contains(bid) ||
                                   bid.lowercased().contains("cydia") ||
                                   bid.lowercased().contains("sileo") ||
                                   bid.lowercased().contains("dopamine") ||
                                   bid.lowercased().contains("trollstore") {
                                    if !hitBundles.contains(bid) { hitBundles.append(bid) }
                                }
                            }
                        }
                    }
                }
            }
            let strongSchemes = hitSchemes.filter { $0 != "ssh://" }
            return (!strongSchemes.isEmpty || !hitBundles.isEmpty || allEnumExposed, hitSchemes, hitBundles, allEnumExposed, totalApps)
        }()
        let status: CheckStatus = res.0 ? .hit : (res.1.contains("ssh://") ? .hit : .clean)
        let strength: SignalStrength
        if !res.2.isEmpty || res.3 { strength = .strong }
        else if !res.1.filter({ $0 != "ssh://" }).isEmpty { strength = .medium }
        else if res.1.contains("ssh://") { strength = .weak }
        else { strength = .info }
        return CheckResult(
            id: "JB-09", title: "URL Scheme + LSApplicationWorkspace 枚举", category: .jailbreak,
            status: status, strength: strength,
            score: !res.2.isEmpty ? 45 : (res.3 ? 35 : (strength == .medium ? 25 : (strength == .weak ? 5 : 0))),
            confidence: 0.86, layer: "Public / LowLevel",
            summary: status == .hit ? "命中越狱/巨魔生态或私有应用列表被异常放行" : "未命中越狱/巨魔 URL Scheme 与应用",
            evidence: [
                "schemes": res.1.joined(separator: ", "),
                "bundles": res.2.joined(separator: ", "),
                "all_apps_exposed": "\(res.3)",
                "all_apps_count": "\(res.4)"
            ],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkJB10FrameworksAndSymbols(context: DetectorContext) throws -> CheckResult {
        let susp = (context.dyld.data["suspicious"] as? [String]) ?? []
        let syms = (context.dyld.data["hook_symbols"] as? [String]) ?? []
        let hit = !susp.isEmpty || !syms.isEmpty
        return CheckResult(
            id: "JB-10", title: "越狱注入库与 Hook 框架符号", category: .jailbreak,
            status: hit ? .hit : .clean, strength: hit ? .critical : .info,
            score: hit ? 85 : 0, confidence: 0.99, layer: "LowLevel",
            summary: hit ? "进程中存在越狱注入动态库或 Hook 导出符号" : "未发现已知注入库与 Hook 框架符号",
            evidence: ["suspicious_images": susp.joined(separator: ", "), "hook_symbols": syms.joined(separator: ", ")],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkJB11HostsAndSystemFiles(context: DetectorContext) throws -> CheckResult {
        let j = try NativeJSON.consume(env_hosts_read_json(), requiring: ["readable", "content"])
        let readable = (j["readable"] as? Bool) ?? false
        let content = (j["content"] as? String) ?? ""
        let sshd = try NativeJSON.consume(env_crosscheck_path_json("/etc/ssh/sshd_config"), requiring: ["raw_access", "libc_access", "libc_stat", "raw_stat", "raw_open_ok", "mismatch"])
        let sshdOk = (sshd["raw_open_ok"] as? Bool) ?? false

        var customEntries: [String] = []
        if readable {
            for raw in content.split(separator: "\n") {
                let line = raw.trimmingCharacters(in: .whitespaces)
                if line.isEmpty || line.hasPrefix("#") { continue }
                let parts = line.split(whereSeparator: { $0.isWhitespace })
                guard parts.count >= 2 else { continue }
                let host = String(parts[1]).lowercased()
                if !["localhost", "broadcasthost"].contains(host) {
                    customEntries.append(line)
                }
            }
        }
        let hit = !customEntries.isEmpty || sshdOk
        let status: CheckStatus = hit ? .hit : (!readable ? .sandboxBlocked : .clean)
        return CheckResult(
            id: "JB-11", title: "/etc/hosts 与敏感系统文件状态", category: .jailbreak,
            status: status, strength: hit ? .strong : .info,
            score: hit ? 45 : 0, confidence: 0.9, layer: "LowLevel",
            summary: hit ? "发现非默认 hosts 映射或受保护配置异常可读" : (readable ? "/etc/hosts 仅含默认项" : "受沙盒正常拦截"),
            evidence: [
                "hosts_readable": "\(readable)", "hosts_errno": "\(j["errno"] ?? 0)",
                "custom_entries": customEntries.joined(separator: "; "),
                "sshd_config_readable": "\(sshdOk)"
            ],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkJB12ProcAndMachIPC(context: DetectorContext) throws -> CheckResult {
        let j = try NativeJSON.consume(env_proc_list_and_mach_ipc_json(), requiring: ["proc_enum_ok", "bad_procs", "bad_ipc", "proc_count"])
        let procOk = (j["proc_enum_ok"] as? Bool) ?? false
        let procCount = (j["proc_count"] as? Int) ?? 0
        let badProcs = (j["bad_procs"] as? [String]) ?? []
        let badIPC = (j["bad_ipc"] as? [String]) ?? []
        let exposed = !context.isSimulator && !context.isMac && procOk && procCount > 2
        let hit = !badProcs.isEmpty || !badIPC.isEmpty || exposed
        let status: CheckStatus = hit ? .hit : (!procOk ? .sandboxBlocked : .clean)
        return CheckResult(
            id: "JB-12", title: "KERN_PROC_ALL 进程列表与 Mach IPC", category: .jailbreak,
            status: status, strength: (!badProcs.isEmpty || !badIPC.isEmpty) ? .critical : (exposed ? .strong : .info),
            score: (!badProcs.isEmpty || !badIPC.isEmpty) ? 75 : (exposed ? 35 : 0),
            confidence: 0.92, layer: "LowLevel / NonRoot-Limit",
            summary: hit ? "异常可枚举外部进程或命中高危进程/Mach 服务" : "KERN_PROC_ALL 与高危 Mach 服务受沙盒正常隔离",
            evidence: [
                "proc_enum_ok": "\(procOk)", "proc_errno": "\(j["proc_errno"] ?? 0)",
                "proc_count": "\(procCount)",
                "bad_procs": badProcs.joined(separator: ", "),
                "bad_ipc": badIPC.joined(separator: ", ")
            ],
            timestampMs: NativeJSON.nowMs()
        )
    }
}
