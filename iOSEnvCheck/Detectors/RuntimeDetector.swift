import Foundation
import StoreKit
import CryptoKit

public enum RuntimeDetector {
    private static let highRiskEntitlements = [
        "platform-application",
        "com.apple.private.security.no-sandbox",
        "com.apple.private.security.no-container",
        "com.apple.private.security.storage.AppDataContainers",
        "com.apple.private.persona-mgmt",
        "com.apple.private.tcc.allow",
        "com.apple.private.MobileContainerManager.allowed",
        "task_for_pid-allow",
        "com.apple.springboard.launchapplications",
    ]

    public static func runAll(config: ScanConfig, context: DetectorContext, carrier: inout CarrierProfile) -> [CheckResult] {
        var out: [CheckResult] = []
        out.append(.run("RT-01", "dyld 镜像双枚举白名单审计", inputs: [context.dyld]) { try checkRT01Dyld(context: context) })
        out.append(.run("RT-02", "匿名可执行页 / 隐藏 Mach-O (反 Unlink)") { try checkRT02VMRegions() })
        out.append(.run("RT-03", "系统函数 dladdr 归属与 Inline Hook") { try checkRT03FunctionHooks() })
        out.append(.run("RT-04", "__TEXT,__text 内存↔磁盘↔黄金基线哈希") { try checkRT04TextIntegrity(context: context) })
        out.append(.run("RT-05", "PLT/GOT / 符号重绑定检测 (反 fishhook)") { try checkRT05GOTAudit() })
        out.append(.run("RT-06", "ObjC Method Swizzling 与可疑动态类") { try checkRT06ObjCSwizzle(context: context) })
        out.append(.run("RT-07", "Swift 函数指针归属校验") { try checkRT07SwiftIntegrity() })
        out.append(.run("RT-08", "libc ↔ 裸 ARM64 svc #0x80 全量交叉") { try checkRT08SvcCrossCheck() })
        out.append(.run("RT-09", "调试器附加 (P_TRACED/ppid/isatty)") { try checkRT09Debugger(config: config) })
        out.append(.run("RT-10", "Mach 异常端口接管探测") { try checkRT10ExceptionPorts(config: config) })
        out.append(.run("RT-11", "ARM64 硬件断点/观察点寄存器") { try checkRT11HardwareBreakpoints(config: config) })
        out.append(.run("RT-12", "异常线程名 / 调用栈 / 打开 FD 审计") { try checkRT12ThreadsStackFDs() })
        out.append(.run("RT-13", "纯 CPU 指令耗时基准 (反单步/Stalker)") { try checkRT13Timing() })
        out.append(.run("RT-14", "Mach-O LoadCmd / LC_CODE_SIGNATURE 解析") { try checkRT14MachOSignature(config: config, context: context, carrier: &carrier) })
        out.append(.run("RT-15", "csops 内核签名状态与 Entitlements", inputs: [context.csops]) { try checkRT15CSOps(config: config, context: context, carrier: &carrier) })
        out.append(.run("RT-16", "重签载体识别与 Golden Manifest 资源校验") { try checkRT16ProvisioningAndResources(config: config, context: context, carrier: &carrier) })
        let code = out.first { $0.id == "RT-04" }
        carrier.baselineChecks["代码"] = code?.status ?? .unavailable
        return out
    }

    // TS-05 validates the embedded frameworks, so only run this final step after that check.
    static func externalManifest(config: ScanConfig, carrier: CarrierProfile) -> CheckResult {
        .run("RT-17", "外部可信构建清单") {
            guard !config.manifestPin.isEmpty else { throw ProbeError("未提供从独立渠道获得的清单 SHA-256", .notRun) }
            guard let file = Bundle.main.url(forResource: "GoldenManifest", withExtension: "json") else {
                throw ProbeError("包内清单缺失", .unavailable)
            }
            let bytes = try Data(contentsOf: file)
            let digest = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
            let evidence = ["manifest_sha256": digest]
            guard digest == config.manifestPin else {
                return .discrepancy("RT-17", "外部可信构建清单", "本包清单摘要与外部期望不同，请复核发布版本", evidence, score: 65)
            }
            guard carrier.goldenManifestMatched else {
                return .note("RT-17", "外部可信构建清单", .insufficientData, "清单摘要一致，但未完成全部包内核验", evidence: evidence)
            }
            return .note("RT-17", "外部可信构建清单", .clean, "外部摘要和构建清单所列内容均匹配", evidence: evidence)
        }
    }

    private static func checkRT01Dyld(context: DetectorContext) throws -> CheckResult {
        let j = context.dyld.data
        guard j["task_dyld_ok"] as? Bool == true else { throw ProbeError("无法取得第二份镜像计数", .unavailable) }
        let susp = (j["suspicious"] as? [String]) ?? []
        let unwhite = (j["unwhitelisted"] as? [String]) ?? []
        let mismatch = (j["count_mismatch"] as? Bool) ?? false
        let devImg = (j["has_developer_image"] as? Bool) ?? false
        let hit = !susp.isEmpty || !unwhite.isEmpty || mismatch || devImg
        return CheckResult(
            id: "RT-01", title: "dyld 镜像双枚举白名单审计", category: .runtimeTamper,
            status: hit ? .hit : .clean, strength: (!susp.isEmpty || mismatch) ? .critical : (hit ? .strong : .info),
            score: (!susp.isEmpty || mismatch) ? 90 : (hit ? 45 : 0),
            confidence: 0.98, layer: "LowLevel",
            summary: hit ? "发现可疑/未白名单镜像、枚举矛盾或 /Developer 镜像" : "dyld 双枚举一致且全部命中合法前缀",
            evidence: [
                "dyld_count": "\(j["dyld_count"] ?? 0)", "task_dyld_count": "\(j["task_dyld_count"] ?? 0)",
                "count_mismatch": "\(mismatch)", "suspicious": susp.joined(separator: ", "),
                "unwhitelisted": unwhite.prefix(8).joined(separator: ", "),
                "has_developer_image": "\(devImg)"
            ],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkRT02VMRegions() throws -> CheckResult {
        let j = try NativeJSON.consume(env_vm_region_scan_json(), requiring: ["scanned", "complete", "hidden_macho_count", "rwx_regions", "anon_rx_regions"])
        guard (j["scanned"] as? Int ?? 0) > 0 else { throw ProbeError("未读取到内存区域") }
        let rwx = (j["rwx_regions"] as? Int) ?? 0
        let hidden = (j["hidden_macho_count"] as? Int) ?? 0
        let anonRx = (j["anon_rx_regions"] as? Int) ?? 0
        let hit = rwx > 0 || hidden > 0
        if !hit && j["complete"] as? Bool != true { throw ProbeError("内存区域扫描未完成", .insufficientData) }
        return CheckResult(
            id: "RT-02", title: "匿名可执行页 / 隐藏 Mach-O (反 Unlink)", category: .runtimeTamper,
            status: hit ? .hit : .clean, strength: hit ? .critical : (anonRx > 4 ? .weak : .info),
            score: hit ? 85 : 0, confidence: 0.95, layer: "LowLevel",
            summary: hit ? "发现非法 RWX 页或摘链隐藏 Mach-O 镜像" : "未发现 RWX 或隐藏 Mach-O 页",
            evidence: j.mapValues { "\($0)" },
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkRT03FunctionHooks() throws -> CheckResult {
        let j = try NativeJSON.consume(env_function_hooks_audit_json(), requiring: ["checked", "suspicious", "hits"])
        let susp = (j["suspicious"] as? Int) ?? 0
        guard (j["checked"] as? Int ?? 0) > 0 else { throw ProbeError("未取得函数样本") }
        let hits = (j["hits"] as? [[String: Any]]) ?? []
        var ev: [String: String] = ["checked": "\(j["checked"] ?? 0)", "suspicious": "\(susp)"]
        if !hits.isEmpty {
            ev["hits"] = hits.map { "\($0["sym"] ?? "")(\($0["image"] ?? ""),tramp=\($0["trampoline"] ?? false))" }.joined(separator: "; ")
        }
        return CheckResult(
            id: "RT-03", title: "系统函数 dladdr 归属与 Inline Hook", category: .runtimeTamper,
            status: susp > 0 ? .hit : .clean, strength: susp > 0 ? .critical : .info,
            score: susp > 0 ? 95 : 0, confidence: 0.98, layer: "LowLevel",
            summary: susp > 0 ? "关键系统函数归属异常或入口出现 trampoline" : "关键系统函数地址与入口指令正常",
            evidence: ev, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkRT04TextIntegrity(context: DetectorContext) throws -> CheckResult {
        let execPath = Bundle.main.executablePath ?? ""
        let j = try NativeJSON.consume(env_macho_text_hashes_json(execPath), requiring: ["ok", "disk_ok", "mem_sha256", "disk_sha256", "mem_disk_match", "text_writable", "text_protection_ok", "disk_cryptid"])
        try ProbeValidation.text(j)
        let diskOk = (j["disk_ok"] as? Bool) ?? false
        let match = (j["mem_disk_match"] as? Bool) ?? false
        let writable = (j["text_writable"] as? Bool) ?? false
        let memHash = (j["mem_sha256"] as? String) ?? ""
        let diskHash = (j["disk_sha256"] as? String) ?? ""
        let memCrypt = (j["mem_cryptid"] as? Int) ?? 0
        let diskCrypt = (j["disk_cryptid"] as? Int) ?? 0
        let manifestMatch: Bool? = context.goldenManifest.map { $0.textSectionSHA256.lowercased() == diskHash.lowercased() }

        let ev: [String: String] = [
            "disk_ok": "\(diskOk)", "text_size": "\(j["text_size"] ?? 0)", "mem_sha256": String(memHash.prefix(20)) + "...",
            "disk_sha256": String(diskHash.prefix(20)) + "...", "mem_disk_match": "\(match)",
            "text_writable": "\(writable)", "disk_cryptid": "\(diskCrypt)", "mem_cryptid": "\(memCrypt)",
            "first_diff_off": "\(j["first_diff_offset"] ?? 0)", "diff_bytes": "\(j["diff_byte_count"] ?? 0)",
            "golden_match": manifestMatch.map { "\($0)" } ?? "no_manifest"
        ]

        if manifestMatch == nil && match && !writable { throw ProbeError("未取得可信格式的代码基线", .unavailable) }
        let hit = writable || (diskOk && diskCrypt == 0 && !match) || (manifestMatch == false)
        return CheckResult(
            id: "RT-04", title: "__TEXT,__text 内存↔磁盘↔黄金基线哈希", category: .runtimeTamper,
            status: hit ? .hit : .clean, strength: hit ? .critical : .info,
            score: hit ? 95 : 0, confidence: 0.99, layer: "LowLevel",
            summary: hit ? "主二进制代码段可写、内存与磁盘不一致或偏离 Golden Manifest" : "无 FairPlay 干扰，__TEXT,__text 字节级完全一致",
            evidence: ev, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkRT05GOTAudit() throws -> CheckResult {
        let j = try NativeJSON.consume(env_got_audit_self_json(), requiring: ["ok", "suspicious", "entries", "total_slots"])
        let susp = (j["suspicious"] as? Int) ?? 0
        guard (j["total_slots"] as? Int ?? 0) > 0 else { throw ProbeError("无可核对槽位", .unavailable) }
        let entries = (j["entries"] as? [[String: Any]]) ?? []
        var ev: [String: String] = ["total_slots": "\(j["total_slots"] ?? 0)", "suspicious": "\(susp)"]
        if !entries.isEmpty {
            ev["entries"] = entries.prefix(8).map { "\($0["sect"] ?? "")->\($0["image"] ?? "")" }.joined(separator: "; ")
        }
        return CheckResult(
            id: "RT-05", title: "PLT/GOT / 符号重绑定检测 (反 fishhook)", category: .runtimeTamper,
            status: susp > 0 ? .hit : .clean, strength: susp > 0 ? .critical : .info,
            score: susp > 0 ? 85 : 0, confidence: 0.94, layer: "LowLevel",
            summary: susp > 0 ? "发现指向白名单外模块的 GOT/符号槽位" : "GOT / 懒加载指针归属正常",
            evidence: ev, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkRT06ObjCSwizzle(context: DetectorContext) throws -> CheckResult {
        let j = try NativeJSON.consume(env_objc_swizzle_and_classes_json(Bundle.main.bundlePath), requiring: ["swizzles", "suspicious_classes", "class_count"])
        guard (j["class_count"] as? Int ?? 0) > 0 else { throw ProbeError("未取得运行时类列表") }
        let swizzles = (j["swizzles"] as? [[String: Any]]) ?? []
        let badClasses = (j["suspicious_classes"] as? [String]) ?? []
        let hit = !swizzles.isEmpty || !badClasses.isEmpty
        return CheckResult(
            id: "RT-06", title: "ObjC Method Swizzling 与可疑动态类", category: .runtimeTamper,
            status: hit ? .hit : .clean, strength: hit ? .critical : .info,
            score: hit ? 85 : 0, confidence: 0.96, layer: "LowLevel",
            summary: hit ? "敏感类方法 IMP 被外部模块劫持或发现可疑类名" : "敏感 ObjC 方法归属与类列表正常",
            evidence: [
                "class_count": "\(j["class_count"] ?? 0)",
                "swizzles": swizzles.map { "\($0["class"] ?? "").\($0["sel"] ?? "")->\($0["image"] ?? "")" }.joined(separator: "; "),
                "suspicious_classes": badClasses.joined(separator: ", ")
            ],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkRT07SwiftIntegrity() throws -> CheckResult {
        let res = { () -> (Bool, [String: String]) in
            let mainExec = Bundle.main.executablePath ?? ""
            var info = Dl_info()
            let fn: @convention(c) () -> Int = { return 42 }
            let ptr = unsafeBitCast(fn, to: UnsafeMutableRawPointer.self)
            let ok = dladdr(ptr, &info) != 0
            let fname = info.dli_fname.map { String(cString: $0) } ?? "<anon>"
            let inSelf = ok && (fname == mainExec || fname.hasSuffix("/" + (Bundle.main.infoDictionary?["CFBundleExecutable"] as? String ?? "")))
            return (inSelf, ["image": fname, "in_self": "\(inSelf)"])
        }()
        if res.1["image"] == "<anon>" { throw ProbeError("函数映像归属不可读", .unavailable) }
        return CheckResult(
            id: "RT-07", title: "Swift 函数指针归属校验", category: .runtimeTamper,
            status: res.0 ? .clean : .hit, strength: res.0 ? .info : .critical,
            score: res.0 ? 0 : 80, confidence: 0.93, layer: "LowLevel",
            summary: res.0 ? "Swift 校验函数位于主二进制代码段内" : "Swift 函数指针异常指向主二进制外",
            evidence: res.1, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkRT08SvcCrossCheck() throws -> CheckResult {
        let res = try { () throws -> (Bool, [String: String]) in
            let id = try NativeJSON.consume(env_crosscheck_identity_syscalls_json(), requiring: ["svc_available", "mismatch", "raw_machine"])
            let p1 = try NativeJSON.consume(env_crosscheck_path_json("/var/jb"), requiring: ["raw_access", "libc_access", "libc_stat", "raw_stat", "raw_open_ok", "mismatch"])
            let p2 = try NativeJSON.consume(env_crosscheck_path_json("/Applications/Cydia.app"), requiring: ["raw_access", "libc_access", "libc_stat", "raw_stat", "raw_open_ok", "mismatch"])
            guard id["svc_available"] as? Bool == true else { throw ProbeError("当前平台不可比较", .notApplicable) }
            guard (id["raw_ppid"] as? Int ?? -1) >= 0,
                  let rawMachine = id["raw_machine"] as? String, !rawMachine.isEmpty,
                  let machine = id["libc_machine"] as? String, !machine.isEmpty else {
                throw ProbeError("缺少可对照的进程或机型读数", .unavailable)
            }
            let mm = ((id["mismatch"] as? Bool) ?? false) ||
                     ((p1["mismatch"] as? Bool) ?? false) ||
                     ((p2["mismatch"] as? Bool) ?? false)
            let ev: [String: String] = [
                "svc_available": "\(id["svc_available"] ?? false)",
                "identity_mismatch": "\(id["mismatch"] ?? false)",
                "jb_path_mismatch": "\(p1["mismatch"] ?? false)",
                "cydia_path_mismatch": "\(p2["mismatch"] ?? false)",
                "libc_ppid": "\(id["libc_ppid"] ?? -1)", "raw_ppid": "\(id["raw_ppid"] ?? -1)",
                "libc_cs": "\(id["libc_cs"] ?? 0)", "raw_cs": "\(id["raw_cs"] ?? 0)"
            ]
            return (mm, ev)
        }()
        return CheckResult(
            id: "RT-08", title: "libc ↔ 裸 ARM64 svc #0x80 全量交叉", category: .runtimeTamper,
            status: res.0 ? .hit : .clean, strength: res.0 ? .critical : .info,
            score: res.0 ? 95 : 0, confidence: 0.99, layer: "LowLevel",
            summary: res.0 ? "已采集的两组系统调用结果存在差异，请复核" : "已取得的可比系统调用读数一致",
            evidence: res.1, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkRT09Debugger(config: ScanConfig) throws -> CheckResult {
        if config.allowDebugEnvironment { throw ProbeError("已按开发配置跳过", .notApplicable) }
        let j = try NativeJSON.consume(env_debugger_audit_json(), requiring: ["ok", "traced_libc", "traced_raw", "flag_mismatch", "ppid", "isatty"])
        let traced = ((j["traced_libc"] as? Bool) ?? false) || ((j["traced_raw"] as? Bool) ?? false)
        let mismatch = (j["flag_mismatch"] as? Bool) ?? false
        let ppid = (j["ppid"] as? Int) ?? 1
        let isatty = (j["isatty"] as? Bool) ?? false
        let hit = !config.allowDebugEnvironment && (traced || mismatch || ppid != 1 || isatty)
        return CheckResult(
            id: "RT-09", title: "调试器附加 (P_TRACED/ppid/isatty)", category: .runtimeTamper,
            status: hit ? .hit : .clean,
            strength: hit ? ((traced || mismatch) ? .critical : .strong) : .info,
            score: hit ? ((traced || mismatch) ? 90 : 45) : 0,
            confidence: 0.99, layer: "LowLevel",
            summary: hit ? "检测到调试器附加或非 launchd 父进程" : "未发现调试器附加状态",
            evidence: j.mapValues { "\($0)" }, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkRT10ExceptionPorts(config: ScanConfig) throws -> CheckResult {
        if config.allowDebugEnvironment { throw ProbeError("已按开发配置跳过", .notApplicable) }
        let j = try NativeJSON.consume(env_exception_ports_audit_json(), requiring: ["kr", "valid_count", "early_valid_count"])
        let valid = (j["valid_count"] as? Int) ?? 0
        let earlyValid = (j["early_valid_count"] as? Int) ?? 0
        let hit = !config.allowDebugEnvironment && (valid > 0 || earlyValid > 0)
        return CheckResult(
            id: "RT-10", title: "Mach 异常端口接管探测", category: .runtimeTamper,
            status: hit ? .hit : .clean, strength: hit ? .strong : .info,
            score: hit ? 50 : 0, confidence: 0.9, layer: "LowLevel",
            summary: hit ? "检测到有效的任务级异常端口（可能为调试器/Frida）" : "未发现接管的异常端口",
            evidence: j.mapValues { "\($0)" }, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkRT11HardwareBreakpoints(config: ScanConfig) throws -> CheckResult {
        if config.allowDebugEnvironment { throw ProbeError("已按开发配置跳过", .notApplicable) }
        let j = try NativeJSON.consume(env_hardware_breakpoints_audit_json(), requiring: ["kr", "thread_count", "active_bvr", "active_wvr"])
        guard (j["read_count"] as? Int ?? 0) > 0 else { throw ProbeError("线程调试状态不可读", .unavailable) }
        let bvr = (j["active_bvr"] as? Int) ?? 0
        let wvr = (j["active_wvr"] as? Int) ?? 0
        let hit = !config.allowDebugEnvironment && (bvr > 0 || wvr > 0)
        return CheckResult(
            id: "RT-11", title: "ARM64 硬件断点/观察点寄存器", category: .runtimeTamper,
            status: hit ? .hit : .clean, strength: hit ? .critical : .info,
            score: hit ? 90 : 0, confidence: 0.99, layer: "LowLevel",
            summary: hit ? "检测到激活的硬件断点/观察点寄存器" : "已读取的线程中未见激活的断点",
            evidence: j.mapValues { "\($0)" }, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkRT12ThreadsStackFDs() throws -> CheckResult {
        let j = try NativeJSON.consume(env_threads_stack_fds_audit_json(), requiring: ["thread_count", "bad_threads", "bad_fds", "bad_stack_frames"])
        guard (j["thread_count"] as? Int ?? 0) > 0 else { throw ProbeError("未取得线程列表") }
        let badThreads = (j["bad_threads"] as? [String]) ?? []
        let badFDs = (j["bad_fds"] as? [String]) ?? []
        let badStack = (j["bad_stack_frames"] as? Int) ?? 0
        let hit = !badThreads.isEmpty || !badFDs.isEmpty || badStack > 0
        return CheckResult(
            id: "RT-12", title: "异常线程名 / 调用栈 / 打开 FD 审计", category: .runtimeTamper,
            status: hit ? .hit : .clean, strength: (!badThreads.isEmpty || !badFDs.isEmpty) ? .critical : (hit ? .strong : .info),
            score: (!badThreads.isEmpty || !badFDs.isEmpty) ? 90 : (hit ? 40 : 0),
            confidence: 0.97, layer: "LowLevel",
            summary: hit ? "命中 Frida/插桩线程名、栈帧或异常 FD" : "线程名、栈帧及打开文件描述符正常",
            evidence: [
                "thread_count": "\(j["thread_count"] ?? 0)",
                "bad_stack_frames": "\(badStack)",
                "bad_threads": badThreads.joined(separator: ", "),
                "bad_fds": badFDs.joined(separator: ", ")
            ],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkRT13Timing() throws -> CheckResult {
        let j = try NativeJSON.consume(env_timing_benchmark_json(), requiring: ["median_ns", "ratio_max_min"])
        guard (j["median_ns"] as? Int ?? 0) > 0 else { throw ProbeError("计时数据无效") }
        let medNs = (j["median_ns"] as? NSNumber)?.uint64Value ?? 0
        let ratio = (j["ratio_max_min"] as? Double) ?? 1.0
        // 4000 simple XOR steps take ~5-50us on ARM64; >2ms median hints heavy tracing/single-step
        let process = ProcessInfo.processInfo
        if process.isLowPowerModeEnabled || process.thermalState.rawValue >= ProcessInfo.ThermalState.serious.rawValue || ratio > 25 {
            return .note("RT-13", "CPU 计时基准", .observation, "存在节能、温控或调度抖动，计时结果仅供参考",
                         evidence: j.mapValues { String(describing: $0) })
        }
        let hit = medNs > 2_000_000
        return CheckResult(
            id: "RT-13", title: "纯 CPU 指令耗时基准 (反单步/Stalker)", category: .runtimeTamper,
            status: hit ? .hit : .clean, strength: hit ? .medium : .info,
            score: hit ? 20 : 0, confidence: 0.68, layer: "LowLevel",
            summary: hit ? "微基准耗时出现显著尖峰或极高抖动" : "指令执行耗时处于正常范围",
            evidence: j.mapValues { "\($0)" }, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkRT14MachOSignature(config: ScanConfig, context: DetectorContext, carrier: inout CarrierProfile) throws -> CheckResult {
        let execPath = Bundle.main.executablePath ?? ""
        let j = try NativeJSON.consume(env_macho_audit_self_json(execPath), requiring: ["ok", "has_cs", "superblob_ok", "directory_ok", "expected_pages", "pages_checked", "page_mismatch", "cdhash", "team_id", "load_dylibs", "rpaths", "cms_signers", "cryptid"])
        guard let loadDylibs = j["load_dylibs"] as? [String], !loadDylibs.isEmpty,
              let rpaths = j["rpaths"] as? [String] else { throw ProbeError("依赖列表读取失败") }
        if let gm = context.goldenManifest {
            carrier.baselineChecks["依赖"] = gm.loadDylibs == loadDylibs && gm.rpaths == rpaths ? .clean : .hit
        } else { carrier.baselineChecks["依赖"] = .unavailable }
        try ProbeValidation.signature(j)
        carrier.diskSignatureChecked = true
        let cdhash = (j["cdhash"] as? String) ?? ""
        let team = (j["team_id"] as? String) ?? ""
        let pageMismatch = (j["page_mismatch"] as? Int) ?? 0
        let cmsSigners = (j["cms_signers"] as? Int) ?? 0
        let cryptID = (j["cryptid"] as? Int) ?? 0
        carrier.cdHashDisk = cdhash
        carrier.teamID = team
        carrier.cryptID = cryptID
        carrier.cmsSignerCount = cmsSigners

        var extraDylibs: [String] = []
        if let gm = context.goldenManifest {
            let allowed = Set(gm.loadDylibs)
            extraDylibs = loadDylibs.filter { !allowed.contains($0) }
        }
        var strictIssues: [String] = []
        if config.strictBindingMode {
            if !config.expectedTeamID.isEmpty && team != config.expectedTeamID { strictIssues.append("teamID=\(team)") }
            if !config.expectedCDHash.isEmpty && cdhash.lowercased() != config.expectedCDHash.lowercased() { strictIssues.append("cdhash") }
        }
        let hit = pageMismatch > 0 || carrier.baselineChecks["依赖"] == .hit || !strictIssues.isEmpty
        guard hit || context.goldenManifest != nil else { throw ProbeError("签名页面已校验，缺少依赖基线", .unavailable) }
        return CheckResult(
            id: "RT-14", title: "Mach-O LoadCmd / LC_CODE_SIGNATURE 解析", category: .runtimeTamper,
            status: hit ? .hit : .clean, strength: hit ? .critical : .info,
            score: hit ? 95 : 0, confidence: 0.99, layer: "LowLevel",
            summary: hit ? "CodeDirectory 页校验失败、依赖基线变化 或严格绑定失配" : "磁盘 Mach-O 签名页校验通过（已记录载体信息）",
            evidence: [
                "cdhash_disk": cdhash, "team_id": team, "cryptid": "\(cryptID)",
                "expected_pages": "\(j["expected_pages"] ?? 0)", "pages_checked": "\(j["pages_checked"] ?? 0)", "page_mismatch": "\(pageMismatch)",
                "cms_signers": "\(cmsSigners)", "has_restrict": "\(j["has_restrict"] ?? false)",
                "extra_dylibs": extraDylibs.joined(separator: ", "),
                "strict_issues": strictIssues.joined(separator: ", ")
            ],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkRT15CSOps(config: ScanConfig, context: DetectorContext, carrier: inout CarrierProfile) throws -> CheckResult {
        let j = context.csops.data
        let rawStatus = (j["raw_status"] as? NSNumber)?.uint32Value ?? 0
        let rawOk = (j["raw_ok"] as? Bool) ?? false
        let mismatch = (j["mismatch"] as? Bool) ?? false
        let kernCDHash = (j["cdhash"] as? String) ?? ""
        guard rawOk, j["raw_status"] is NSNumber else { throw ProbeError("内核签名状态不可读", .unavailable) }
        carrier.kernelStatusChecked = true
        carrier.cdHashKernel = kernCDHash
        carrier.codeSignStatusHex = String(format: "0x%08x", rawStatus)

        var flagNames: [String] = []
        if rawStatus & ENV_CS_VALID != 0 { flagNames.append("CS_VALID") }
        if rawStatus & ENV_CS_ADHOC != 0 { flagNames.append("CS_ADHOC") }
        if rawStatus & ENV_CS_GET_TASK_ALLOW != 0 { flagNames.append("CS_GET_TASK_ALLOW") }
        if rawStatus & ENV_CS_INSTALLER != 0 { flagNames.append("CS_INSTALLER") }
        if rawStatus & ENV_CS_INVALID_ALLOWED != 0 { flagNames.append("CS_INVALID_ALLOWED") }
        if rawStatus & ENV_CS_HARD != 0 { flagNames.append("CS_HARD") }
        if rawStatus & ENV_CS_KILL != 0 { flagNames.append("CS_KILL") }
        if rawStatus & ENV_CS_RESTRICT != 0 { flagNames.append("CS_RESTRICT") }
        if rawStatus & ENV_CS_PLATFORM_BINARY != 0 { flagNames.append("CS_PLATFORM_BINARY") }
        if rawStatus & ENV_CS_DEBUGGED != 0 { flagNames.append("CS_DEBUGGED") }
        carrier.codeSignFlags = flagNames
        carrier.entitlements = context.carrierEntitlementKeys

        let invalid = rawOk && (rawStatus & ENV_CS_VALID) == 0
        let cdMismatch = !kernCDHash.isEmpty && !carrier.cdHashDisk.isEmpty &&
                         kernCDHash.lowercased() != carrier.cdHashDisk.lowercased()
        let unexpectedPriv = context.carrierEntitlementKeys.filter {
            highRiskEntitlements.contains($0) && !config.customEntitlementAllowlist.contains($0)
        }
        let hardHit = invalid || mismatch || cdMismatch || !unexpectedPriv.isEmpty
        if !hardHit && (kernCDHash.isEmpty || carrier.cdHashDisk.isEmpty || !context.entitlementsReadable) {
            throw ProbeError("内核标志已读取，CDHash 或有效权限信息不完整", .insufficientData)
        }
        return CheckResult(
            id: "RT-15", title: "csops 内核签名状态与 Entitlements", category: .runtimeTamper,
            status: hardHit ? .hit : .clean, strength: hardHit ? .critical : .info,
            score: hardHit ? 95 : 0, confidence: 0.99, layer: "LowLevel",
            summary: hardHit ? "CS_VALID 缺失、CDHash 矛盾或含未授权高危私有权限" : "内核签名状态有效（flags 已写入载体信息）",
            evidence: [
                "status_hex": carrier.codeSignStatusHex, "flags": flagNames.joined(separator: ", "),
                "cdhash_kernel": kernCDHash, "cdhash_mismatch": "\(cdMismatch)",
                "csops_mismatch": "\(mismatch)", "unexpected_priv_ent": unexpectedPriv.joined(separator: ", ")
            ],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkRT16ProvisioningAndResources(config: ScanConfig, context: DetectorContext, carrier: inout CarrierProfile) throws -> CheckResult {
        let res = { () -> (Bool, [String: String]) in
            let bundle = Bundle.main
            carrier.bundleIdentifier = bundle.bundleIdentifier ?? ""
            carrier.bundlePath = bundle.bundlePath
            var issues: [String] = []
            var ev: [String: String] = ["bundle_id": carrier.bundleIdentifier]

            if let provURL = bundle.url(forResource: "embedded", withExtension: "mobileprovision"),
               let data = try? Data(contentsOf: provURL),
               let plist = Self.extractPlistFromCMS(data) {
                carrier.hasMobileProvision = true
                carrier.provisionName = (plist["Name"] as? String) ?? ""
                if let exp = plist["ExpirationDate"] as? Date {
                    carrier.provisionExpiration = ISO8601DateFormatter().string(from: exp)
                }
                carrier.provisionsAllDevices = (plist["ProvisionsAllDevices"] as? Bool) ?? false
                carrier.provisionedDeviceCount = (plist["ProvisionedDevices"] as? [Any])?.count ?? 0
                if let teams = plist["TeamIdentifier"] as? [String], let first = teams.first, carrier.teamID.isEmpty {
                    carrier.teamID = first
                }
                ev["provision_name"] = carrier.provisionName
                ev["provisions_all"] = "\(carrier.provisionsAllDevices)"
                ev["provision_devices"] = "\(carrier.provisionedDeviceCount)"
                carrier.signingMode = carrier.provisionsAllDevices ? "enterprise_inhouse" :
                    (carrier.codeSignFlags.contains("CS_GET_TASK_ALLOW") ? "development_or_personal" : "adhoc")
            } else {
                carrier.hasMobileProvision = false
            }

            if let rURL = bundle.appStoreReceiptURL {
                if FileManager.default.fileExists(atPath: rURL.path) {
                    carrier.appReceiptKind = rURL.lastPathComponent
                } else {
                    carrier.appReceiptKind = "none"
                }
                ev["receipt"] = carrier.appReceiptKind
            }

            if let gm = context.goldenManifest {
                carrier.goldenManifestLoaded = true
                var resBad: [String] = []
                for (rel, expectedHash) in gm.resourcesSHA256 {
                    let full = bundle.bundleURL.appendingPathComponent(rel).path
                    let h = NativeJSON.consumeString(env_file_sha256_hex(full))
                    if !h.isEmpty {
                        if h.lowercased() != expectedHash.lowercased() { resBad.append(rel) }
                    } else {
                        resBad.append("missing:\(rel)")
                    }
                }
                for (k, expectedVal) in gm.infoPlistPin {
                    let actual = (bundle.infoDictionary?[k]).map { "\($0)" } ?? ""
                    if actual != expectedVal { resBad.append("plist:\(k)") }
                }
                if gm.resourcesSHA256["Assets.car"] == nil && bundle.url(forResource: "Assets", withExtension: "car") != nil {
                    resBad.append("extra:Assets.car")
                }
                carrier.baselineChecks["资源与配置"] = resBad.isEmpty ? .clean : .hit
                ev["golden_manifest"] = resBad.isEmpty ? "matched" : "mismatch"
                if !resBad.isEmpty {
                    ev["resource_mismatches"] = resBad.joined(separator: ", ")
                    issues.append("resources")
                }
            } else {
                carrier.baselineChecks["资源与配置"] = .unavailable
                carrier.goldenManifestLoaded = false
                ev["golden_manifest"] = "missing"
            }

            if config.strictBindingMode && !config.expectedBundleID.isEmpty && carrier.bundleIdentifier != config.expectedBundleID {
                issues.append("bundle_id_mismatch")
            }
            return (!issues.isEmpty, ev)
        }()
        if config.strictBindingMode && config.bindingFields.isEmpty {
            throw ProbeError("严格绑定未配置身份期望值", .notRun)
        }
        if !res.0 && !carrier.goldenManifestLoaded { throw ProbeError("基线缺失或格式错误", .unavailable) }
        return CheckResult(
            id: "RT-16", title: "重签载体识别与 Golden Manifest 资源校验", category: .runtimeTamper,
            status: res.0 ? .hit : .clean, strength: res.0 ? .critical : .info,
            score: res.0 ? 85 : 0, confidence: 0.96, layer: "Public",
            summary: res.0 ? "资源、配置或 Bundle ID 与期望值不符" : "载体信息已解析，资源与黄金基线校验完成",
            evidence: res.1, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func extractPlistFromCMS(_ data: Data) -> [String: Any]? {
        guard let start = data.range(of: Data("<?xml".utf8)),
              let end = data.range(of: Data("</plist>".utf8), in: start.lowerBound..<data.endIndex) else {
            return nil
        }
        let slice = data.subdata(in: start.lowerBound..<end.upperBound)
        return (try? PropertyListSerialization.propertyList(from: slice, format: nil)) as? [String: Any]
    }
}
