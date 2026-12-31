import Foundation
import CoreFoundation

enum CheckCatalog {
    static let groups: [(AnomalyCategory, Int)] = [
        (.jailbreak, 12), (.unofficialHardware, 34), (.runtimeTamper, 17), (.trollStore, 7),
        (.osIntegrity, 20), (.networkProxy, 12), (.virtualizationSpoof, 13),
        (.automationBehavior, 11), (.deviceHistory, 10), (.selfIntegrity, 10)
    ]
    static let ids = groups.flatMap { category, count in
        (1...count).map { category.rawValue + String(format: "-%02d", $0) }
    }
    static let priorIDs = ids.filter { !$0.hasPrefix("SELF-") }
    static let required: Set<String> = [
        "JB-01", "JB-05", "HW-03", "HW-10", "HW-15", "SELF-08", "RT-01", "RT-04", "RT-14",
        "RT-15", "RT-16", "TS-05", "OS-01", "SELF-01", "SELF-04", "SELF-06"
    ]
    static func category(_ id: String) -> AnomalyCategory {
        AnomalyCategory(rawValue: String(id.prefix { $0 != "-" })) ?? .selfIntegrity
    }
}

extension CheckStatus {
    var completed: Bool {
        switch self {
        case .hit, .clean, .carrierNote, .observation: return true
        default: return false
        }
    }
}

public struct Coverage: Codable, Sendable {
    let expected: Int
    let completed: Int
    let conclusive: Int
    let observations: Int
    let skipped: Int
    let failed: Int
    let missing: [String]
    let duplicates: [String]
    let unexpected: [String]
    let requiredGaps: [String]
    let returnedBitmap: String
    let completedBitmap: String
    var validIDs: Bool { missing.isEmpty && duplicates.isEmpty && unexpected.isEmpty }
    var sufficient: Bool { validIDs && requiredGaps.isEmpty && failed == 0 }

    init(_ items: [CheckResult], ids: [String] = CheckCatalog.ids) {
        let byID = Dictionary(grouping: items, by: \.id)
        let unique = ids.compactMap { byID[$0]?.count == 1 ? byID[$0]?.first : nil }
        let done = Set(unique.filter(\.status.completed).map(\.id))
        expected = ids.count
        completed = done.count
        conclusive = unique.filter { $0.status == .hit || $0.status == .clean }.count
        observations = unique.filter { $0.status == .carrierNote || $0.status == .observation }.count
        failed = unique.filter { $0.status == .errorAPI }.count
        skipped = unique.count - completed - failed
        missing = ids.filter { byID[$0] == nil }
        duplicates = byID.filter { $0.value.count > 1 }.keys.sorted()
        unexpected = Set(byID.keys).subtracting(ids).sorted()
        requiredGaps = ids.filter { CheckCatalog.required.contains($0) && !(byID[$0]?.count == 1 && (byID[$0]?.first?.status == .clean || byID[$0]?.first?.status == .hit)) }
        func bitmap(_ present: Set<String>) -> String {
            var bytes = [UInt8](repeating: 0, count: (ids.count + 7) / 8)
            for (index, id) in ids.enumerated() where present.contains(id) {
                bytes[index / 8] |= 1 << (index % 8)
            }
            return bytes.map { String(format: "%02x", $0) }.joined()
        }
        returnedBitmap = bitmap(Set(byID.keys))
        completedBitmap = bitmap(done)
    }
}

struct ProbeError: Error, Sendable {
    let reason: String
    let status: CheckStatus
    init(_ reason: String, _ status: CheckStatus = .errorAPI) {
        self.reason = reason
        self.status = status
    }
}

extension CheckResult {
    static func note(_ id: String, _ title: String, _ status: CheckStatus, _ summary: String,
                     evidence: [String: String] = [:], layer: String = "Public") -> CheckResult {
        CheckResult(id: id, title: title, category: CheckCatalog.category(id), status: status, strength: .info,
                    score: 0, confidence: 0, layer: layer, summary: summary, evidence: evidence,
                    timestampMs: NativeJSON.nowMs())
    }

    static func discrepancy(_ id: String, _ title: String, _ reason: String,
                            _ evidence: [String: String], score: Int = 20, layer: String = "Local") -> CheckResult {
        CheckResult(id: id, title: title, category: CheckCatalog.category(id), status: .hit,
                    strength: score >= 50 ? .strong : (score >= 15 ? .medium : .weak), score: score,
                    confidence: score >= 50 ? 0.9 : 0.7, layer: layer, summary: reason, evidence: evidence,
                    timestampMs: NativeJSON.nowMs())
    }

    static func run(_ id: String, _ title: String, inputs: [ProbeSample] = [],
                    _ operation: () throws -> CheckResult) -> CheckResult {
        let start = DispatchTime.now().uptimeNanoseconds
        var result: CheckResult
        do {
            for input in inputs { if let error = input.error { throw error } }
            result = try operation()
            guard result.id == id, result.category == CheckCatalog.category(id) else {
                throw ProbeError("检测 ID 或分类不匹配")
            }
        } catch let error as ProbeError {
            result = .note(id, title, error.status, error.reason)
        } catch {
            result = .note(id, title, .errorAPI, "采集失败 · \(error.localizedDescription)")
        }
        result.durationUs = NativeJSON.elapsedUs(since: start)
        return result
    }

    var timeLabel: String {
        guard let us = durationUs else { return "未计时" }
        return us == 0 ? "<1 μs" : "\(us) μs"
    }
}

// A shared probe runs once per scan. Its acquisition cost is reported separately.
struct ProbeSample {
    let data: [String: Any]
    let error: ProbeError?
    let durationUs: UInt64
    init(_ operation: () throws -> [String: Any]) {
        let start = DispatchTime.now().uptimeNanoseconds
        do {
            data = try operation()
            error = nil
        } catch {
            data = [:]
            self.error = error as? ProbeError ?? ProbeError("共享采样失败")
        }
        durationUs = NativeJSON.elapsedUs(since: start)
    }
}

enum NativeJSON {
    // Foundation can bridge JSON booleans to 0/1. Do not accept a counter in
    // place of a success flag, or a string in place of a number.
    private static func valid(_ value: Any, for key: String, in object: [String: Any]) -> Bool {
        let number = value as? NSNumber
        let isBool = number.map { CFGetTypeID($0) == CFBooleanGetTypeID() } ?? false
        switch key {
        case "ok", "passed", "complete", "root_seen", "root_ro", "root_snapshot", "libc_ok", "raw_ok", "cdhash_ok",
             "ent_ok", "count_mismatch", "task_dyld_ok", "has_developer_image", "mismatch", "raw_open_ok",
             "has_cs", "superblob_ok", "directory_ok", "disk_ok", "mem_disk_match", "text_writable",
             "text_protection_ok", "cntfrq_ok", "plist_readable", "svc_available", "traced_libc",
             "traced_raw", "flag_mismatch", "isatty", "fork_ok", "raw_fork_ok", "spawn_ok",
             "readable", "proc_enum_ok", "private", "loopback", "fakeip":
            return isBool
        case "hw_machine", "hw_model", "uname_machine", "osversion", "osrelease", "kern_version",
             "raw_machine", "content", "cdhash", "team_id", "ent_xml", "mem_sha256", "disk_sha256", "value":
            return value is String
        case "opened", "load_dylibs", "rpaths", "apple_services", "bad_procs", "bad_ipc", "unwhitelisted",
             "hook_symbols", "bad_threads", "bad_fds", "suspicious_classes", "ips":
            return value is [String]
        case "ports", "mounts", "interfaces": return value is [[String: Any]]
        case "answers", "properties": return value is [String: String]
        case "features":
            guard let flags = value as? [String: Any] else { return false }
            return flags.values.allSatisfy { flag in
                guard let n = flag as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() else { return false }
                return n.doubleValue == 0 || n.doubleValue == 1
            }
        case "hits", "swizzles": return value is [Any]
        case "entries": return object["hit_count"] != nil ? value is [String] : value is [Any]
        case "suspicious" where object["dyld_count"] != nil: return value is [String]
        case "ratio_max_min", "wall_s", "uptime_s", "monotonic_s", "boottime_s", "mach_freq_hz":
            return !isBool && number?.doubleValue.isFinite == true
        case "kr", "dyld_count", "task_dyld_count", "expected_pages", "pages_checked", "page_mismatch",
             "cms_signers", "cryptid", "disk_cryptid", "memsize", "pagesize", "cachelinesize", "ncpu",
             "p_cores", "e_cores", "l1icachesize", "l1dcachesize", "l2cachesize", "physicalcpu", "logicalcpu", "cntfrq", "libc_status", "raw_status", "class_count", "proc_count",
             "hit_count", "bad_stack_frames", "scanned", "hidden_macho_count", "known_trampoline_regions", "rwx_regions", "anon_rx_regions",
             "total_slots", "suspicious", "checked", "ppid", "valid_count", "early_valid_count", "thread_count",
             "read_count", "active_bvr", "active_wvr", "median_ns", "got_count", "open_count", "confirmed_count", "unknown_count",
             "opened_count", "raw_access", "libc_access", "libc_stat", "raw_stat", "count", "anomalous_count", "gai_ret":
            return !isBool && value is Int
        default: return !(value is NSNull)
        }
    }

    static func decode(_ data: Data, requiring keys: [String] = []) throws -> [String: Any] {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any], !obj.isEmpty else {
            throw ProbeError("原生探针未返回有效 JSON")
        }
        if let ok = obj["ok"], !valid(ok, for: "ok", in: obj) { throw ProbeError("原生接口成功标志类型错误") }
        if let ok = obj["ok"] as? Bool, !ok {
            let errno = obj["errno"] as? Int
            let denied = errno == Int(EPERM) || errno == Int(EACCES)
            let detail = obj["reason"] as? String ?? obj["error"] as? String ?? errno.map { "errno=\($0)" } ?? "无有效读数"
            let status: CheckStatus = denied ? .sandboxBlocked : (detail.hasPrefix("dl") ? .unavailable : .errorAPI)
            throw ProbeError("原生探针未完成 · \(detail)", status)
        }
        for key in keys {
            guard let value = obj[key], valid(value, for: key, in: obj) else {
                throw ProbeError("原生结果字段缺失或类型错误 · \(key)")
            }
        }
        if let kr = obj["kr"] as? Int, kr != 0 { throw ProbeError("Mach 接口返回 \(kr)") }
        return obj
    }

    static func consume(_ ptr: UnsafeMutablePointer<CChar>?, requiring keys: [String]) throws -> [String: Any] {
        guard let ptr else { throw ProbeError("原生探针未返回数据") }
        defer { env_free(ptr) }
        return try decode(Data(bytes: ptr, count: strlen(ptr)), requiring: keys)
    }

    static func consumeString(_ ptr: UnsafeMutablePointer<CChar>?) -> String {
        guard let ptr else { return "" }
        defer { env_free(ptr) }
        return String(validatingCString: ptr) ?? ""
    }

    static func nowMs() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }
    static func elapsedUs(since start: UInt64) -> UInt64 {
        (DispatchTime.now().uptimeNanoseconds - start) / 1_000
    }
}
