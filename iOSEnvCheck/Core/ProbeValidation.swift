import Foundation

enum ProbeValidation {
    static func mounts(_ j: [String: Any]) throws -> [String: Any] {
        guard let count = j["count"] as? Int, count > 0, j["root_seen"] as? Bool == true,
              j["root_ro"] is Bool, j["root_snapshot"] is Bool, let anomalies = j["anomalous_count"] as? Int,
              (0...count).contains(anomalies), (j["errno"] as? Int ?? 0) == 0 else {
            let code = j["errno"] as? Int ?? 0
            let blocked = code == Int(EPERM) || code == Int(EACCES)
            throw ProbeError("未读取到根卷状态 · errno=\(code)", blocked ? .sandboxBlocked : .errorAPI)
        }
        return j
    }

    static func signature(_ j: [String: Any]) throws {
        guard j["ok"] as? Bool == true, let hasCS = j["has_cs"] as? Bool else {
            throw ProbeError("签名结构读取失败")
        }
        guard hasCS else { throw ProbeError("可执行文件未签名，无可校验签名页", .unavailable) }
        guard j["superblob_ok"] as? Bool == true, j["directory_ok"] as? Bool == true,
              let mismatch = j["page_mismatch"] as? Int, let checked = j["pages_checked"] as? Int,
              let expected = j["expected_pages"] as? Int, (0...max(0,checked)).contains(mismatch) else {
            throw ProbeError("签名结构或页统计无效")
        }
        guard expected > 0, checked == expected, let hash = j["cdhash"] as? String, hash.utf8.count == 40,
              hash.allSatisfy({ $0.isASCII && $0.isHexDigit }) else {
            throw ProbeError("签名格式暂不支持或未完成全部页面校验", .unavailable)
        }
    }

    static func text(_ j: [String: Any]) throws {
        guard j["disk_ok"] as? Bool == true,
              let memory = j["mem_sha256"] as? String, let disk = j["disk_sha256"] as? String,
              memory.utf8.count == 64, disk.utf8.count == 64,
              (memory + disk).allSatisfy({ $0.isASCII && $0.isHexDigit }),
              let matches = j["mem_disk_match"] as? Bool, matches == (memory == disk),
              j["text_protection_ok"] as? Bool == true, j["text_writable"] is Bool, j["disk_cryptid"] is Int else {
            throw ProbeError("磁盘或内存代码段未完整读取")
        }
        guard (j["disk_cryptid"] as? Int) == 0 else {
            throw ProbeError("磁盘代码段已加密，无法进行明文比较", .notApplicable)
        }
    }

    static func dns(_ j: [String: Any]) throws {
        guard let code = j["gai_ret"] as? Int, code == 0, let ips = j["ips"] as? [String], !ips.isEmpty,
              j["fakeip"] is Bool, j["private"] is Bool, j["loopback"] is Bool else {
            throw ProbeError("DNS 解析未取得有效地址 · \(j["gai_ret"] ?? "unknown")")
        }
    }

    static func requireProtectedData(_ available: Bool) throws {
        guard available else { throw ProbeError("受保护数据尚不可用，请解锁后重试", .unavailable) }
    }
}
