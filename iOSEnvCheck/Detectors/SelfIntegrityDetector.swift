import Foundation

public enum SelfIntegrityDetector {
    static func runAll(priorResults prior: [CheckResult], config: ScanConfig, carrier: CarrierProfile) -> [CheckResult] {
        [
            .run("SELF-01", "负样本与核心函数自检") {
                let j = try NativeJSON.consume(env_self_canary_json(), requiring: ["passed"])
                guard let passed = j["passed"] as? Bool else { throw ProbeError("缺少自检状态") }
                return CheckResult(id: "SELF-01", title: "负样本与核心函数自检", category: .selfIntegrity,
                    status: passed ? .clean : .hit, strength: passed ? .info : .critical, score: passed ? 0 : 95,
                    confidence: 0.99, layer: "LowLevel", summary: passed ? "自检通过" : "负样本或函数归属异常",
                    evidence: j.mapValues { "\($0)" }, timestampMs: NativeJSON.nowMs())
            },
            .run("SELF-02", "跨通道一致性") { try contradictions(prior) },
            // Finalized after attempting to sign the exact redacted payload.
            .note("SELF-03", "报告签名", .notRun, "等待生成报告"),
            .run("SELF-04", "执行记录与覆盖率") {
                let c = Coverage(prior, ids: CheckCatalog.priorIDs)
                let summary = "有效完成 \(c.completed)/\(c.expected)，跳过 \(c.skipped)，错误 \(c.failed)"
                return .note("SELF-04", "执行记录与覆盖率",
                             !c.validIDs ? .errorAPI : (c.sufficient ? .clean : .insufficientData), summary,
                             evidence: ["missing": c.missing.joined(separator: ","),
                                        "duplicates": c.duplicates.joined(separator: ","),
                                        "unexpected": c.unexpected.joined(separator: ","),
                                        "required_gaps": c.requiredGaps.joined(separator: ","),
                                        "returned": c.returnedBitmap, "completed": c.completedBitmap])
            },
            .run("SELF-05", "构建基线状态") {
                let matched = carrier.goldenManifestMatched
                return .note("SELF-05", "构建基线状态", matched ? .observation : .unavailable,
                             matched ? "已核对代码、依赖、框架和资源" : "基线未完全匹配，详见载体页",
                             evidence: carrier.baselineChecks.mapValues(\.rawValue))
            },
            .run("SELF-06", "检测错误汇总") {
                let errors = prior.filter { $0.status == .errorAPI }.map(\.id)
                return .note("SELF-06", "检测错误汇总", errors.isEmpty ? .clean : .insufficientData,
                             errors.isEmpty ? "前置项未报告接口错误" : "需复查 \(errors.joined(separator: ", "))",
                             evidence: ["error_items": errors.joined(separator: ",")])
            },
            .run("SELF-07", "规则来源") {
                .note("SELF-07", "规则来源", config.enableNetworkProbes ? .unavailable : .skippedOffline,
                      "使用随包规则，未接入可信规则发布服务", layer: "Opt-Server")
            }
        ]
    }

    static func contradictions(_ prior: [CheckResult]) throws -> CheckResult {
        let watched = ["RT-08", "VM-07", "RT-01", "RT-15", "RT-04"]
        let selected = prior.filter { watched.contains($0.id) && $0.status.completed }
        let matches = selected.filter { item in
            switch item.id {
            case "RT-08", "VM-07": return item.status == .hit
            case "RT-01": return item.evidence["count_mismatch"] == "true"
            case "RT-15": return item.evidence["cdhash_mismatch"] == "true" || item.evidence["csops_mismatch"] == "true"
            case "RT-04": return item.evidence["disk_ok"] == "true" &&
                item.evidence["disk_cryptid"] == "0" && item.evidence["mem_disk_match"] == "false"
            default: return false
            }
        }.map(\.id)
        if matches.isEmpty && Set(selected.map(\.id)).count != watched.count {
            throw ProbeError("部分交叉验证缺少有效读数", .insufficientData)
        }
        return .note("SELF-02", "跨通道一致性", matches.isEmpty ? .clean : .observation,
                     matches.isEmpty ? "可比较通道结果一致" : "矛盾已在原检测项计分 · \(matches.joined(separator: ", "))",
                     evidence: ["contradictions": matches.joined(separator: ",")])
    }
}
