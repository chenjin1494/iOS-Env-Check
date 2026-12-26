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
            .run("SELF-07", "外部规则来源") {
                guard !config.manifestPin.isEmpty else {
                    throw ProbeError("当前仅有随包摘要，尚未提供独立的发布清单摘要", .notRun)
                }
                let checked = prior.first { $0.id == "RT-17" }?.status == .clean
                return .note("SELF-07", "外部规则来源", checked ? .clean : .insufficientData,
                             checked ? "已核对外部清单所绑定的规则来源" : "外部构建清单尚未通过，请核对 RT-17")
            },
            .run("SELF-08", "离线规格与版本库校验") {
                let valid = DeviceSpecs.table.count == CatalogPins.modelCount && DeviceSpecs.firmware != nil &&
                    CatalogPins.digests.keys.allSatisfy { DeviceSpecs.resource($0) != nil }
                let ev = ["revision": CatalogPins.revision, "models": "\(DeviceSpecs.table.count)",
                          "builds": "\(CatalogPins.buildCount)", "hashes": "\(CatalogPins.digests.count)"]
                guard valid else { return .discrepancy("SELF-08", "离线规格与版本库校验", "资源缺失或摘要不匹配，已停止受影响的查表", ev, score: 60) }
                return .note("SELF-08", "离线规格与版本库校验", .clean, "两份离线库及来源声明与编译时摘要一致", evidence: ev)
            },
            .run("SELF-09", "判定覆盖率与证据质量") {
                let c = Coverage(prior, ids: CheckCatalog.priorIDs)
                let invalid = prior.filter {
                    $0.durationUs == nil || !$0.confidence.isFinite || !(0...1).contains($0.confidence) ||
                    ($0.status != .hit && $0.score != 0) || $0.summary.isEmpty
                }
                let evidence = ["conclusive": "\(c.conclusive)", "informational": "\(c.observations)",
                                "non_conclusive": "\(c.expected - c.conclusive)",
                                "invalid": invalid.map(\.id).joined(separator: ", ")]
                return .note("SELF-09", "判定覆盖率与证据质量", invalid.isEmpty && c.validIDs ? .observation : .insufficientData,
                             "前置检测可判定 \(c.conclusive)/\(c.expected) 项，另有 \(c.observations) 项仅供参考", evidence: evidence)
            },
            .run("SELF-10", "扫描时效与签名信任范围") {
                let now = NativeJSON.nowMs()
                guard !prior.isEmpty, prior.allSatisfy({ $0.timestampMs >= now - 120_000 && $0.timestampMs <= now + 2_000 }) else {
                    throw ProbeError("批次超时或时钟发生变化，请重新扫描", .insufficientData)
                }
                return .note("SELF-10", "扫描时效与签名信任范围", .observation,
                             "前置读数在两分钟内。报告签名见 SELF-03，公钥来源、重放及接收时效需由接收方独立核验。",
                             evidence: ["max_age_s": "120", "signing_policy": "ephemeral", "replay_check": "receiver"])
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
