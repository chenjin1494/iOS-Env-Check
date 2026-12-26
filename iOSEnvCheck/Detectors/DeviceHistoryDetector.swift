import Foundation

enum DeviceHistoryDetector {
    static func runAll(state: HistoryState, reading: DeviceReading, eligible: Bool) -> [CheckResult] {
        [
            .run("DEV-01", "首次确认本机基线") {
                if state.mayEnroll {
                    return .note("DEV-01", "首次确认本机基线", eligible ? .notRun : .insufficientData,
                                 eligible ? "可在硬件页核对后确认，本次尚未写入" : "核心读数缺失或有待复核的异常，暂不可建立基线")
                }
                let history = try state.require()
                let metadata = ["revision": history.revision, "scans": String(history.scans)]
                guard let same = reading.compare(.identity, with: history.reference) else {
                    throw ProbeError("本次机型或主板缺失", .insufficientData)
                }
                return same ? .note("DEV-01", "首次确认本机基线", .clean, "与用户确认的本机型号、主板一致", evidence: metadata)
                    : .discrepancy("DEV-01", "首次确认本机基线", "本机型号或主板不同，原基线保持不变", metadata, score: 35)
            },
            .run("DEV-02", "CPU 核心配置变化") { try compare("DEV-02", .cpu, state, reading) },
            .run("DEV-03", "物理内存变化") { try compare("DEV-03", .memory, state, reading) },
            .run("DEV-04", "存储容量档位变化") { try compare("DEV-04", .storage, state, reading) },
            .run("DEV-05", "GPU 能力变化") { try compare("DEV-05", .gpu, state, reading) },
            .run("DEV-06", "摄像头组合变化") { try compare("DEV-06", .cameras, state, reading) },
            .run("DEV-07", "屏幕规格变化") { try compare("DEV-07", .screen, state, reading) },
            .run("DEV-08", "生物识别类型变化") { try compare("DEV-08", .biometry, state, reading) },
            .run("DEV-09", "连续扫描稳定性") {
                let h = try state.require()
                guard h.scans >= 2, reading.coreAvailable, reading.sameClockSequence(as: h.last) else {
                    throw ProbeError("至少需要确认后再完成两次时间有效的扫描", .insufficientData)
                }
                let changes = reading.changes(from: h.last)
                let prior = h.last.changes(from: h.reference)
                let confirmed = Set(prior).intersection(reading.changes(from: h.reference)).sorted()
                let evidence = ["previous_scans": "\(h.scans)", "previous_stable": "\(h.consecutive)",
                                "since_previous": changes.joined(separator: "、"), "repeated": confirmed.joined(separator: "、")]
                let stable = changes.isEmpty && prior.isEmpty
                return .note("DEV-09", "连续扫描稳定性", stable ? .clean : .observation,
                             stable ? "可比较项目连续三次一致" : "出现变化，已区分短时波动和重复差异", evidence: evidence)
            },
            .run("DEV-10", "基线完整性与版本") {
                if case .damaged = state {
                    return .discrepancy("DEV-10", "基线完整性与版本", "本机记录未通过认证，暂停所有历史比对", [:], score: 30)
                }
                let h = try state.require()
                let same = h.revision == CatalogPins.revision
                return .note("DEV-10", "基线完整性与版本", same ? .clean : .observation,
                             same ? "本地 HMAC 与记录结构有效" : "数据认证通过，建立基线后规则库有更新",
                             evidence: ["schema": "\(h.version)", "catalog": h.revision, "current": CatalogPins.revision])
            }
        ]
    }

    private static func compare(_ id: String, _ field: DeviceReading.Field, _ state: HistoryState,
                                _ current: DeviceReading) throws -> CheckResult {
        let history = try state.require()
        let title = "\(field.rawValue)基线比对"
        guard current.compare(.identity, with: history.reference) == true else {
            throw ProbeError("机型或主板不可比，避免连带告警", .insufficientData)
        }
        guard let match = current.compare(field, with: history.reference) else {
            throw ProbeError("建立基线时或本次未取得该项证据", .insufficientData)
        }
        let repeated = !match && history.scans >= 2 &&
            history.last.compare(field, with: history.reference) == false && current.compare(field, with: history.last) == true
        let upgraded = current.build != history.reference.build
        let evidence = ["repeat": "\(repeated)", "os_changed": "\(upgraded)"]
        if match { return .note(id, title, .clean, "与本机确认记录一致", evidence: evidence) }
        if !repeated || (upgraded && [.gpu, .cameras, .screen, .biometry].contains(field)) {
            return .note(id, title, .observation, "读数不同，需复核系统升级、显示模式或访问限制", evidence: evidence)
        }
        return .discrepancy(id, title, "相同差异已连续出现两次，请复核本机配置", evidence, score: 15)
    }

    static func eligible(_ data: DeviceReading, prior: [CheckResult]) -> Bool {
        let required: Set<String> = ["HW-03", "HW-15", "HW-19", "HW-31", "RT-04", "RT-16"]
        return data.suitable && required.isSubset(of: Set(prior.filter { $0.status == .clean }.map(\.id))) &&
            !prior.contains { $0.status == .hit && ($0.strength >= .strong || $0.category == .unofficialHardware) }
    }

    static func historySummary(_ id: String, title: String, state: HistoryState, current: DeviceReading,
                               previous: Bool, requireUpgrade: Bool = false) throws -> CheckResult {
        let history = try state.require()
        let old = previous ? history.last : history.reference
        guard current.coreAvailable else { throw ProbeError("本次硬件读数不完整", .insufficientData) }
        if requireUpgrade && old.build == current.build {
            throw ProbeError("两次扫描的 Build 相同", .notApplicable)
        }
        let compared = DeviceReading.Field.allCases.filter { current.compare($0, with: old) != nil }
        let changed = current.changes(from: old)
        let delta = current.time.timeIntervalSince(old.time)
        guard delta >= 0 else { throw ProbeError("时间倒退，暂停历史比较", .insufficientData) }
        var evidence = ["compared": "\(compared.count)/\(DeviceReading.Field.allCases.count)",
                        "changed": changed.joined(separator: "、"), "days": String(Int(delta / 86_400))]
        if requireUpgrade { evidence["version"] = "\(old.os) → \(current.os)" }
        if id == "HW-30" && delta < 86_400 {
            return .note(id, title, .insufficientData, "距基线未满 24 小时，暂不评价长期稳定性", evidence: evidence)
        }
        return .note(id, title, changed.isEmpty ? .clean : .observation,
                     changed.isEmpty ? "可比较的 \(compared.count) 组读数一致" : "变化项目 · \(changed.joined(separator: "、"))",
                     evidence: evidence)
    }
}
