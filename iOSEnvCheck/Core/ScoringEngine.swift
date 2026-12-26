import Foundation

public enum ScoringEngine {
    enum Chain: String, CaseIterable {
        case identity, hardware, runtime, network, behavior
        var name: String {
            switch self {
            case .identity: return "身份链"
            case .hardware: return "硬件物理链"
            case .runtime: return "运行时执行链"
            case .network: return "网络出口链"
            case .behavior: return "交互生理链"
            }
        }
    }

    // A result has a single primary chain. The five sums are reconciled to the displayed total.
    static func chain(_ id: String) -> Chain {
        switch id {
        case "RT-17", "NET-10", "OS-20", "SELF-07", "SELF-08", "SELF-10", "RT-14", "RT-15", "RT-16", "HW-01", "SELF-03", "OS-06": return .identity
        case "OS-03", "OS-09", "OS-12", "OS-14", "OS-18": return .hardware
        case "OS-05", "OS-08", "JB-11": return .network
        case "OS-10", "VM-04": return .behavior
        default:
            switch CheckCatalog.category(id) {
            case .trollStore: return .identity
            case .unofficialHardware, .virtualizationSpoof, .deviceHistory: return .hardware
            case .networkProxy: return .network
            case .automationBehavior: return .behavior
            default: return .runtime
            }
        }
    }

    static func evidenceGroup(_ r: CheckResult) -> String {
        switch r.id {
        case "OS-01", "JB-05": return "mounts"
        case "JB-10", "RT-01", "AUTO-01": return "images"
        case "JB-08", "AUTO-05": return "ports"
        case "TS-04", "RT-15": return "signing"
        case "HW-03", "HW-14", "HW-19", "DEV-02", "DEV-03", "DEV-04": return "configuration"
        case "HW-07", "HW-20", "HW-21", "DEV-05": return "gpu"
        case "HW-08", "HW-23", "DEV-07": return "display"
        case "HW-24", "HW-25", "HW-26", "DEV-06": return "camera"
        case "HW-09", "HW-27", "DEV-08": return "peripherals"
        case "OS-12", "OS-13", "OS-14", "OS-17", "HW-10": return "firmware"
        case "HW-30", "OS-09", "OS-18", "DEV-09", "SELF-02": return "derived"
        case "RT-16", "RT-17", "SELF-07", "SELF-08": return "manifest"
        default: return r.id
        }
    }

    static func assess(_ input: [CheckResult]) -> (results: [CheckResult], total: Int, level: RiskLevel, chains: [ChainAssessment]) {
        var results = input
        for i in results.indices { results[i].contribution = 0 }
        let hits = results.indices.filter { results[$0].status == .hit }
        let ranked = hits.sorted {
            let a = results[$0], b = results[$1]
            if a.strength != b.strength { return a.strength > b.strength }
            if a.score != b.score { return a.score > b.score }
            return a.id < b.id
        }
        var total = 0, weakBudget = 15
        var seen = Set<String>()
        for i in ranked {
            let r = results[i]
            let group = evidenceGroup(r)
            guard r.strength != .info, group != "derived", seen.insert(group).inserted else { continue }
            var points = max(0, min(r.score, 100 - total))
            if r.strength == .weak {
                points = min(points, weakBudget, 8)
                weakBudget -= points
            }
            results[i].contribution = points
            total += points
        }
        let coverage = Coverage(results)
        let chains = Chain.allCases.map { group -> ChainAssessment in
            let rows = results.filter { chain($0.id) == group }
            let matches = rows.filter { $0.status == .hit }
            let score = matches.reduce(0) { $0 + $1.contribution }
            let gap = rows.contains { $0.status == .errorAPI } ||
                coverage.requiredGaps.contains { chain($0) == group } ||
                !rows.contains { $0.status.completed }
            let risk: RiskLevel
            if matches.contains(where: { $0.strength == .critical }) || score >= 60 { risk = .high }
            else if score >= 30 { risk = .medium }
            else if !matches.isEmpty { risk = .low }
            else { risk = gap ? .incomplete : .safe }
            let note = matches.isEmpty ? (gap ? "有效证据不足" : "有效检测中未发现异常") :
                matches.map { "\($0.id) +\($0.contribution)" }.joined(separator: " · ")
            return ChainAssessment(id: group.rawValue, name: group.name, status: risk, score: score,
                                   hitIDs: matches.map(\.id), note: note)
        }
        let level: RiskLevel
        if total >= 80 || hits.contains(where: { results[$0].strength == .critical }) { level = .high }
        else if total >= 40 { level = .medium }
        else if total >= 15 || !hits.isEmpty && coverage.sufficient { level = .low }
        else if !coverage.sufficient { level = .incomplete }
        else { level = .safe }
        return (results, total, level, chains)
    }
}
