import Foundation

struct FirmwareChecks {
    let machine: String
    let version: String
    let build: String
    let applicable: Bool
    let index: FirmwareIndex?
    private let entries: [FirmwareIndex.Release]

    init(machine: String, version: String, build: String, applicable: Bool = true, index: FirmwareIndex? = DeviceSpecs.firmware) {
        self.machine = machine
        self.version = version
        self.build = build
        self.applicable = applicable
        self.index = index
        entries = index?.releases.filter { $0.build == build } ?? []
    }

    private func requireDevice() throws -> DeviceSpec {
        guard applicable else { throw ProbeError("仅适用于 iOS / iPadOS 实机", .notApplicable) }
        guard let device = DeviceSpecs.table[machine] else { throw ProbeError("无对应的机型参考", .unavailable) }
        return device
    }

    private func requireBuild() throws -> FirmwareIndex {
        guard applicable else { throw ProbeError("仅适用于 iOS / iPadOS 实机", .notApplicable) }
        guard let index else { throw ProbeError("固件库校验失败") }
        guard !build.isEmpty else { throw ProbeError("缺少 Build", .insufficientData) }
        guard !entries.isEmpty else { throw ProbeError("离线库尚未收录 Build \(build)，无法判定", .unavailable) }
        return index
    }

    func launchVersion() throws -> CheckResult {
        let device = try requireDevice()
        guard let minimum = OSVersion(device.minimumOS), let current = OSVersion(version) else {
            throw ProbeError("系统版本格式无法比对", .insufficientData)
        }
        let ev = ["first": device.minimumOS, "factory_build": device.factoryBuild, "system": version]
        return current >= minimum ? .note("OS-12", "机型最低出厂版本", .clean, "系统版本不低于首发系统 \(device.minimumOS)", evidence: ev)
            : .discrepancy("OS-12", "机型最低出厂版本", "系统版本早于该机型首发版本", ev, score: 35)
    }

    func versionBuild() throws -> CheckResult {
        _ = try requireBuild()
        guard let current = OSVersion(version) else { throw ProbeError("系统版本格式无效", .insufficientData) }
        let versions = Set(entries.map(\.version)).sorted()
        let ev = ["build": build, "observed": version, "versions": versions.joined(separator: ", ")]
        return versions.contains(where: { OSVersion($0) == current })
            ? .note("OS-13", "系统版本与 Build", .clean, "\(version) 和 \(build) 匹配", evidence: ev)
            : .discrepancy("OS-13", "系统版本与 Build", "已知 Build 对应的版本不同", ev, score: 35)
    }

    func modelBuild() throws -> CheckResult {
        _ = try requireDevice()
        let index = try requireBuild()
        let candidates = entries.filter { OSVersion($0.version) == OSVersion(version) }
        guard !candidates.isEmpty else { throw ProbeError("系统版本与构建尚未对齐，请查看 OS-13", .insufficientData) }
        let sources = Set(candidates.map(\.source)).sorted()
        let ev = ["build": build, "model": machine, "sources": sources.joined(separator: ", ")]
        if candidates.contains(where: { index.supports($0, machine) }) {
            return .note("OS-14", "构建支持机型", .clean, "该 Build 的已知设备列表包含本机", evidence: ev)
        }
        // Historical archives can have incomplete model lists. Avoid asserting an unsupported build from absence alone.
        if candidates.contains(where: { $0.source == "applePublic" }) {
            return .discrepancy("OS-14", "构建支持机型", "Apple 本批发布清单未列出本机，需复核分支", ev, score: 15)
        }
        return .note("OS-14", "构建支持机型", .insufficientData, "历史清单缺少该机型的对应记录", evidence: ev)
    }

    func channel() throws -> CheckResult {
        _ = try requireDevice()
        let index = try requireBuild()
        let candidates = entries.filter { index.supports($0, machine) && OSVersion($0.version) == OSVersion(version) }
        guard !candidates.isEmpty else { throw ProbeError("没有支持该设备和版本的构建记录", .insufficientData) }
        let channels = Set(candidates.map(\.channel))
        let labels = ["rc": "RC", "beta": "Beta", "release": "正式版", "security": "安全响应"]
        let names = channels.sorted().compactMap { labels[$0] }.joined(separator: " / ")
        return .note("OS-15", "系统发布渠道", .observation,
                     channels.count > 1 ? "多渠道共用构建，无法仅凭编号区分 \(names)" : "此构建列为 \(names)",
                     evidence: ["channels": channels.sorted().joined(separator: ","), "build": build])
    }

    func updates(now: Date = Date()) throws -> CheckResult {
        _ = try requireDevice()
        let index = try requireBuild()
        let date = ISO8601DateFormatter().string(from: now).prefix(10)
        guard let latest = index.latestPublic(machine: machine, today: String(date)),
              let current = OSVersion(version), let target = OSVersion(latest.version) else {
            throw ProbeError("离线更新记录已过期、缺失或设备日期过早，请在系统设置核对", .unavailable)
        }
        guard entries.contains(where: { index.supports($0, machine) && OSVersion($0.version) == current && $0.channel == "release" }) else {
            throw ProbeError("预览版或未匹配的版本不能按正式版判断", .insufficientData)
        }
        let ev = ["as_of": index.revision, "published": latest.date, "reference": latest.version, "version": version,
                  "expires": latest.expires ?? "未标注"]
        let result = current < target ? "另有 \(latest.version) 公开版本，建议在设置核对可用更新" :
            current == target ? "与收录的公开版本一致，尚未核对后续安全响应" : "当前版本高于此快照的公开版本"
        return .note("OS-16", "离线安全更新参考", .observation, "\(index.revision) 快照 · \(result)", evidence: ev)
    }

    func framework(process: OperatingSystemVersion, hasClass: (String) -> Bool) throws -> CheckResult {
        guard applicable else { throw ProbeError("仅适用于 iOS 实机", .notApplicable) }
        guard let declared = OSVersion(version) else { throw ProbeError("系统版本格式无效", .insufficientData) }
        let classes = [(15, "UISheetPresentationController"), (16, "UIPasteControl"), (17, "UIContentUnavailableView"),
                       (18, "UITab"), (26, "UIGlassEffect")]
        let expected = classes.filter { $0.0 <= declared.major }
        let missing = expected.filter { !hasClass($0.1) }.map(\.1)
        let observed = "\(process.majorVersion).\(process.minorVersion).\(process.patchVersion)"
        let ev = ["process": observed, "system": version, "expected_count": "\(expected.count)",
                  "missing": missing.joined(separator: ", ")]
        if OSVersion(observed) != declared {
            return .discrepancy("OS-17", "系统框架及版本声明", "UIDevice 与 ProcessInfo 的版本声明不同", ev)
        }
        return .note("OS-17", "系统框架及版本声明", missing.isEmpty ? .clean : .observation,
                     missing.isEmpty ? "已核对已知 UIKit 类与两个版本来源" : "缺少部分预期 UIKit 类，需复核系统环境", evidence: ev)
    }

    static func clock(state: HistoryState, current: DeviceReading) throws -> CheckResult {
        let last = try state.require().last
        let delta = current.time.timeIntervalSince(last.time)
        let valid = current.sameClockSequence(as: last)
        let ev = ["elapsed_s": String(format: "%.1f", delta), "uptime_reset": "\(current.uptime < last.uptime)"]
        return .note("OS-19", "扫描时间连续性", valid ? .clean : .observation,
                     valid ? "未发现明显时钟倒退" : "时间变化与历史读数不符，请核对自动校时或重启情况", evidence: ev)
    }
}
