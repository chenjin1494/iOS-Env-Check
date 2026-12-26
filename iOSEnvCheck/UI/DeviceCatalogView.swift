import SwiftUI

extension HardwareSKU {
    var description: String {
        let disk = storageGB.map { $0 >= 1024 ? "\($0 / 1024) TB" : "\($0) GB" }.joined(separator: " / ")
        let clusters = efficiency == 0 ? "" : "（\(performance) + \(efficiency)）"
        let graphics = gpu > 0 ? " · \(gpu) 核 GPU" : ""
        return "\(disk)\n\(ram) GB 内存 · \(cores) 核 CPU\(clusters)\(graphics)"
    }
}

struct DeviceCatalogView: View {
    let current: String
    @Environment(\.dismiss) private var dismiss
    @State private var query = ""
    private let models = DeviceSpecs.table.values.sorted { $0.machine.localizedStandardCompare($1.machine) == .orderedAscending }

    private var matches: [DeviceSpec] {
        let words = query.split(whereSeparator: \.isWhitespace)
        return models.filter { spec in
            let fields = [spec.machine, spec.marketingName, spec.soc] + spec.modelNumbers + spec.boardModels
            return words.allSatisfy { word in fields.contains { $0.localizedCaseInsensitiveContains(String(word)) } }
        }
    }

    var body: some View {
        NavigationView {
            List {
                if let spec = DeviceSpecs.table[current], query.isEmpty {
                    Section("当前机型") { link(spec) }
                }
                Section("匹配 \(matches.count) 款 · 资料日期 \(CatalogPins.revision)") {
                    ForEach(matches, id: \.machine) { spec in link(spec) }
                    if matches.isEmpty {
                        Text("没有对应记录。未收录的机型不会因缺少参考值被判为异常。")
                            .font(.footnote).foregroundColor(.secondary)
                    }
                }
            }
            .navigationTitle("设备规格库")
            .searchable(text: $query, prompt: "输入机型、A 型号、主板或芯片")
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("关闭") { dismiss() } } }
        }
        .navigationViewStyle(.stack)
    }

    private func link(_ spec: DeviceSpec) -> some View {
        NavigationLink(destination: DeviceDetailsView(spec: spec)) {
            VStack(alignment: .leading, spacing: 4) {
                Text(spec.marketingName).font(.subheadline.weight(.medium))
                Text("\(spec.machine) · \(spec.soc) · \(spec.cellular ? "蜂窝" : "Wi-Fi")")
                    .font(.caption.monospaced()).foregroundColor(.secondary)
            }
        }
    }
}

private struct DeviceDetailsView: View {
    let spec: DeviceSpec
    private var lenses: String {
        let names = ["wide": "广角", "telephoto": "长焦", "ultraWide": "超广角"]
        return spec.backLenses.compactMap { names[$0] }.joined(separator: "、")
    }

    var body: some View {
        List {
            Section("机型与版本") {
                DiagnosticKVRow(key: "设备", value: spec.marketingName, monospaced: false)
                DiagnosticKVRow(key: "型号号码", value: spec.modelNumbers.joined(separator: " / "))
                DiagnosticKVRow(key: "主板 · 平台", value: spec.boardModels.map {
                    "\($0) · \(spec.boardPlatforms[$0] ?? "—")"
                }.joined(separator: "\n"))
                DiagnosticKVRow(key: "首发系统与构建参考", value: "\(spec.minimumOS) (\(spec.factoryBuild))")
                DiagnosticKVRow(key: "网络与接口", value: "\(spec.cellular ? "支持蜂窝" : "Wi-Fi") · \(spec.port)")
            }
            Section {
                ForEach(Array(spec.configurations.enumerated()), id: \.offset) { pair in
                    DiagnosticKVRow(key: "配置 \(pair.offset + 1) · \(spec.soc)", value: pair.element.description, monospaced: false)
                }
                DiagnosticKVRow(key: "原生像素与刷新率", value: "\(spec.displayNames.joined(separator: " / ")) · \(spec.maxFPS) Hz")
                DiagnosticKVRow(key: "Metal GPU Family", value: spec.gpuFamily.map { "Apple \($0)" } ?? "公开表未列出")
                DiagnosticKVRow(key: "后摄组合", value: lenses, monospaced: false)
                DiagnosticKVRow(key: "深度硬件", value: "LiDAR \(spec.lidar ? "有" : "无") · TrueDepth \(spec.frontDepth ? "有" : "无")")
                DiagnosticKVRow(key: "生物识别", value: spec.hasBiometry)
            } header: { Text("配置与能力") } footer: {
                Text(spec.ramOfficial ? "内存来自 Apple 公开规格。" : "Apple 未在该规格页公布内存，显示的是实测参考档位。")
            }
            Section("资料来源") {
                if let url = URL(string: spec.appleURL) {
                    Link("Apple 技术规格", destination: url)
                }
                DiagnosticKVRow(key: "缓存参考 · \(spec.sample.model)",
                                value: "L1I \(spec.sample.l1iKiB) / L1D \(spec.sample.l1dKiB) / L2 \(spec.sample.l2KiB) KiB")
                if let url = URL(string: spec.sample.url) { Link("查看公开测量样本", destination: url) }
                Text("主板与历史固件来自 AppleDB 和 IPSW，当前更新清单来自 Apple。样本不代表每一台设备的出厂值。")
                    .font(.caption).foregroundColor(.secondary)
            }
        }
        .navigationTitle(spec.machine)
        .navigationBarTitleDisplayMode(.inline)
    }
}

struct DeviceReferenceCard: View {
    @ObservedObject var coordinator: ScanCoordinator
    let snapshot: HardwareSnapshot
    @State private var browse = false
    @State private var action: Action?
    private enum Action: Identifiable {
        case confirm(UUID), reset
        var id: String { if case .confirm(let scan) = self { return scan.uuidString }; return "reset" }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionHeaderView("出厂配置与本机基线", symbol: "checklist", color: Theme.teal)
            if let spec = DeviceSpecs.table[snapshot.hwMachine] {
                DiagnosticKVRow(key: "\(spec.soc) · \(spec.cellular ? "蜂窝" : "Wi-Fi") · \(spec.port)",
                                value: spec.configurations.map(\.description).joined(separator: "\n\n"), monospaced: false)
                let actual = snapshot.storageGB.map { "约 \($0) GB" } ?? "无法归档"
                Text("本机存储 \(actual) · \(spec.ramOfficial ? "内存为 Apple 公开值" : "内存为实测参考值")")
                    .font(.caption).foregroundColor(.secondary)
            }
            Button { browse = true } label: {
                Label("查阅 \(DeviceSpecs.table.count) 款设备规格", systemImage: "magnifyingglass")
            }.font(.subheadline.weight(.medium))
            Divider()
            Text("确认后仅在本机保存基线和最近一次有效读数。扫描不会更新已确认的原始基线，导出报告不含这些读数。")
                .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
            if coordinator.mayResetHistory {
                Button("清除本机基线", role: .destructive) { action = .reset }
                    .disabled(coordinator.isScanning || coordinator.historyBusy)
            } else if coordinator.canEnroll, let scan = coordinator.report?.scanID {
                Button("核对并建立基线") { action = .confirm(scan) }
                    .disabled(coordinator.isScanning || coordinator.historyBusy)
            } else {
                Text("暂不能建立基线，查看 DEV-01 与 DEV-10 了解原因。").font(.caption).foregroundColor(.secondary)
            }
            if !coordinator.historyMessage.isEmpty {
                Text(coordinator.historyMessage).font(.caption).foregroundColor(.secondary)
            }
        }
        .diagnosticCard()
        .sheet(isPresented: $browse) { DeviceCatalogView(current: snapshot.hwMachine) }
        .alert(item: $action) { selection in
            switch selection {
            case .confirm(let id):
                return Alert(title: Text("确认当前设备可信？"),
                    message: Text("请先核对系统设置中的容量和机型，再将本次读数作为比较基准。缺失字段不会被自动填入。"),
                    primaryButton: .default(Text("确认并保存")) { coordinator.confirmHistory(for: id) },
                    secondaryButton: .cancel(Text("取消")))
            case .reset:
                return Alert(title: Text("清除本机基线？"), message: Text("将删除本机记录和完整性密钥，此操作无法撤销。"),
                    primaryButton: .destructive(Text("清除")) { coordinator.resetHistory() },
                    secondaryButton: .cancel(Text("取消")))
            }
        }
    }
}
