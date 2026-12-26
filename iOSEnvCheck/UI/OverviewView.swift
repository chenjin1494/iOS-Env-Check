import SwiftUI

public struct OverviewView: View {
    @ObservedObject var coordinator: ScanCoordinator
    private struct ShareFile: Identifiable { let url: URL; var id: URL { url } }
    @State private var share: ShareFile?
    @State private var pendingScan: UUID?
    @State private var confirming = false
    @State private var shareMessage: String?
    @State private var cleanupURL: URL?

    public var body: some View {
        NavigationView {
            ScrollView {
                VStack(spacing: 14) {
                    if let r = coordinator.report {
                        if coordinator.isScanning {
                            Label("正在重扫，以下为上一批结果", systemImage: "arrow.triangle.2.circlepath")
                                .font(.caption).foregroundColor(.secondary)
                        }
                        riskHeroCard(report: r)
                        if let error = coordinator.exportError ?? shareMessage { Text(error).foregroundColor(.red) }
                        coverageCard(r)
                        statsGrid(report: r)
                        carrierBanner(carrier: r.carrier)
                        chainsSection(chains: r.chains)
                        topFindingsSection(results: r.results)
                    } else {
                        VStack(spacing: 12) {
                            ProgressView()
                            Text("正在检查本机环境…")
                                .font(.subheadline)
                                .foregroundColor(.secondary)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 60)
                    }
                }
                .padding()
            }
            .background(Color(UIColor.systemGroupedBackground))
            .navigationTitle("iOS Env Check")
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button(action: {
                        pendingScan = coordinator.report?.scanID
                        confirming = true
                    }) {
                        Image(systemName: "square.and.arrow.up")
                    }
                    .disabled(!coordinator.canShare)
                    .accessibilityLabel("分享脱敏报告")
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button(action: { coordinator.runScan() }) {
                        if coordinator.isScanning {
                            ProgressView()
                        } else {
                            Image(systemName: "arrow.clockwise")
                        }
                    }
                    .disabled(coordinator.isScanning)
                }
            }
            .confirmationDialog("分享脱敏报告", isPresented: $confirming, titleVisibility: .visible) {
                Button("生成并分享 JSON") {
                    guard let id = pendingScan else { return }
                    do {
                        let url = try coordinator.prepareExportFile(for: id)
                        shareMessage = nil
                        cleanupURL = url
                        share = ShareFile(url: url)
                    } catch {
                        shareMessage = (error as? ProbeError)?.reason ?? "创建临时文件失败"
                    }
                }
                Button("取消", role: .cancel) {}
            } message: {
                Text("包含扫描编号和时间、策略开关、核对字段名、覆盖率、各项 ID、状态、强度、分数及耗时。签名成功时附单次公钥和签名。已排除设备标识、网络地址、路径、定位与原始证据。")
            }
            .sheet(item: $share, onDismiss: {
                if let cleanupURL { ExportFiles.remove(cleanupURL) }
                cleanupURL = nil
            }) { item in
                ShareSheet(url: item.url)
            }
        }
        .navigationViewStyle(.stack)
    }

    private func coverageCard(_ r: EnvironmentReport) -> some View {
        let c = r.coverage
        let config = r.configuration
        return VStack(alignment: .leading, spacing: 6) {
            Text("扫描批次 · \(r.scanID.uuidString.prefix(8))").font(.headline)
            Text("\(config.networkEnabled ? "允许联网" : "离线") · \(config.allowsDebug ? "允许调试" : "检查调试") · \(config.strictBinding ? "绑定 " + config.bindingFields.joined(separator: "、") : "常规模式")")
            if !c.sufficient {
                Text("关键证据不完整，请结合缺失项和接口异常复核。").foregroundColor(.orange)
                if !c.requiredGaps.isEmpty { Text(c.requiredGaps.joined(separator: "、")) }
            }
            if !c.validIDs { Text("检测目录存在缺失、重复或未知 ID").foregroundColor(.red) }
            DisclosureGroup("共享采集耗时") {
                ForEach(r.sharedProbeUs.keys.sorted(), id: \.self) { key in
                    HStack {
                        Text(key)
                        Spacer()
                        Text("\(r.sharedProbeUs[key] ?? 0) μs").monospacedDigit()
                    }
                }
            }
        }
        .font(.caption)
        .frame(maxWidth: .infinity, alignment: .leading)
        .diagnosticCard()
    }

    private func riskHeroCard(report: EnvironmentReport) -> some View {
        let color = Theme.color(for: report.riskLevel)
        return HStack(spacing: 18) {
            ZStack {
                Circle()
                    .stroke(color.opacity(0.18), lineWidth: 10)
                Circle()
                    .trim(from: 0, to: max(0.03, CGFloat(report.totalScore) / 100.0))
                    .stroke(color, style: StrokeStyle(lineWidth: 10, lineCap: .round))
                    .rotationEffect(.degrees(-90))
                VStack(spacing: 0) {
                    Text("\(report.totalScore)")
                        .font(.system(size: 28, weight: .bold, design: .rounded))
                        .foregroundColor(color)
                    Text("/100")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                }
            }
            .frame(width: 88, height: 88)

            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text(report.riskLevel.rawValue)
                        .font(.title2.bold())
                        .foregroundColor(color)
                    if report.results.contains(where: { $0.id == "SELF-03" && $0.status == .clean }) {
                        BadgeView(text: "报告已签", color: .teal)
                    } else { BadgeView(text: "报告未签", color: .secondary) }
                }
                Text("有效完成 \(report.coverage.completed)/\(report.coverage.expected) · 命中 \(report.hitCount) 项")
                    .font(.subheadline)
                    .foregroundColor(.secondary)
                Text("完成位图 · \(report.completionBitmapHex)")
                    .font(.caption2.monospaced())
                    .foregroundColor(.secondary)
                    .lineLimit(1)
                Text(report.generatedAtISO)
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }
            Spacer(minLength: 0)
        }
        .diagnosticCard()
    }

    private func statsGrid(report: EnvironmentReport) -> some View {
        return LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: 4), spacing: 10) {
            miniStat(title: "严重异常", value: "\(report.criticalHitCount)", color: report.criticalHitCount > 0 ? .red : .green)
            miniStat(title: "强异常", value: "\(report.strongHitCount)", color: report.strongHitCount > 0 ? .orange : .green)
            miniStat(title: "接口错误", value: "\(report.coverage.failed)", color: .orange)
            miniStat(title: "未完成项", value: "\(report.coverage.skipped)", color: .secondary)
        }
    }

    private func miniStat(title: String, value: String, color: Color) -> some View {
        VStack(spacing: 4) {
            Text(value)
                .font(.title3.bold().monospacedDigit())
                .foregroundColor(color)
            Text(title)
                .font(.caption2)
                .foregroundColor(.secondary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 10)
        .background(Color(UIColor.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    private func carrierBanner(carrier: CarrierProfile) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Label("App 自身载体", systemImage: "doc.badge.gearshape")
                    .font(.headline)
                Spacer()
                BadgeView(text: carrier.signingMode, color: carrier.hasTrollStoreMarker ? .orange : .purple)
            }
            Text("TeamID: \(carrier.teamID.isEmpty ? "无" : carrier.teamID)  ·  cryptid: \(carrier.cryptID)  ·  Manifest: \(carrier.goldenManifestLoaded ? (carrier.goldenManifestMatched ? "匹配" : "未完全核验") : "未加载")")
                .font(.caption)
                .foregroundColor(.secondary)
        }
        .diagnosticCard()
    }

    private func chainsSection(chains: [ChainAssessment]) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("五链一致性评估")
                .font(.headline)
            ForEach(chains) { c in
                let col = Theme.color(for: c.status)
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(c.name)
                            .font(.subheadline.weight(.semibold))
                        Spacer()
                        BadgeView(text: "\(c.status.rawValue) \(c.score)", color: col)
                    }
                    GeometryReader { geo in
                        ZStack(alignment: .leading) {
                            Capsule().fill(col.opacity(0.15))
                            Capsule().fill(col).frame(width: max(4, geo.size.width * CGFloat(c.score) / 100.0))
                        }
                    }
                    .frame(height: 6)
                    Text(c.note)
                        .font(.caption2)
                        .foregroundColor(.secondary)
                }
                .padding(.vertical, 2)
            }
        }
        .diagnosticCard()
    }

    private func topFindingsSection(results: [CheckResult]) -> some View {
        let hits = results
            .filter { $0.status == .hit }
            .sorted { ($0.strength.rawValue, $0.score) > ($1.strength.rawValue, $1.score) }
        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("命中异常摘要")
                    .font(.headline)
                Spacer()
                Text("\(hits.count) 项")
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
            if hits.isEmpty {
                Text("已有结果中未发现异常，请同时查看覆盖率。")
                    .font(.subheadline)
                    .foregroundColor(.secondary)
                    .padding(.vertical, 6)
            } else {
                ForEach(hits.prefix(12)) { item in
                    NavigationLink(destination: CheckDetailView(result: item)) {
                        HStack(alignment: .top, spacing: 10) {
                            Circle()
                                .fill(Theme.color(for: item.strength))
                                .frame(width: 8, height: 8)
                                .padding(.top, 6)
                            VStack(alignment: .leading, spacing: 2) {
                                HStack {
                                    Text(item.id)
                                        .font(.caption.monospaced().bold())
                                        .foregroundColor(.primary)
                                    Text(item.title)
                                        .font(.subheadline.weight(.medium))
                                        .foregroundColor(.primary)
                                        .lineLimit(1)
                                }
                                Text(item.summary)
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                                    .lineLimit(2)
                            }
                            Spacer()
                            BadgeView(text: item.strength.displayName, color: Theme.color(for: item.strength))
                        }
                    }
                    if item.id != hits.prefix(12).last?.id {
                        Divider()
                    }
                }
            }
        }
        .diagnosticCard()
    }
}

public struct ShareSheet: UIViewControllerRepresentable {
    let url: URL
    public func makeUIViewController(context: Context) -> UIActivityViewController {
        let file = url
        let controller = UIActivityViewController(activityItems: [file], applicationActivities: nil)
        controller.completionWithItemsHandler = { _, _, _, _ in ExportFiles.remove(file) }
        return controller
    }
    public func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}
