import SwiftUI

public struct OverviewView: View {
    @ObservedObject var coordinator: ScanCoordinator
    public var padStageWidth: CGFloat? = nil

    private struct ShareFile: Identifiable { let url: URL; var id: URL { url } }
    @Environment(\.dynamicTypeSize) private var typeSize
    @State private var share: ShareFile?
    @State private var pendingScan: UUID?
    @State private var confirming = false
    @State private var shareMessage: String?
    @State private var cleanupURL: URL?
    @State private var modalDetail: CheckResult? = nil

    public init(coordinator: ScanCoordinator, padStageWidth: CGFloat? = nil) {
        self.coordinator = coordinator
        self.padStageWidth = padStageWidth
    }

    private var isPadMode: Bool { padStageWidth != nil }
    private var useTwoColumn: Bool { (padStageWidth ?? 0) >= 720 && !typeSize.isAccessibilitySize }

    public var body: some View {
        Group {
            if isPadMode {
                padBody
            } else {
                phoneBody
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
        .sheet(item: $modalDetail) { item in
            NavigationView {
                CheckDetailView(result: item, embedded: true)
                    .navigationTitle(item.id)
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .confirmationAction) {
                            Button("关闭") { modalDetail = nil }
                        }
                    }
            }
            .navigationViewStyle(.stack)
        }
    }

    // MARK: - iPhone Layout (NavigationView + Single Column)

    private var phoneBody: some View {
        NavigationView {
            ScrollView {
                ZStack(alignment: .top) {
                    ambientHeaderGlow
                    VStack(spacing: 14) {
                        if let r = coordinator.report {
                            if coordinator.isScanning { scanningBanner }
                            riskHeroCard(report: r, large: false)
                            if let error = coordinator.exportError ?? shareMessage {
                                errorBanner(error)
                            }
                            statsGrid(report: r)
                            if !r.coverage.sufficient { coverageCard(r) }
                            chainsSection(chains: r.chains)
                            if r.coverage.sufficient { coverageCard(r) }
                            carrierBanner(carrier: r.carrier)
                            topFindingsSection(results: r.results, columns: 1, useModal: false)
                        } else {
                            loadingState
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.top, 8)
                    .padding(.bottom, 24)
                }
            }
            .background(Theme.canvas.ignoresSafeArea())
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    HStack(spacing: 9) {
                        EnvMark(size: 30)
                        Text("EnvCheck").font(.system(.title3, design: .rounded).bold())
                    }
                }
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    shareButton
                    rescanButton
                }
            }
        }
        .navigationViewStyle(.stack)
    }

    // MARK: - iPad Layout (Header Bar + Multi-Column Dashboard)

    private var padBody: some View {
        ScrollView {
            ZStack(alignment: .top) {
                ambientHeaderGlow
                VStack(alignment: .leading, spacing: 18) {
                    padHeaderBar

                    if let r = coordinator.report {
                        if coordinator.isScanning { scanningBanner }
                        if let error = coordinator.exportError ?? shareMessage {
                            errorBanner(error)
                        }

                        if useTwoColumn {
                            HStack(alignment: .top, spacing: 16) {
                                riskHeroCard(report: r, large: true)
                                    .frame(maxWidth: .infinity)
                                statsGrid(report: r)
                                    .frame(width: min(360, (padStageWidth ?? 900) * 0.39))
                            }

                            HStack(alignment: .top, spacing: 16) {
                                chainsSection(chains: r.chains)
                                    .frame(maxWidth: .infinity)
                                VStack(spacing: 16) {
                                    carrierBanner(carrier: r.carrier)
                                    coverageCard(r)
                                }
                                .frame(maxWidth: .infinity)
                            }

                            topFindingsSection(results: r.results, columns: 2, useModal: true)
                        } else {
                            riskHeroCard(report: r, large: false)
                            statsGrid(report: r)
                            if !r.coverage.sufficient { coverageCard(r) }
                            chainsSection(chains: r.chains)
                            if r.coverage.sufficient { coverageCard(r) }
                            carrierBanner(carrier: r.carrier)
                            topFindingsSection(results: r.results, columns: 1, useModal: true)
                        }
                    } else {
                        loadingState
                    }
                }
                .padding(.horizontal, 26)
                .padding(.top, 20)
                .padding(.bottom, 30)
            }
        }
        .background(Theme.canvas.ignoresSafeArea())
    }

    private var padHeaderBar: some View {
        HStack(spacing: 12) {
            Text("环境总览")
                .font(.largeTitle.bold())
                .accessibilityAddTraits(.isHeader)
            Spacer()
            Button {
                pendingScan = coordinator.report?.scanID
                confirming = true
            } label: {
                Label("分享脱敏报告", systemImage: "square.and.arrow.up")
                    .font(.subheadline.weight(.semibold))
            }
            .buttonStyle(.bordered)
            .disabled(!coordinator.canShare)
        }
    }

    // MARK: - Shared Components

    private var shareButton: some View {
        Button {
            pendingScan = coordinator.report?.scanID
            confirming = true
        } label: {
            Image(systemName: "square.and.arrow.up")
                .font(.subheadline.weight(.semibold))
        }
        .disabled(!coordinator.canShare)
        .accessibilityLabel("分享脱敏报告")
    }

    private var rescanButton: some View {
        Button {
            coordinator.runScan()
        } label: {
            if coordinator.isScanning {
                ProgressView()
            } else {
                Label("重扫", systemImage: "arrow.clockwise")
                    .labelStyle(.titleAndIcon)
                    .font(.subheadline.weight(.semibold))
            }
        }
        .disabled(coordinator.isScanning)
        .accessibilityLabel("重新扫描")
    }

    private var loadingState: some View {
        EmptyStateCard(
            symbol: "waveform.path.ecg",
            title: "正在检查本机环境…",
            subtitle: "正在执行 \(CheckCatalog.groups.count) 大类 \(CheckCatalog.ids.count) 项用户态与硬件一致性检测",
            showProgress: true
        )
        .padding(.top, 36)
    }

    private var ambientHeaderGlow: some View {
        let tint = Theme.sky
        return RadialGradient(
            colors: [tint.opacity(0.12), tint.opacity(0.0)],
            center: .top,
            startRadius: 10,
            endRadius: 320
        )
        .frame(height: 220)
        .allowsHitTesting(false)
    }

    private var scanningBanner: some View {
        HStack(spacing: 8) {
            ProgressView().scaleEffect(0.8)
            Text("正在重扫，以下为上一批结果")
                .font(.caption.weight(.medium))
                .foregroundColor(.secondary)
            Spacer()
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(Theme.card)
        .clipShape(Capsule())
        .overlay(Capsule().strokeBorder(Theme.hairline, lineWidth: 0.7))
    }

    private func errorBanner(_ message: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundColor(Theme.high)
            Text(message)
                .font(.caption)
                .foregroundColor(Theme.high)
                .fixedSize(horizontal: false, vertical: true)
            Spacer()
        }
        .padding(12)
        .background(Theme.high.opacity(0.10))
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(Theme.high.opacity(0.24), lineWidth: 0.8))
    }

    private func riskHeroCard(report: EnvironmentReport, large: Bool) -> some View {
        let signed = report.results.contains { $0.id == "SELF-03" && $0.status == .clean }
        let coverage = report.coverage
        let hardware = report.hardware
        let device = hardware.marketingName.isEmpty ? hardware.hwMachine : hardware.marketingName
        let color = Theme.onNavy(report.riskLevel)
        let gauge = RingGauge(score: report.totalScore, color: color, size: large ? 118 : 98)
        let assessment = VStack(alignment: .leading, spacing: 7) {
            Text(report.riskLevel.rawValue)
                .font((large ? Font.largeTitle : .title).bold())
                .foregroundColor(color)
                .minimumScaleFactor(0.78)
            Text("发现 \(report.hitCount) 项异常")
                .font(.subheadline.weight(.medium))
            Label(signed ? "报告已签名" : "报告未签名", systemImage: signed ? "signature" : "doc")
                .font(.caption)
                .foregroundColor(.white.opacity(0.78))
        }
        return VStack(alignment: .leading, spacing: 15) {
            HStack(spacing: 6) {
                Image(systemName: hardware.hwMachine.hasPrefix("iPad") ? "ipad" : "iphone")
                Text(device.isEmpty ? "当前设备" : device)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 4)
                Text(shortTimestamp(report.generatedAtISO))
                    .monospacedDigit()
                    .layoutPriority(1)
            }
            .font(.caption.weight(.medium))
            .foregroundColor(.white.opacity(0.83))

            if typeSize.isAccessibilitySize {
                gauge.frame(maxWidth: .infinity)
                assessment
            } else {
                HStack(spacing: large ? 26 : 20) {
                    gauge
                    assessment
                    Spacer(minLength: 0)
                }
            }

            VStack(spacing: 8) {
                HStack {
                    Text("已完成")
                    Spacer()
                    Text("\(coverage.completed) / \(coverage.expected) 项").monospacedDigit()
                }
                .font(.caption.weight(.semibold))
                GeometryReader { geo in
                    let fraction = CGFloat(coverage.completed) / CGFloat(max(1, coverage.expected))
                    ZStack(alignment: .leading) {
                        Capsule().fill(Color.white.opacity(0.17))
                        Capsule().fill(LinearGradient(colors: [Theme.sky, Theme.mint],
                                                      startPoint: .leading, endPoint: .trailing))
                            .frame(width: geo.size.width * fraction)
                    }
                }
                .frame(height: 5)
                .accessibilityHidden(true)
            }
        }
        .padding(large ? 22 : 18)
        .frame(maxWidth: .infinity)
        .instrumentPanel()
    }

    private func statsGrid(report: EnvironmentReport) -> some View {
        let columns = useTwoColumn || typeSize.isAccessibilitySize ? 2 : 4
        let grid = Array(repeating: GridItem(.flexible(), spacing: 6), count: columns)
        return LazyVGrid(columns: grid, spacing: 14) {
            metric("严重异常", report.criticalHitCount, Theme.high, "flame.fill")
            metric("强异常", report.strongHitCount, Theme.strong, "exclamationmark.triangle.fill")
            metric("接口错误", report.coverage.failed, Theme.medium, "bolt.slash.fill")
            metric("已跳过", report.coverage.skipped, Theme.indigo, "forward.end.fill")
        }
        .diagnosticCard(padding: useTwoColumn ? 16 : 12)
    }

    private func metric(_ label: String, _ value: Int, _ tint: Color, _ symbol: String) -> some View {
        VStack(spacing: useTwoColumn ? 8 : 5) {
            if useTwoColumn {
                IconChip(symbol: symbol, color: value == 0 ? Theme.teal : tint, size: 30)
            }
            Text("\(value)")
                .font(.system(.title2, design: .rounded).bold())
                .monospacedDigit()
                .foregroundColor(value == 0 ? .primary : tint)
            Text(label)
                .font(.caption.weight(.medium))
                .foregroundColor(.secondary)
                .minimumScaleFactor(0.8)
        }
        .padding(.vertical, useTwoColumn ? 5 : 1)
        .accessibilityElement(children: .combine)
    }

    private func chainsSection(chains: [ChainAssessment]) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            SectionHeaderView("分项风险", symbol: "chart.bar.fill", trailing: "计入总分")
                .padding(.bottom, 6)
            ForEach(chains) { chain in
                if chain.id != chains.first?.id { Divider().padding(.leading, 46) }
                chainRow(chain)
            }
        }
        .diagnosticCard()
    }

    private func chainRow(_ chain: ChainAssessment) -> some View {
        let symbols = ["identity": "person.crop.circle", "hardware": "cpu", "runtime": "waveform.path.ecg",
                       "network": "network", "behavior": "hand.tap.fill"]
        let tint = Theme.color(for: chain.status)
        return HStack(spacing: 11) {
            IconChip(symbol: symbols[chain.id] ?? "circle", color: tint, size: 35)
            VStack(alignment: .leading, spacing: 4) {
                Text(chain.name).font(.subheadline.weight(.semibold))
                Text(chain.note)
                    .font(.caption)
                    .foregroundColor(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            VStack(alignment: .trailing, spacing: 3) {
                Text("\(chain.score) 分").font(.system(.subheadline, design: .rounded).bold())
                    .monospacedDigit()
                Text(chain.status.rawValue).font(.caption.weight(.medium)).foregroundColor(tint)
            }
        }
        .padding(.vertical, 6)
        .accessibilityElement(children: .combine)
    }

    private func carrierBanner(carrier: CarrierProfile) -> some View {
        let modeColor = carrier.hasTrollStoreMarker ? Theme.medium : Theme.carrier
        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                IconChip(symbol: "shippingbox.fill", color: modeColor, size: 32)
                VStack(alignment: .leading, spacing: 2) {
                    Text("应用签名").font(.subheadline.weight(.bold))
                    Text("当前应用的安装来源").font(.caption2).foregroundColor(.secondary)
                }
                Spacer()
                BadgeView(text: carrier.signingMode, color: modeColor)
            }
            HStack(spacing: 8) {
                carrierChip(label: "Team", value: carrier.teamID.isEmpty ? "无" : carrier.teamID)
                carrierChip(label: "cryptid", value: "\(carrier.cryptID)")
                carrierChip(
                    label: "Manifest",
                    value: carrier.goldenManifestLoaded ? (carrier.goldenManifestMatched ? "匹配" : "待核验") : "未加载"
                )
            }
        }
        .diagnosticCard()
    }

    private func carrierChip(label: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label).font(.system(size: 10, weight: .medium)).foregroundColor(.secondary)
            Text(value)
                .font(.system(.caption, design: .monospaced).weight(.semibold))
                .foregroundColor(.primary)
                .lineLimit(1)
                .minimumScaleFactor(0.75)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 9)
        .padding(.vertical, 7)
        .background(Theme.elevated.opacity(0.65))
        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
    }

    private func coverageCard(_ r: EnvironmentReport) -> some View {
        let c = r.coverage
        let config = r.configuration
        return VStack(alignment: .leading, spacing: 10) {
            SectionHeaderView("扫描详情", symbol: "doc.text", color: Theme.teal, trailing: String(r.scanID.uuidString.prefix(8)))
            if let date = ISO8601DateFormatter().date(from: r.generatedAtISO) {
                Text(date.formatted(date: .abbreviated, time: .standard)).font(.caption).foregroundColor(.secondary)
            }
            HStack(spacing: 6) {
                BadgeView(text: config.networkEnabled ? "允许联网" : "离线模式", color: config.networkEnabled ? Theme.accent : .secondary, icon: config.networkEnabled ? "network" : "wifi.slash")
                BadgeView(text: config.allowsDebug ? "允许调试" : "检查调试", color: config.allowsDebug ? Theme.medium : Theme.safe)
                BadgeView(text: config.strictBinding ? "严格绑定" : "常规模式", color: config.strictBinding ? Theme.carrier : .secondary)
            }
            Text("明确判定 \(c.conclusive) 项 · 仅记录 \(c.observations) 项 · 跳过 \(c.skipped) 项 · 错误 \(c.failed) 项")
                .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
            if config.strictBinding && !config.bindingFields.isEmpty {
                Text("绑定字段：" + config.bindingFields.joined(separator: "、"))
                    .font(.caption2).foregroundColor(.secondary)
            }
            if !c.sufficient {
                VStack(alignment: .leading, spacing: 4) {
                    Label("关键证据不完整，请结合缺失项和接口异常复核", systemImage: "exclamationmark.circle.fill")
                        .font(.caption.weight(.semibold)).foregroundColor(Theme.medium)
                    if !c.requiredGaps.isEmpty {
                        Text(c.requiredGaps.joined(separator: "、")).font(.caption2).foregroundColor(.secondary)
                    }
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.medium.opacity(0.10))
                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
            }
            if !c.validIDs {
                Text("检测目录存在缺失、重复或未知 ID").font(.caption.weight(.semibold)).foregroundColor(Theme.high)
            }
            DisclosureGroup {
                VStack(spacing: 5) {
                    ForEach(r.sharedProbeUs.keys.sorted(), id: \.self) { key in
                        HStack {
                            Text(key).font(.system(.caption2, design: .monospaced)).foregroundColor(.secondary)
                            Spacer()
                            Text("\(r.sharedProbeUs[key] ?? 0) μs").font(.system(.caption2, design: .monospaced)).monospacedDigit()
                        }
                    }
                }
                .padding(.top, 6)
            } label: {
                Text("共享采集耗时 (\(r.sharedProbeUs.count) 组)").font(.caption.weight(.medium)).foregroundColor(.secondary)
            }
        }
        .diagnosticCard()
    }

    private func topFindingsSection(results: [CheckResult], columns: Int, useModal: Bool) -> some View {
        let hits = results
            .filter { $0.status == .hit }
            .sorted { ($0.strength.rawValue, $0.score) > ($1.strength.rawValue, $1.score) }
        return VStack(alignment: .leading, spacing: 12) {
            SectionHeaderView("异常详情", symbol: "exclamationmark.shield.fill", color: hits.isEmpty ? Theme.safe : Theme.high, trailing: hits.count > 12 ? "前 12 项，共 \(hits.count) 项" : "\(hits.count) 项")
            if hits.isEmpty {
                HStack(spacing: 10) {
                    IconChip(symbol: "checkmark.circle.fill", color: Theme.safe, size: 32)
                    Text("已判定的项目中未发现异常。")
                        .font(.subheadline).foregroundColor(.secondary)
                }
                .padding(.vertical, 4)
            } else if columns >= 2 {
                let gridCols = [GridItem(.flexible(), spacing: 12), GridItem(.flexible(), spacing: 12)]
                LazyVGrid(columns: gridCols, spacing: 12) {
                    ForEach(hits.prefix(12)) { item in
                        Button { modalDetail = item } label: {
                            findingCell(item)
                                .padding(12)
                                .background(Theme.elevated.opacity(0.55))
                                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                                .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(Theme.color(for: item.strength).opacity(0.20), lineWidth: 0.7))
                        }
                        .buttonStyle(.plain)
                    }
                }
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(hits.prefix(12).enumerated()), id: \.element.id) { idx, item in
                        if useModal {
                            Button { modalDetail = item } label: {
                                findingCell(item).padding(.vertical, 10)
                            }
                            .buttonStyle(.plain)
                        } else {
                            NavigationLink(destination: CheckDetailView(result: item)) {
                                findingCell(item).padding(.vertical, 10)
                            }
                            .buttonStyle(.plain)
                        }
                        if idx < min(hits.count, 12) - 1 {
                            Divider().padding(.leading, 14)
                        }
                    }
                }
            }
        }
        .diagnosticCard()
    }

    private func findingCell(_ item: CheckResult) -> some View {
        HStack(alignment: .top, spacing: 10) {
            RoundedRectangle(cornerRadius: 2)
                .fill(Theme.color(for: item.strength))
                .frame(width: 4, height: 36)
                .padding(.top, 2)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(item.id)
                        .font(.system(.caption2, design: .monospaced).weight(.bold))
                        .foregroundColor(Theme.color(for: item.strength))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Theme.color(for: item.strength).opacity(0.12))
                        .clipShape(RoundedRectangle(cornerRadius: 5, style: .continuous))
                    Text(item.title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundColor(.primary)
                        .multilineTextAlignment(.leading)
                        .lineLimit(2)
                }
                Text(item.summary)
                    .font(.caption)
                    .foregroundColor(.secondary)
                    .lineLimit(2)
                    .multilineTextAlignment(.leading)
            }
            Spacer(minLength: 4)
            VStack(alignment: .trailing, spacing: 6) {
                BadgeView(text: item.strength.displayName, color: Theme.color(for: item.strength))
                Image(systemName: "chevron.right")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundColor(Color(UIColor.tertiaryLabel))
            }
        }
    }

    private func shortTimestamp(_ iso: String) -> String {
        guard let date = ISO8601DateFormatter().date(from: iso) else { return iso }
        return date.formatted(date: .omitted, time: .standard)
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
