import SwiftUI

public struct CarrierView: View {
    @ObservedObject var coordinator: ScanCoordinator
    public var padStageWidth: CGFloat? = nil

    public init(coordinator: ScanCoordinator, padStageWidth: CGFloat? = nil) {
        self.coordinator = coordinator
        self.padStageWidth = padStageWidth
    }

    private var isPadMode: Bool { padStageWidth != nil }
    private var useTwoColumn: Bool { (padStageWidth ?? 0) >= 660 }

    public var body: some View {
        Group {
            if isPadMode {
                ScrollView {
                    VStack(alignment: .leading, spacing: 18) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text("应用签名")
                                .font(.largeTitle.weight(.bold))
                            Text("核对安装来源、描述文件、构建基线和实际权限")
                                .font(.subheadline)
                                .foregroundColor(.secondary)
                        }
                        if let c = coordinator.report?.carrier {
                            heroCard(c)
                            summaryMetrics(c)
                            if useTwoColumn {
                                HStack(alignment: .top, spacing: 16) {
                                    VStack(spacing: 16) {
                                        identityCard(c)
                                        provisionCard(c)
                                        bundlePathCard(c)
                                    }
                                    .frame(maxWidth: .infinity)
                                    VStack(spacing: 16) {
                                        codeSignCard(c)
                                        if !c.baselineChecks.isEmpty { baselineCard(c) }
                                        entitlementsCard(c)
                                    }
                                    .frame(maxWidth: .infinity)
                                }
                            } else {
                                stackedContent(c)
                            }
                        } else {
                            emptyState
                        }
                    }
                    .padding(.horizontal, 26)
                    .padding(.top, 20)
                    .padding(.bottom, 30)
                }
                .background(Theme.canvas.ignoresSafeArea())
            } else {
                NavigationView {
                    ScrollView {
                        VStack(spacing: 14) {
                            if let c = coordinator.report?.carrier {
                                heroCard(c)
                                summaryMetrics(c)
                                stackedContent(c)
                            } else {
                                emptyState
                            }
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 12)
                    }
                    .background(Theme.canvas.ignoresSafeArea())
                    .navigationTitle("应用签名")
                }
                .navigationViewStyle(.stack)
            }
        }
    }

    private func stackedContent(_ c: CarrierProfile) -> some View {
        VStack(spacing: 14) {
            identityCard(c)
            codeSignCard(c)
            if !c.baselineChecks.isEmpty { baselineCard(c) }
            provisionCard(c)
            entitlementsCard(c)
            bundlePathCard(c)
        }
    }

    private var emptyState: some View {
        EmptyStateCard(
            symbol: "shippingbox",
            title: "尚未完成扫描",
            subtitle: "完成扫描后将展示当前 App 自身签名载体与权限详情",
            showProgress: coordinator.isScanning
        )
        .padding(.top, 36)
    }

    private func heroCard(_ c: CarrierProfile) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 14) {
                IconChip(symbol: "shippingbox.fill", color: Theme.sky, size: 48)
                VStack(alignment: .leading, spacing: 4) {
                    Text(c.signingMode).font(.title3.bold())
                    Text(c.bundleIdentifier.isEmpty ? "—" : c.bundleIdentifier)
                        .font(.system(.caption, design: .monospaced))
                        .foregroundColor(.white.opacity(0.8))
                }
                Spacer(minLength: 0)
            }
            VStack(alignment: .leading, spacing: 7) {
                Label(c.hasTrollStoreMarker ? "检测到 \(c.trollStoreMarkerName) 标记" : "无 TrollStore 标记",
                      systemImage: "tag")
                Label(c.goldenManifestLoaded ? (c.goldenManifestMatched ? "构建基线匹配" : "构建基线待核验") : "未加载构建基线",
                      systemImage: c.goldenManifestMatched ? "checkmark.circle" : "questionmark.circle")
                    .foregroundColor(c.goldenManifestMatched ? Theme.mint : Theme.onNavy(.medium))
            }
            .font(.subheadline.weight(.medium))
        }
        .padding(18)
        .instrumentPanel()
    }

    private func summaryMetrics(_ c: CarrierProfile) -> some View {
        LazyVGrid(columns: [
            GridItem(.flexible(), spacing: 10),
            GridItem(.flexible(), spacing: 10),
            GridItem(.flexible(), spacing: 10)
        ], spacing: 10) {
            MetricTile(title: "签名者", value: "\(c.cmsSignerCount)", symbol: "signature", color: c.cmsSignerCount > 1 ? Theme.medium : Theme.accent)
            MetricTile(title: "cryptid", value: "\(c.cryptID)", symbol: "lock.doc.fill", color: Theme.teal)
            MetricTile(title: "权限项", value: "\(c.entitlements.count)", symbol: "key.fill", color: Theme.carrier)
        }
    }

    private func identityCard(_ c: CarrierProfile) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionHeaderView("签名载体概要", symbol: "doc.text.magnifyingglass", color: Theme.carrier)
            DiagnosticKVRow(key: "签名模式", value: c.signingMode)
            Divider()
            DiagnosticKVRow(key: "Bundle ID", value: c.bundleIdentifier, copyable: true)
            Divider()
            DiagnosticKVRow(key: "Team ID", value: c.teamID.isEmpty ? "无" : c.teamID, copyable: !c.teamID.isEmpty)
            Divider()
            DiagnosticKVRow(key: "LaunchServices 类型", value: c.launchServicesAppType)
            Divider()
            DiagnosticKVRow(key: "TrollStore 标记", value: c.hasTrollStoreMarker ? c.trollStoreMarkerName : "无")
            Divider()
            DiagnosticKVRow(key: "收据文件", value: c.appReceiptKind)
        }
        .diagnosticCard()
    }

    private func codeSignCard(_ c: CarrierProfile) -> some View {
        let hashesMatch = !c.cdHashDisk.isEmpty && !c.cdHashKernel.isEmpty &&
            c.cdHashDisk.lowercased() == c.cdHashKernel.lowercased()
        return VStack(alignment: .leading, spacing: 10) {
            SectionHeaderView("CodeSignature 与哈希", symbol: "checkmark.seal.fill", color: hashesMatch ? Theme.safe : Theme.accent)
            DiagnosticKVRow(key: "csops 状态值", value: c.codeSignStatusHex, copyable: true)
            if !c.codeSignFlags.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(c.codeSignFlags, id: \.self) { flag in
                            let warn = flag == "CS_DEBUGGED" || flag == "CS_PLATFORM_BINARY" || flag == "CS_INVALID_ALLOWED"
                            BadgeView(text: flag, color: warn ? Theme.medium : Theme.teal)
                        }
                    }
                }
            }
            Divider()
            VStack(alignment: .leading, spacing: 5) {
                Text("CDHash (磁盘)").font(.caption).foregroundColor(.secondary)
                CopyableCodeBlock(text: c.cdHashDisk)
            }
            VStack(alignment: .leading, spacing: 5) {
                HStack {
                    Text("CDHash (内核)").font(.caption).foregroundColor(.secondary)
                    if hashesMatch {
                        BadgeView(text: "一致", color: Theme.safe, icon: "checkmark")
                    }
                }
                CopyableCodeBlock(text: c.cdHashKernel)
            }
            Divider()
            DiagnosticKVRow(
                key: "Golden Manifest",
                value: c.goldenManifestLoaded ? (c.goldenManifestMatched ? "已加载且匹配" : "未完全核验") : "未内置",
                monospaced: false
            )
        }
        .diagnosticCard()
    }

    private func baselineCard(_ c: CarrierProfile) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionHeaderView("基线明细", symbol: "checklist.checked", color: Theme.teal, trailing: "\(c.baselineChecks.count) 项")
            ForEach(c.baselineChecks.keys.sorted(), id: \.self) { key in
                let st = c.baselineChecks[key] ?? .notRun
                HStack {
                    Text(key).font(.system(.footnote, design: .monospaced))
                    Spacer()
                    BadgeView(text: st.displayName, color: Theme.color(for: st))
                }
                if key != c.baselineChecks.keys.sorted().last {
                    Divider().opacity(0.6)
                }
            }
        }
        .diagnosticCard()
    }

    private func provisionCard(_ c: CarrierProfile) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionHeaderView("embedded.mobileprovision", symbol: "person.badge.key.fill", color: Theme.indigo)
            DiagnosticKVRow(key: "是否存在", value: c.hasMobileProvision ? "是" : "否", monospaced: false)
            if c.hasMobileProvision {
                Divider()
                DiagnosticKVRow(key: "描述文件名", value: c.provisionName, monospaced: false)
                Divider()
                DiagnosticKVRow(key: "过期时间", value: c.provisionExpiration)
                Divider()
                DiagnosticKVRow(key: "企业全设备签", value: c.provisionsAllDevices ? "是" : "否", monospaced: false)
                Divider()
                DiagnosticKVRow(key: "授权设备数", value: "\(c.provisionedDeviceCount)")
            }
        }
        .diagnosticCard()
    }

    private func entitlementsCard(_ c: CarrierProfile) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionHeaderView("内核实际生效 Entitlements", symbol: "key.fill", color: Theme.carrier, trailing: "\(c.entitlements.count) 项")
            if c.entitlements.isEmpty {
                Text("未读取到有效 Entitlements").font(.subheadline).foregroundColor(.secondary)
            } else {
                ForEach(c.entitlements, id: \.self) { e in
                    Text(e)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7)
                        .background(Theme.elevated)
                        .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                }
            }
        }
        .diagnosticCard()
    }

    private func bundlePathCard(_ c: CarrierProfile) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionHeaderView("Bundle 路径", symbol: "folder.fill", color: .secondary)
            CopyableCodeBlock(text: c.bundlePath)
        }
        .diagnosticCard()
    }
}
