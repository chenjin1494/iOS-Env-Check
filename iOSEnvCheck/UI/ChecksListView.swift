import SwiftUI

public struct ChecksListView: View {
    @ObservedObject var coordinator: ScanCoordinator
    @State private var selectedCategory: AnomalyCategory? = nil
    @State private var statusFilter: StatusFilter = .all
    @State private var query: String = ""

    private enum StatusFilter: String, CaseIterable, Identifiable {
        case all = "全部状态"
        case hits = "异常"
        case incomplete = "跳过/错误"
        case carrier = "载体"
        var id: String { rawValue }
    }

    private var filtered: [CheckResult] {
        guard let list = coordinator.report?.results else { return [] }
        return list.filter { r in
            if let cat = selectedCategory, r.category != cat { return false }
            switch statusFilter {
            case .all: break
            case .hits: if r.status != .hit { return false }
            case .incomplete:
                let set: Set<CheckStatus> = [.skippedPermission, .skippedEntitlement, .skippedOffline, .errorAPI, .unavailable, .insufficientData, .notRun]
                if !set.contains(r.status) { return false }
            case .carrier:
                if r.status != .carrierNote { return false }
            }
            if !query.isEmpty {
                let q = query.lowercased()
                return r.id.lowercased().contains(q) ||
                       r.title.lowercased().contains(q) ||
                       r.summary.lowercased().contains(q) ||
                       r.layer.lowercased().contains(q)
            }
            return true
        }
    }

    public var body: some View {
        NavigationView {
            VStack(spacing: 0) {
                filterBar
                Divider().opacity(0.6)

                if filtered.isEmpty {
                    ScrollView {
                        EmptyStateCard(
                            symbol: "line.3.horizontal.decrease.circle",
                            title: coordinator.report == nil ? "等待扫描结果" : "没有匹配的检测项",
                            subtitle: coordinator.report == nil ? "首次检测完成后将显示全部 101 项" : "尝试切换分类、状态筛选或清空搜索关键字",
                            showProgress: coordinator.report == nil
                        )
                        .padding(20)
                    }
                    .background(Theme.canvas)
                } else {
                    ScrollView {
                        LazyVStack(spacing: 10) {
                            ForEach(filtered) { item in
                                NavigationLink(destination: CheckDetailView(result: item)) {
                                    checkRowCard(item)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 12)
                    }
                    .background(Theme.canvas)
                }
            }
            .searchable(text: $query, prompt: "搜索检测 ID / 标题 / 摘要")
            .navigationTitle("检测项 (\(filtered.count))")
        }
        .navigationViewStyle(.stack)
    }

    private var filterBar: some View {
        VStack(spacing: 8) {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    ForEach(StatusFilter.allCases) { f in
                        filterChip(
                            title: f.rawValue,
                            color: f == .hits ? Theme.high : (f == .incomplete ? Theme.medium : (f == .carrier ? Theme.carrier : Theme.accent)),
                            active: statusFilter == f
                        ) {
                            withAnimation(.easeInOut(duration: 0.16)) { statusFilter = f }
                        }
                    }
                }
                .padding(.horizontal, 16)
            }

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 7) {
                    filterChip(title: "全部分类", color: Theme.accent, active: selectedCategory == nil) {
                        withAnimation(.easeInOut(duration: 0.16)) { selectedCategory = nil }
                    }
                    ForEach(AnomalyCategory.allCases) { cat in
                        let hitCount = coordinator.report?.results.filter { $0.category == cat && $0.status == .hit }.count ?? 0
                        let label = hitCount > 0 ? "\(cat.rawValue) (\(hitCount))" : cat.rawValue
                        filterChip(title: label, color: hitCount > 0 ? Theme.high : Theme.accent, active: selectedCategory == cat) {
                            withAnimation(.easeInOut(duration: 0.16)) {
                                selectedCategory = (selectedCategory == cat) ? nil : cat
                            }
                        }
                    }
                }
                .padding(.horizontal, 16)
            }
        }
        .padding(.vertical, 10)
        .background(Theme.canvas)
    }

    private func filterChip(title: String, color: Color, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.caption.weight(.semibold))
                .padding(.horizontal, 11)
                .padding(.vertical, 6)
                .foregroundColor(active ? .white : .primary)
                .background(active ? color : Theme.card)
                .overlay(
                    Capsule().strokeBorder(active ? color : Theme.hairline, lineWidth: 0.8)
                )
                .clipShape(Capsule())
        }
        .buttonStyle(.plain)
    }

    private func checkRowCard(_ item: CheckResult) -> some View {
        let stColor = Theme.color(for: item.status)
        return HStack(alignment: .top, spacing: 11) {
            IconChip(symbol: Theme.symbol(for: item.status), color: stColor, size: 32)
                .padding(.top, 1)
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 6) {
                    Text(item.id)
                        .font(.system(.caption2, design: .monospaced).weight(.bold))
                        .foregroundColor(stColor)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(stColor.opacity(0.12))
                        .clipShape(RoundedRectangle(cornerRadius: 5, style: .continuous))
                    Text(item.title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundColor(.primary)
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    BadgeView(text: item.status.displayName, color: stColor)
                }
                Text(item.summary)
                    .font(.caption)
                    .foregroundColor(.secondary)
                    .lineLimit(2)
                    .multilineTextAlignment(.leading)
                HStack(spacing: 8) {
                    Text(item.layer)
                        .font(.system(size: 10, weight: .medium))
                        .foregroundColor(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Theme.elevated)
                        .clipShape(RoundedRectangle(cornerRadius: 4, style: .continuous))
                    if item.contribution > 0 {
                        Text("+\(item.contribution) 分")
                            .font(.system(size: 10, weight: .bold))
                            .foregroundColor(Theme.high)
                    }
                    Spacer()
                    Text(item.timeLabel)
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundColor(.secondary)
                        .monospacedDigit()
                }
            }
        }
        .diagnosticCard(tint: item.status == .hit ? stColor : nil, padding: 12)
    }
}

public struct CheckDetailView: View {
    public let result: CheckResult

    public var body: some View {
        let stColor = Theme.color(for: result.status)
        ScrollView {
            VStack(spacing: 14) {
                // Hero header
                VStack(alignment: .leading, spacing: 12) {
                    HStack(spacing: 12) {
                        IconChip(symbol: Theme.symbol(for: result.status), color: stColor, size: 42)
                        VStack(alignment: .leading, spacing: 4) {
                            Text(result.title)
                                .font(.headline)
                                .fixedSize(horizontal: false, vertical: true)
                            HStack(spacing: 6) {
                                BadgeView(text: result.status.displayName, color: stColor)
                                BadgeView(text: result.strength.displayName, color: Theme.color(for: result.strength))
                                BadgeView(text: result.category.displayName, color: Theme.accent)
                            }
                        }
                        Spacer()
                    }
                    Text(result.summary)
                        .font(.subheadline)
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .diagnosticCard(tint: stColor)

                // Key metrics strip
                LazyVGrid(columns: [
                    GridItem(.flexible(), spacing: 10),
                    GridItem(.flexible(), spacing: 10),
                    GridItem(.flexible(), spacing: 10)
                ], spacing: 10) {
                    MetricTile(title: "原始分值", value: "\(result.score)", symbol: "number", color: Theme.color(for: result.strength))
                    MetricTile(title: "计入总分", value: "\(result.contribution)", symbol: "plus.circle.fill", color: result.contribution > 0 ? Theme.high : Theme.safe)
                    MetricTile(title: "置信度", value: String(format: "%.0f%%", result.confidence * 100), symbol: "dial.medium.fill", color: Theme.accent)
                }

                // Metadata
                VStack(alignment: .leading, spacing: 10) {
                    SectionHeaderView("检测元信息", symbol: "info.circle.fill", color: Theme.accent)
                    DiagnosticKVRow(key: "检测编号", value: result.id, copyable: true)
                    Divider()
                    DiagnosticKVRow(key: "所属分类", value: "\(result.category.rawValue) · \(result.category.displayName)", monospaced: false)
                    Divider()
                    DiagnosticKVRow(key: "能力层级", value: result.layer)
                    Divider()
                    DiagnosticKVRow(key: "判定耗时", value: result.timeLabel)
                }
                .diagnosticCard()

                // Raw evidence
                VStack(alignment: .leading, spacing: 10) {
                    SectionHeaderView("原始证据键值", symbol: "terminal.fill", color: Theme.teal, trailing: "\(result.evidence.count) 项")
                    if result.evidence.isEmpty {
                        Text("无额外证据字段")
                            .font(.subheadline)
                            .foregroundColor(.secondary)
                            .padding(.vertical, 4)
                    } else {
                        ForEach(result.evidence.keys.sorted(), id: \.self) { k in
                            VStack(alignment: .leading, spacing: 5) {
                                Text(k)
                                    .font(.system(.caption, design: .monospaced).weight(.semibold))
                                    .foregroundColor(.secondary)
                                CopyableCodeBlock(text: result.evidence[k] ?? "")
                            }
                        }
                    }
                }
                .diagnosticCard()
            }
            .padding(16)
        }
        .background(Theme.canvas.ignoresSafeArea())
        .navigationTitle(result.id)
        .navigationBarTitleDisplayMode(.inline)
    }
}
