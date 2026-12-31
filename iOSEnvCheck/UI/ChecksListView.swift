import SwiftUI

public struct ChecksListView: View {
    @ObservedObject var coordinator: ScanCoordinator
    public var padStageWidth: CGFloat? = nil

    @State private var selectedCategory: AnomalyCategory? = nil
    @State private var statusFilter: StatusFilter = .all
    @State private var query: String = ""
    @State private var selectedID: String? = nil
    @State private var modalItem: CheckResult? = nil

    public init(coordinator: ScanCoordinator, padStageWidth: CGFloat? = nil) {
        self.coordinator = coordinator
        self.padStageWidth = padStageWidth
    }

    private var isPadMode: Bool { padStageWidth != nil }
    private var useSplitView: Bool { (padStageWidth ?? 0) >= 660 }

    private enum StatusFilter: String, CaseIterable, Identifiable {
        case all = "全部"
        case hits = "异常"
        case incomplete = "未完成"
        case carrier = "载体"
        case observations = "仅记录"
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
                if r.status.completed { return false }
            case .observations: if r.status != .observation { return false }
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

    private var currentDetailItem: CheckResult? {
        if let id = selectedID, let found = filtered.first(where: { $0.id == id }) {
            return found
        }
        return filtered.first(where: { $0.status == .hit }) ?? filtered.first
    }

    public var body: some View {
        Group {
            if isPadMode {
                padBody
            } else {
                phoneBody
            }
        }
        .sheet(item: $modalItem) { item in
            NavigationView {
                CheckDetailView(result: item, embedded: true)
                    .navigationTitle(item.id)
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .confirmationAction) {
                            Button("关闭") { modalItem = nil }
                        }
                    }
            }
            .navigationViewStyle(.stack)
        }
    }

    // MARK: - iPhone Layout

    private var phoneBody: some View {
        NavigationView {
            VStack(spacing: 0) {
                filterBar(showInlineSearch: false)
                Divider().opacity(0.6)
                listScrollContent(useSelection: false)
            }
            .searchable(text: $query, prompt: "搜索编号、标题、摘要或来源")
            .navigationTitle("检测项 · \(filtered.count)")
        }
        .navigationViewStyle(.stack)
    }

    // MARK: - iPad True Master-Detail Layout

    private var padBody: some View {
        Group {
            if useSplitView {
                let masterWidth = min(396, max(310, (padStageWidth ?? 900) * 0.43))
                HStack(spacing: 0) {
                    VStack(alignment: .leading, spacing: 0) {
                        Text("检测项 · \(filtered.count)")
                            .font(.title2.weight(.bold))
                            .padding(.horizontal, 16)
                            .padding(.top, 18)
                            .padding(.bottom, 8)
                        filterBar(showInlineSearch: true)
                        Divider().opacity(0.6)
                        listScrollContent(useSelection: true)
                    }
                    .frame(width: masterWidth)
                    .background(Theme.canvas)

                    Rectangle()
                        .fill(Theme.hairline)
                        .frame(width: 1)
                        .ignoresSafeArea()

                    if let item = currentDetailItem {
                        CheckDetailView(result: item, embedded: true)
                            .id(item.id)
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                            .background(Theme.canvas.ignoresSafeArea())
                    } else {
                        EmptyStateCard(
                            symbol: "checklist",
                            title: coordinator.report == nil ? "等待扫描结果" : "未选中检测项",
                            subtitle: coordinator.report == nil ? "扫描完成后自动展示全部 \(CheckCatalog.ids.count) 项检测" : "从左侧选择任意条目查看原始证据",
                            showProgress: coordinator.report == nil
                        )
                        .padding(32)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .background(Theme.canvas.ignoresSafeArea())
                    }
                }
            } else {
                VStack(alignment: .leading, spacing: 0) {
                    Text("检测项 · \(filtered.count)")
                        .font(.largeTitle.weight(.bold))
                        .padding(.horizontal, 20)
                        .padding(.top, 18)
                        .padding(.bottom, 8)
                    filterBar(showInlineSearch: true)
                    Divider().opacity(0.6)
                    listScrollContent(useSelection: false, openModal: true)
                }
                .background(Theme.canvas.ignoresSafeArea())
            }
        }
    }

    private func listScrollContent(useSelection: Bool, openModal: Bool = false) -> some View {
        Group {
            if filtered.isEmpty {
                ScrollView {
                    EmptyStateCard(
                        symbol: "line.3.horizontal.decrease.circle",
                        title: coordinator.report == nil ? "等待扫描结果" : "没有匹配的检测项",
                        subtitle: coordinator.report == nil ? "首次检测完成后将显示全部 \(CheckCatalog.ids.count) 项" : "尝试切换分类、状态筛选或清空搜索关键字",
                        showProgress: coordinator.report == nil
                    )
                    .padding(20)
                }
                .background(Theme.canvas)
            } else {
                ScrollView {
                    LazyVStack(spacing: 10) {
                        ForEach(filtered) { item in
                            let isSelected = useSelection && (currentDetailItem?.id == item.id)
                            if useSelection {
                                Button {
                                    selectedID = item.id
                                } label: {
                                    checkRowCard(item, selected: isSelected)
                                }
                                .buttonStyle(.plain)
                            } else if openModal {
                                Button {
                                    modalItem = item
                                } label: {
                                    checkRowCard(item, selected: false)
                                }
                                .buttonStyle(.plain)
                            } else {
                                NavigationLink(destination: CheckDetailView(result: item)) {
                                    checkRowCard(item, selected: false)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 12)
                }
                .background(Theme.canvas)
            }
        }
    }

    private func filterBar(showInlineSearch: Bool) -> some View {
        VStack(spacing: 8) {
            if showInlineSearch {
                HStack(spacing: 8) {
                    Image(systemName: "magnifyingglass")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                    TextField("搜索编号、标题、摘要或来源", text: $query)
                        .font(.subheadline)
                        .disableAutocorrection(true)
                        .textInputAutocapitalization(.never)
                    if !query.isEmpty {
                        Button { query = "" } label: {
                            Image(systemName: "xmark.circle.fill")
                                .font(.footnote)
                                .foregroundColor(.secondary)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, 11)
                .padding(.vertical, 8)
                .background(Theme.elevated)
                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                .padding(.horizontal, 16)
            }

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

            HStack {
                Menu {
                    Button("全部分类") { selectedCategory = nil }
                    ForEach(AnomalyCategory.allCases) { cat in
                        let hits = coordinator.report?.results.filter { $0.category == cat && $0.status == .hit }.count ?? 0
                        let suffix = hits == 0 ? "" : " · \(hits) 项异常"
                        Button {
                            selectedCategory = cat
                        } label: {
                            Label("\(cat.rawValue)  \(cat.displayName)\(suffix)",
                                  systemImage: selectedCategory == cat ? "checkmark" : cat.symbolName)
                        }
                    }
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "line.3.horizontal.decrease.circle")
                        Text(selectedCategory?.displayName ?? "全部分类")
                        Image(systemName: "chevron.down").font(.caption2.bold())
                    }
                    .font(.subheadline.weight(.semibold))
                    .frame(minHeight: 36)
                }
                Spacer()
                if selectedCategory != nil || statusFilter != .all || !query.isEmpty {
                    Button("重置") {
                        selectedCategory = nil
                        statusFilter = .all
                        query = ""
                    }
                    .font(.subheadline)
                    .frame(minHeight: 36)
                }
            }
            .padding(.horizontal, 18)
        }
        .padding(.vertical, 10)
        .background(Theme.canvas)
    }

    private func filterChip(title: String, color: Color, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.caption.weight(.semibold))
                .padding(.horizontal, 11)
                .padding(.vertical, 8)
                .foregroundColor(active ? color : .secondary)
                .background(active ? color.opacity(0.12) : Theme.card)
                .clipShape(Capsule())
                .frame(minHeight: 38)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(active ? .isSelected : [])
    }

    private func checkRowCard(_ item: CheckResult, selected: Bool) -> some View {
        let stColor = Theme.color(for: item.status)
        let accentTint: Color? = selected ? Theme.accent : (item.status == .hit ? stColor : nil)
        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 7) {
                Text(item.id)
                    .font(.system(.caption, design: .monospaced).bold())
                    .foregroundColor(stColor)
                    .fixedSize()
                Text(item.layer)
                    .font(.caption2)
                    .foregroundColor(.secondary)
                    .lineLimit(1)
                Spacer(minLength: 0)
                BadgeView(text: item.status.displayName, color: stColor, icon: Theme.symbol(for: item.status))
                    .layoutPriority(1)
            }
            Text(item.title)
                .font(.subheadline.weight(.semibold))
                .foregroundColor(.primary)
                .fixedSize(horizontal: false, vertical: true)
            Text(item.summary)
                .font(.caption)
                .foregroundColor(.secondary)
                .lineLimit(2)
            HStack(spacing: 6) {
                Image(systemName: "clock")
                Text(item.timeLabel).monospacedDigit()
                if item.contribution > 0 {
                    Text("·  +\(item.contribution) 分").bold().foregroundColor(Theme.high)
                }
                Spacer()
                Image(systemName: "chevron.right").font(.caption2.bold())
            }
            .font(.caption2)
            .foregroundColor(.secondary)
        }
        .multilineTextAlignment(.leading)
        .diagnosticCard(tint: accentTint, padding: 15)
        .overlay(
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .strokeBorder(selected ? Theme.accent : Color.clear, lineWidth: 1.4)
        )
    }
}

public struct CheckDetailView: View {
    public let result: CheckResult
    public var embedded: Bool = false

    public init(result: CheckResult, embedded: Bool = false) {
        self.result = result
        self.embedded = embedded
    }

    public var body: some View {
        let stColor = Theme.color(for: result.status)
        let scroll = ScrollView {
            VStack(spacing: 14) {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(spacing: 12) {
                        IconChip(symbol: Theme.symbol(for: result.status), color: stColor, size: 42)
                        VStack(alignment: .leading, spacing: 4) {
                            if embedded {
                                Text(result.id)
                                    .font(.system(.caption, design: .monospaced).weight(.bold))
                                    .foregroundColor(stColor)
                            }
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

                LazyVGrid(columns: [
                    GridItem(.flexible(), spacing: 10),
                    GridItem(.flexible(), spacing: 10),
                    GridItem(.flexible(), spacing: 10)
                ], spacing: 10) {
                    MetricTile(title: "原始分值", value: "\(result.score)", symbol: "number", color: Theme.color(for: result.strength))
                    MetricTile(title: "计入总分", value: "\(result.contribution)", symbol: "plus.circle.fill", color: result.contribution > 0 ? Theme.high : Theme.safe)
                    MetricTile(title: "置信度", value: String(format: "%.0f%%", result.confidence * 100), symbol: "dial.medium.fill", color: Theme.accent)
                }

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
            .padding(embedded ? 20 : 16)
        }
        .background(Theme.canvas.ignoresSafeArea())

        return Group {
            if embedded {
                scroll
            } else {
                scroll
                    .navigationTitle(result.id)
                    .navigationBarTitleDisplayMode(.inline)
            }
        }
    }
}
