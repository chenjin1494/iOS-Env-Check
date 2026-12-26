import SwiftUI

public struct ChecksListView: View {
    @ObservedObject var coordinator: ScanCoordinator
    @State private var selectedCategory: AnomalyCategory? = nil
    @State private var onlyHits: Bool = false
    @State private var query: String = ""

    private var filtered: [CheckResult] {
        guard let list = coordinator.report?.results else { return [] }
        return list.filter { r in
            if let cat = selectedCategory, r.category != cat { return false }
            if onlyHits && r.status != .hit { return false }
            if !query.isEmpty {
                let q = query.lowercased()
                return r.id.lowercased().contains(q) ||
                       r.title.lowercased().contains(q) ||
                       r.summary.lowercased().contains(q)
            }
            return true
        }
    }

    public var body: some View {
        NavigationView {
            VStack(spacing: 0) {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        filterChip(title: "全部", active: selectedCategory == nil) { selectedCategory = nil }
                        filterChip(title: "仅异常", active: onlyHits) { onlyHits.toggle() }
                        ForEach(AnomalyCategory.allCases) { cat in
                            filterChip(title: cat.rawValue, active: selectedCategory == cat) {
                                selectedCategory = (selectedCategory == cat) ? nil : cat
                            }
                        }
                    }
                    .padding(.horizontal)
                    .padding(.vertical, 8)
                }
                .background(Color(UIColor.systemGroupedBackground))

                List(filtered) { item in
                    NavigationLink(destination: CheckDetailView(result: item)) {
                        VStack(alignment: .leading, spacing: 5) {
                            HStack {
                                Text(item.id)
                                    .font(.caption.monospaced().bold())
                                Text(item.title)
                                    .font(.subheadline.weight(.semibold))
                                    .lineLimit(1)
                                Spacer()
                                BadgeView(text: item.status.displayName, color: Theme.color(for: item.status))
                            }
                            Text(item.summary)
                                .font(.caption)
                                .foregroundColor(.secondary)
                                .lineLimit(2)
                            HStack(spacing: 8) {
                                Text(item.layer)
                                    .font(.caption2)
                                    .foregroundColor(.secondary)
                                Spacer()
                                Text(item.timeLabel)
                                    .font(.caption2.monospacedDigit())
                                    .foregroundColor(.secondary)
                            }
                        }
                        .padding(.vertical, 3)
                    }
                }
                .listStyle(.plain)
            }
            .searchable(text: $query, prompt: "搜索检测 ID / 标题 / 摘要")
            .navigationTitle("检测项 (\(filtered.count))")
        }
        .navigationViewStyle(.stack)
    }

    private func filterChip(title: String, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.caption.weight(.semibold))
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .foregroundColor(active ? .white : .primary)
                .background(active ? Color.accentColor : Color(UIColor.secondarySystemGroupedBackground))
                .clipShape(Capsule())
        }
    }
}

public struct CheckDetailView: View {
    public let result: CheckResult

    public var body: some View {
        List {
            Section("基本信息") {
                row("检测编号", result.id)
                row("所属分类", "\(result.category.rawValue) · \(result.category.displayName)")
                row("状态", result.status.displayName)
                row("置信等级", result.strength.displayName)
                row("分值 / 置信度", "\(result.score) / \(String(format: "%.2f", result.confidence))")
                row("能力层级", result.layer)
                row("判定耗时", result.timeLabel)
                row("计入总分", String(result.contribution))
            }
            Section("结论摘要") {
                Text(result.summary)
                    .font(.body)
            }
            Section("原始证据键值") {
                if result.evidence.isEmpty {
                    Text("无额外证据字段").foregroundColor(.secondary)
                } else {
                    ForEach(result.evidence.keys.sorted(), id: \.self) { k in
                        VStack(alignment: .leading, spacing: 3) {
                            Text(k)
                                .font(.caption.monospaced().bold())
                                .foregroundColor(.secondary)
                            Text(result.evidence[k] ?? "")
                                .font(.footnote.monospaced())
                                .textSelection(.enabled)
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
        }
        .navigationTitle(result.id)
        .navigationBarTitleDisplayMode(.inline)
    }

    private func row(_ k: String, _ v: String) -> some View {
        HStack {
            Text(k).foregroundColor(.secondary)
            Spacer()
            Text(v).multilineTextAlignment(.trailing)
        }
        .font(.subheadline)
    }
}
