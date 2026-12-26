import SwiftUI

public enum AppSection: String, CaseIterable, Identifiable {
    case overview
    case checks
    case carrier
    case hardware
    case tools

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .overview: return "总览"
        case .checks: return "检测项"
        case .carrier: return "载体"
        case .hardware: return "硬件"
        case .tools: return "工具"
        }
    }

    public var symbol: String {
        switch self {
        case .overview: return "gauge.medium"
        case .checks: return "checklist"
        case .carrier: return "shippingbox"
        case .hardware: return "cpu"
        case .tools: return "slider.horizontal.3"
        }
    }
}

/// Dedicated iPadOS regular-width shell with a fixed translucent rail sidebar
/// and full-width stage canvas (compatible with iPadOS 15.0+ and Stage Manager).
public struct iPadShellView: View {
    @ObservedObject var coordinator: ScanCoordinator
    @Binding var selection: AppSection

    public var body: some View {
        GeometryReader { geo in
            let compactRail = geo.size.width < 920
            let railWidth: CGFloat = compactRail ? 216 : 252
            let stageWidth = max(0, geo.size.width - railWidth - 1)

            HStack(spacing: 0) {
                sidebarRail(width: railWidth)
                    .frame(width: railWidth)
                    .background(Theme.sidebar.ignoresSafeArea())

                Rectangle()
                    .fill(Theme.hairline)
                    .frame(width: 1)
                    .ignoresSafeArea()

                ZStack {
                    Theme.canvas.ignoresSafeArea()
                    stageContent(stageWidth: stageWidth)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    private func sidebarRail(width: CGFloat) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            // App Identity Header
            HStack(spacing: 11) {
                IconChip(
                    symbol: coordinator.report.map { Theme.symbol(for: $0.riskLevel) } ?? "waveform.path.ecg",
                    color: coordinator.report.map { Theme.color(for: $0.riskLevel) } ?? Theme.accent,
                    size: 38
                )
                VStack(alignment: .leading, spacing: 2) {
                    Text("EnvCheck")
                        .font(.headline.weight(.bold))
                        .foregroundColor(.primary)
                    Text(coordinator.report.map { $0.riskLevel.rawValue + " · \($0.totalScore)" } ?? "扫描中…")
                        .font(.caption2.weight(.semibold))
                        .foregroundColor(coordinator.report.map { Theme.color(for: $0.riskLevel) } ?? .secondary)
                        .monospacedDigit()
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 16)
            .padding(.top, 18)
            .padding(.bottom, 14)

            Divider().opacity(0.6).padding(.horizontal, 16)

            // Navigation items
            VStack(spacing: 4) {
                ForEach(AppSection.allCases) { section in
                    sidebarItem(section)
                }
            }
            .padding(.horizontal, 10)
            .padding(.top, 14)

            Spacer()

            // Quick Rescan Action
            Button {
                coordinator.runScan()
            } label: {
                HStack(spacing: 8) {
                    if coordinator.isScanning {
                        ProgressView().scaleEffect(0.8)
                    } else {
                        Image(systemName: "arrow.clockwise")
                    }
                    Text(coordinator.isScanning ? "正在重扫…" : "立即重扫")
                }
            }
            .buttonStyle(PrimaryActionButtonStyle(color: Theme.accent))
            .disabled(coordinator.isScanning)
            .padding(.horizontal, 14)
            .padding(.bottom, 12)

            // Footer Scan Metadata
            if let r = coordinator.report {
                VStack(alignment: .leading, spacing: 5) {
                    HStack {
                        Text("批次 \(r.scanID.uuidString.prefix(8))")
                            .font(.system(.caption2, design: .monospaced).weight(.semibold))
                            .foregroundColor(.secondary)
                        Spacer()
                        let signed = r.results.contains { $0.id == "SELF-03" && $0.status == .clean }
                        Circle()
                            .fill(signed ? Theme.teal : Color.secondary)
                            .frame(width: 7, height: 7)
                    }
                    Text("有效完成 \(r.coverage.completed)/\(r.coverage.expected) · 命中 \(r.hitCount)")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                        .monospacedDigit()
                }
                .padding(12)
                .background(Theme.card)
                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .strokeBorder(Theme.hairline, lineWidth: 0.7)
                )
                .padding(.horizontal, 12)
                .padding(.bottom, 14)
            }
        }
    }

    private func sidebarItem(_ section: AppSection) -> some View {
        let active = selection == section
        let badge = sidebarBadge(for: section)
        return Button {
            withAnimation(.easeInOut(duration: 0.15)) {
                selection = section
            }
        } label: {
            HStack(spacing: 11) {
                Image(systemName: section.symbol)
                    .font(.system(size: 16, weight: active ? .semibold : .medium))
                    .foregroundColor(active ? Theme.accent : .secondary)
                    .frame(width: 24)
                Text(section.title)
                    .font(.subheadline.weight(active ? .semibold : .medium))
                    .foregroundColor(active ? .primary : .secondary)
                Spacer()
                if let badge {
                    BadgeView(text: badge.text, color: badge.color)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .background(
                Group {
                    if active {
                        RoundedRectangle(cornerRadius: 11, style: .continuous)
                            .fill(Theme.accent.opacity(0.13))
                            .overlay(
                                RoundedRectangle(cornerRadius: 11, style: .continuous)
                                    .strokeBorder(Theme.accent.opacity(0.24), lineWidth: 0.7)
                            )
                    } else {
                        Color.clear
                    }
                }
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func sidebarBadge(for section: AppSection) -> (text: String, color: Color)? {
        guard let r = coordinator.report else { return nil }
        switch section {
        case .overview:
            return r.hitCount > 0 ? ("\(r.hitCount)", Theme.high) : nil
        case .checks:
            return ("\(r.totalChecks)", r.hitCount > 0 ? Theme.high : Theme.accent)
        case .carrier:
            return r.carrier.hasTrollStoreMarker ? ("TS", Theme.medium) : nil
        case .hardware:
            return nil
        case .tools:
            return nil
        }
    }

    @ViewBuilder
    private func stageContent(stageWidth: CGFloat) -> some View {
        switch selection {
        case .overview:
            OverviewView(coordinator: coordinator, padStageWidth: stageWidth)
        case .checks:
            ChecksListView(coordinator: coordinator, padStageWidth: stageWidth)
        case .carrier:
            CarrierView(coordinator: coordinator, padStageWidth: stageWidth)
        case .hardware:
            HardwareMatrixView(coordinator: coordinator, padStageWidth: stageWidth)
        case .tools:
            ToolsView(coordinator: coordinator, padStageWidth: stageWidth)
        }
    }
}
