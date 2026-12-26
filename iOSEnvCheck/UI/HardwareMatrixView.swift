import SwiftUI

public struct HardwareMatrixView: View {
    @ObservedObject var coordinator: ScanCoordinator

    public var body: some View {
        NavigationView {
            ScrollView {
                VStack(spacing: 14) {
                    if let h = coordinator.report?.hardware {
                        deviceHeroCard(h)
                        metricsGrid(h)
                        osAndKernelCard(h)
                        cpuDetailCard(h)
                        gpuDisplayCard(h)
                        lowLevelProbesCard(h)
                        mobileGestaltCard(h)
                    } else {
                        EmptyStateCard(
                            symbol: "cpu",
                            title: "尚未完成扫描",
                            subtitle: "完成扫描后将展示硬件规格、时钟基准、Metal 与内核映射矩阵",
                            showProgress: coordinator.isScanning
                        )
                        .padding(.top, 36)
                    }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
            }
            .background(Theme.canvas.ignoresSafeArea())
            .navigationTitle("硬件与内核矩阵")
        }
        .navigationViewStyle(.stack)
    }

    private func deviceHeroCard(_ h: HardwareSnapshot) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                IconChip(symbol: h.hwMachine.hasPrefix("iPad") ? "ipad" : "iphone", color: Theme.accent, size: 46)
                VStack(alignment: .leading, spacing: 3) {
                    Text(h.marketingName.isEmpty ? (h.hwMachine.isEmpty ? "未知设备" : h.hwMachine) : h.marketingName)
                        .font(.title3.weight(.bold))
                        .foregroundColor(.primary)
                        .lineLimit(2)
                    Text("\(h.hwMachine)  ·  \(h.hwModel)")
                        .font(.system(.caption, design: .monospaced))
                        .foregroundColor(.secondary)
                }
                Spacer()
            }
            HStack(spacing: 6) {
                BadgeView(text: "iOS \(h.osVersion)", color: Theme.accent, icon: "gear")
                BadgeView(text: "Build \(h.buildVersion)", color: Theme.teal)
                BadgeView(text: "Darwin \(h.darwinRelease)", color: Theme.indigo)
            }
        }
        .diagnosticCard(tint: Theme.accent)
    }

    private func metricsGrid(_ h: HardwareSnapshot) -> some View {
        let memGB = String(format: "%.1f GB", Double(h.memBytes) / 1_073_741_824.0)
        let pageOk = h.pageSize == 16384
        let cacheOk = h.cacheLineSize == 128
        let freqMHz = h.machFreqHz > 0 ? String(format: "%.1f MHz", h.machFreqHz / 1_000_000.0) : "—"
        let freqOk = abs(h.machFreqHz - 24_000_000.0) <= 10_000.0
        return LazyVGrid(columns: [
            GridItem(.flexible(), spacing: 10),
            GridItem(.flexible(), spacing: 10)
        ], spacing: 10) {
            MetricTile(title: "物理内存", value: memGB, symbol: "memorychip.fill", color: Theme.accent)
            MetricTile(
                title: h.pCores >= 0 && h.eCores >= 0 ? "CPU 核心 (P/E)" : "CPU 核心",
                value: h.pCores >= 0 && h.eCores >= 0 ? "\(h.ncpu) (\(h.pCores)/\(h.eCores))" : "\(h.ncpu)",
                symbol: "cpu.fill",
                color: Theme.indigo
            )
            MetricTile(title: "系统页大小", value: "\(h.pageSize / 1024) KB", symbol: "square.split.2x2.fill", color: pageOk ? Theme.safe : Theme.high)
            MetricTile(title: "Cache Line", value: "\(h.cacheLineSize) B", symbol: "square.stack.3d.up.fill", color: cacheOk ? Theme.safe : Theme.high)
            MetricTile(title: "Timebase 频率", value: freqMHz, symbol: "metronome.fill", color: freqOk ? Theme.safe : Theme.high)
            MetricTile(title: "最大刷新 / 色域", value: "\(h.maxFPS)Hz · \(h.displayGamut)", symbol: "display", color: Theme.teal)
        }
    }

    private func osAndKernelCard(_ h: HardwareSnapshot) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionHeaderView("系统与内核版本", symbol: "terminal.fill", color: Theme.indigo)
            DiagnosticKVRow(key: "hw.machine", value: h.hwMachine, copyable: true)
            Divider()
            DiagnosticKVRow(key: "hw.model (主板)", value: h.hwModel, copyable: true)
            Divider()
            DiagnosticKVRow(key: "iOS / iPadOS / Build", value: "\(h.osVersion) (\(h.buildVersion))")
            Divider()
            DiagnosticKVRow(key: "Darwin Release", value: h.darwinRelease)
            Divider()
            VStack(alignment: .leading, spacing: 5) {
                Text("kern.version")
                    .font(.caption)
                    .foregroundColor(.secondary)
                CopyableCodeBlock(text: h.kernVersion)
            }
        }
        .diagnosticCard()
    }

    private func cpuDetailCard(_ h: HardwareSnapshot) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionHeaderView("CPU / 内存 / 时钟基准", symbol: "cpu", color: Theme.accent)
            DiagnosticKVRow(key: "物理内存字节", value: "\(h.memBytes) B")
            Divider()
            DiagnosticKVRow(key: "mach_timebase 频率", value: String(format: "%.1f Hz", h.machFreqHz))
            Divider()
            DiagnosticKVRow(key: "CNTFRQ_EL0", value: "\(h.cntfrqHz) Hz")
        }
        .diagnosticCard()
    }

    private func gpuDisplayCard(_ h: HardwareSnapshot) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionHeaderView("GPU 与显示规格", symbol: "sparkles.tv.fill", color: Theme.teal)
            DiagnosticKVRow(key: "Metal GPU", value: h.gpuName)
            if !h.gpuFamily.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(h.gpuFamily.split(separator: ",").map(String.init), id: \.self) { fam in
                            BadgeView(text: fam, color: Theme.teal)
                        }
                    }
                }
            }
            Divider()
            DiagnosticKVRow(key: "nativeBounds", value: h.screenNativeBounds)
            Divider()
            DiagnosticKVRow(key: "nativeScale", value: "\(h.screenScale)")
            Divider()
            DiagnosticKVRow(key: "最大刷新率 / 色域", value: "\(h.maxFPS) Hz · \(h.displayGamut)")
        }
        .diagnosticCard()
    }

    private func lowLevelProbesCard(_ h: HardwareSnapshot) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionHeaderView("底层探测 (bootargs / IOKit)", symbol: "wrench.and.screwdriver.fill", color: Theme.medium)
            VStack(alignment: .leading, spacing: 5) {
                Text("kern.bootargs")
                    .font(.caption)
                    .foregroundColor(.secondary)
                CopyableCodeBlock(text: h.bootargsStatus)
            }
            Divider()
            DiagnosticKVRow(key: "IOKit 读取属性数", value: "\(h.iokitReadCount)")
            if h.iokitServices.isEmpty {
                DiagnosticKVRow(key: "Apple 服务节点", value: "空 / 沙盒拦截", monospaced: false)
            } else {
                VStack(alignment: .leading, spacing: 5) {
                    Text("Apple 服务节点")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    CopyableCodeBlock(text: h.iokitServices.joined(separator: ", "))
                }
            }
        }
        .diagnosticCard()
    }

    private func mobileGestaltCard(_ h: HardwareSnapshot) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionHeaderView("MobileGestalt (MGCopyAnswer)", symbol: "list.bullet.rectangle.fill", color: Theme.carrier, trailing: "\(h.mgAnswers.count) 键")
            if h.mgAnswers.isEmpty {
                Text("沙盒未返回可读键")
                    .font(.subheadline)
                    .foregroundColor(.secondary)
            } else {
                ForEach(h.mgAnswers.keys.sorted(), id: \.self) { k in
                    DiagnosticKVRow(key: k, value: h.mgAnswers[k] ?? "", copyable: true)
                    if k != h.mgAnswers.keys.sorted().last {
                        Divider().opacity(0.6)
                    }
                }
            }
        }
        .diagnosticCard()
    }
}
