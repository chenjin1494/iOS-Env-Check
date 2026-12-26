import SwiftUI

public struct HardwareMatrixView: View {
    @ObservedObject var coordinator: ScanCoordinator

    public var body: some View {
        NavigationView {
            List {
                if let h = coordinator.report?.hardware {
                    Section("机型与内核版本") {
                        row("hw.machine", h.hwMachine)
                        row("营销名称", h.marketingName)
                        row("hw.model (主板)", h.hwModel)
                        row("iOS / iPadOS", h.osVersion)
                        row("BuildVersion", h.buildVersion)
                        row("Darwin Release", h.darwinRelease)
                        row("kern.version", h.kernVersion)
                    }
                    Section("CPU / 内存 / 时钟 / 寄存器") {
                        row("物理内存", String(format: "%.2f GB (%llu B)", Double(h.memBytes) / 1_073_741_824.0, h.memBytes))
                        row("页大小 (hw.pagesize)", "\(h.pageSize) B")
                        row("Cache Line", "\(h.cacheLineSize) B")
                        row("CPU 核数 (总/P/E)", "\(h.ncpu) / \(h.pCores) / \(h.eCores)")
                        row("mach_timebase 频率", String(format: "%.1f Hz", h.machFreqHz))
                        row("CNTFRQ_EL0", "\(h.cntfrqHz) Hz")

                    }
                    Section("GPU 与显示") {
                        row("Metal GPU", h.gpuName)
                        row("GPU Family", h.gpuFamily)
                        row("nativeBounds", h.screenNativeBounds)
                        row("nativeScale", "\(h.screenScale)")
                        row("最大刷新率", "\(h.maxFPS) Hz")
                        row("色域", h.displayGamut)
                    }
                    Section("底层探测 (bootargs / IOKit)") {
                        row("kern.bootargs", h.bootargsStatus)
                        row("IOKit 读取属性数", "\(h.iokitReadCount)")
                        row("Apple 服务节点", h.iokitServices.isEmpty ? "空/沙盒拦截" : h.iokitServices.joined(separator: ", "))
                    }
                    Section("MobileGestalt (MGCopyAnswer)") {
                        if h.mgAnswers.isEmpty {
                            Text("沙盒未返回可读键").foregroundColor(.secondary)
                        } else {
                            ForEach(h.mgAnswers.keys.sorted(), id: \.self) { k in
                                row(k, h.mgAnswers[k] ?? "")
                            }
                        }
                    }
                } else {
                    Text("尚未完成扫描").foregroundColor(.secondary)
                }
            }
            .navigationTitle("硬件与内核矩阵")
        }
        .navigationViewStyle(.stack)
    }

    private func row(_ k: String, _ v: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(k).font(.caption).foregroundColor(.secondary)
            Text(v).font(.footnote.monospaced()).textSelection(.enabled)
        }
        .padding(.vertical, 1)
    }
}
