import SwiftUI

public struct ToolsView: View {
    @ObservedObject var coordinator: ScanCoordinator
    @State private var draft = ScanConfig()
    @State private var configError: String?
    @State private var stats = InteractionStatsSnapshot()
    @State private var initialized = false

    private var changed: Bool { draft.normalized() != coordinator.config }

    public var body: some View {
        NavigationView {
            List {
                Section("扫描策略") {
                    Toggle("允许开发调试环境", isOn: $draft.allowDebugEnvironment)
                    Toggle("严格绑定应用身份", isOn: $draft.strictBindingMode)
                    if draft.strictBindingMode {
                        field("期望 Bundle ID", $draft.expectedBundleID)
                        field("期望 Team ID（10 位）", $draft.expectedTeamID)
                        field("期望 CDHash（40 位十六进制）", $draft.expectedCDHash)
                        Text(draft.normalized().bindingFields.isEmpty ? "至少填写一项身份期望值" :
                            "待核对字段 · " + draft.normalized().bindingFields.joined(separator: "、"))
                            .font(.caption).foregroundColor(.secondary)
                    }
                }

                Section("外部网络") {
                    Toggle("允许联网探测", isOn: $draft.enableNetworkProbes)
                    if draft.enableNetworkProbes {
                        field("HTTPS 地址，默认 https://www.apple.com", $draft.optionalServerBaseURL)
                            .keyboardType(.URL)
                        field("可选叶证书 DER 的 SHA-256（64 位）", $draft.certificatePin)
                        Text("应用后每次扫描解析目标域名。手动检查会向该地址发起 HTTPS HEAD 请求，验证系统信任和已填写的证书摘要，不跟随跳转。")
                    } else {
                        Text("默认离线。扫描仅检查本机配置、网络状态和回环服务，不主动发起外部 DNS 或 HTTPS 请求。")
                    }
                    Text("仅用于连通性与证书检查，不上传报告。出口情报、服务端证明和动态规则需单独接入。")
                        .font(.caption).foregroundColor(.secondary)
                }
                Section {
                    Button(changed ? "应用更改并重新扫描" : "按当前配置重扫") {
                        do {
                            try coordinator.apply(draft)
                            draft = coordinator.config
                            configError = nil
                        } catch {
                            configError = (error as? ProbeError)?.reason ?? "请检查配置"
                        }
                    }
                    if let configError { Text(configError).foregroundColor(.red) }
                    if changed { Text("修改尚未应用，当前扫描沿用已生效的设置。").font(.caption) }
                }

                Section("按需采样 · 完成后自动重扫") {
                    if coordinator.config.enableNetworkProbes {
                        Button("检查 HTTPS 连接与证书 · NET-02") { coordinator.runLiveNetworkProbe() }
                            .disabled(coordinator.networking || changed)
                        status(coordinator.networkStatus)
                    }
                    Button("定位授权后采样 3 秒 · VM-05/06") { coordinator.requestLocationAndSample() }
                        .disabled(coordinator.sampling)
                    status(coordinator.locationStatus)
                    Button("生物识别与安全隔区签名 · VM-11") { coordinator.runBiometry() }
                        .disabled(coordinator.authenticating)
                    status(coordinator.biometryStatus)
                    Button("本地 WebView 环境 · VM-13") { coordinator.runWebProbe() }
                        .disabled(coordinator.webRunning)
                    status(coordinator.webStatus)
                    Text("仅复用最近 60 秒的手动结果。摄像头和音频项只枚举设备与现有路由，不采集音视频。")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }

                Section("触控与运动统计 · AUTO-06 至 09") {
                    VStack(spacing: 8) {
                        Text("在此点击或滑动").font(.subheadline.bold())
                        Text("完整触控 \(stats.completedTouches) · 滑动 \(stats.swipeSamples) · 间隔 \(stats.intervalSamples)")
                        Text("耦合样本 \(stats.couplingSamples) · 加速度样本 \(stats.motionSamples)")
                    }
                    .font(.caption.monospacedDigit())
                    .frame(maxWidth: .infinity, minHeight: 112)
                    .background(Color.accentColor.opacity(0.1))
                    .cornerRadius(12)
                    .contentShape(Rectangle())
                    .onTapGesture { stats = InteractionMonitor.shared.snapshot() }
                    Button("刷新统计并重扫") { refreshStats() }
                    Button("清空交互与运动统计", role: .destructive) {
                        InteractionMonitor.shared.reset()
                        refreshStats()
                    }
                    Text("仅前台采样，统计保存在内存中。辅助功能状态、剪贴板变化等只作背景信息。")
                        .font(.caption).foregroundColor(.secondary)
                }
            }
            .navigationTitle("工具与配置")
            .onAppear {
                if !initialized { draft = coordinator.config; initialized = true }
                stats = InteractionMonitor.shared.snapshot()
            }
        }
        .navigationViewStyle(.stack)
    }

    private func field(_ label: String, _ value: Binding<String>) -> some View {
        TextField(label, text: value)
            .textInputAutocapitalization(.never)
            .disableAutocorrection(true)
            .font(.footnote.monospaced())
    }

    private func status(_ message: String) -> some View {
        Text(message).font(.caption).foregroundColor(.secondary)
    }

    private func refreshStats() {
        stats = InteractionMonitor.shared.snapshot()
        coordinator.runScan()
    }
}
