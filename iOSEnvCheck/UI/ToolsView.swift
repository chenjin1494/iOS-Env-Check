import SwiftUI

public struct ToolsView: View {
    @ObservedObject var coordinator: ScanCoordinator
    public var padStageWidth: CGFloat? = nil

    @State private var draft = ScanConfig()
    @State private var configError: String?
    @State private var stats = InteractionStatsSnapshot()
    @State private var initialized = false
    @State private var lastTouchPoint: CGPoint? = nil

    public init(coordinator: ScanCoordinator, padStageWidth: CGFloat? = nil) {
        self.coordinator = coordinator
        self.padStageWidth = padStageWidth
    }

    private var isPadMode: Bool { padStageWidth != nil }
    private var useTwoColumn: Bool { (padStageWidth ?? 0) >= 660 }
    private var changed: Bool { draft.normalized() != coordinator.config }

    public var body: some View {
        Group {
            if isPadMode {
                ScrollView {
                    VStack(alignment: .leading, spacing: 18) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text("工具与配置")
                                .font(.largeTitle.weight(.bold))
                            Text("策略切换、按需授权采样与交互行为测试工作台")
                                .font(.subheadline)
                                .foregroundColor(.secondary)
                        }
                        if useTwoColumn {
                            HStack(alignment: .top, spacing: 16) {
                                VStack(spacing: 16) {
                                    policyCard
                                    networkCard
                                    applyCard
                                }
                                .frame(maxWidth: .infinity)
                                VStack(spacing: 16) {
                                    activeProbesCard
                                    touchPadCard(height: 176)
                                }
                                .frame(maxWidth: .infinity)
                            }
                        } else {
                            stackedContent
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
                        stackedContent
                            .padding(.horizontal, 16)
                            .padding(.vertical, 12)
                    }
                    .background(Theme.canvas.ignoresSafeArea())
                    .navigationTitle("工具与配置")
                }
                .navigationViewStyle(.stack)
            }
        }
        .onAppear {
            if !initialized { draft = coordinator.config; initialized = true }
            stats = InteractionMonitor.shared.snapshot()
        }
    }

    private var stackedContent: some View {
        VStack(spacing: 14) {
            policyCard
            networkCard
            applyCard
            activeProbesCard
            touchPadCard(height: 132)
        }
    }

    private var policyCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            SectionHeaderView("扫描策略", symbol: "shield.lefthalf.filled", color: Theme.accent)
            Toggle(isOn: $draft.allowDebugEnvironment) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("允许开发调试环境").font(.subheadline.weight(.medium))
                    Text("放行调试器附加、异常端口等开发特征").font(.caption2).foregroundColor(.secondary)
                }
            }
            Divider()
            Toggle(isOn: $draft.strictBindingMode) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("严格绑定应用身份").font(.subheadline.weight(.medium))
                    Text("比对期望 Bundle ID / Team ID / CDHash").font(.caption2).foregroundColor(.secondary)
                }
            }
            if draft.strictBindingMode {
                VStack(spacing: 8) {
                    styledField("期望 Bundle ID", $draft.expectedBundleID)
                    styledField("期望 Team ID（10 位）", $draft.expectedTeamID)
                    styledField("期望 CDHash（40 位十六进制）", $draft.expectedCDHash)
                    HStack {
                        Image(systemName: draft.normalized().bindingFields.isEmpty ? "exclamationmark.circle" : "checkmark.circle.fill")
                            .font(.caption2)
                            .foregroundColor(draft.normalized().bindingFields.isEmpty ? Theme.medium : Theme.safe)
                        Text(draft.normalized().bindingFields.isEmpty
                             ? "至少填写一项身份期望值"
                             : "待核对字段 · " + draft.normalized().bindingFields.joined(separator: "、"))
                            .font(.caption2)
                            .foregroundColor(.secondary)
                        Spacer()
                    }
                }
                .padding(.top, 2)
            }
            Divider()
            styledField("外部清单 SHA-256（可选）", $draft.manifestPin)
            Text("使用发布者从独立渠道提供的 GoldenManifest.json 摘要。IPA 文件摘要不能代替清单摘要。")
                .font(.caption2).foregroundColor(.secondary)
            DisclosureGroup("企业托管设备证明") {
                VStack(alignment: .leading, spacing: 8) {
                    styledField("企业 P-256 公钥（X9.63 Base64）", $draft.managedPublicKey)
                    Text("仅供企业设备使用。应用设置后生成 10 分钟有效的挑战，由管理服务核验设备证书，再下发签名回执。")
                        .font(.caption2).foregroundColor(.secondary)
                    Button("生成 MDM 挑战") { coordinator.newManagedChallenge() }
                        .disabled(changed || coordinator.config.managedPublicKey.isEmpty)
                    if let challenge = coordinator.managedChallenge {
                        CopyableCodeBlock(text: challenge.nonce)
                        Text("收到管理服务回执后请重新扫描。").font(.caption2).foregroundColor(.secondary)
                    }
                }.padding(.top, 8)
            }.font(.subheadline)
        }
        .diagnosticCard()
    }

    private var networkCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            SectionHeaderView("外部网络", symbol: "network", color: Theme.teal)
            Toggle(isOn: $draft.enableNetworkProbes) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("允许联网探测").font(.subheadline.weight(.medium))
                    Text(draft.enableNetworkProbes ? "每次扫描解析目标域名" : "默认离线，不发起外部 DNS / HTTPS")
                        .font(.caption2).foregroundColor(.secondary)
                }
            }
            if draft.enableNetworkProbes {
                VStack(spacing: 8) {
                    styledField("HTTPS 地址，默认 https://www.apple.com", $draft.optionalServerBaseURL)
                        .keyboardType(.URL)
                    styledField("可选叶证书 DER 的 SHA-256（64 位）", $draft.certificatePin)
                    Toggle("允许手动发起 App Attest", isOn: $draft.enableAttestation).font(.subheadline)
                    if draft.enableAttestation {
                        Text("需专用 HTTPS 服务及叶证书摘要。点击下方证明按钮后，才会向 Apple 和所选服务发送应用范围内的密钥标识及证明数据。")
                            .font(.caption2).foregroundColor(.secondary)
                    }
                    Text("联网扫描将两次解析目标域名，IPv6 路径另查 ipv4only.arpa。手动 HTTPS 检查使用 HEAD 并拒绝跳转。")
                        .font(.caption2).foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            } else {
                Text("默认离线。扫描仅检查本机配置、网络状态和回环服务，不主动发起外部 DNS 或 HTTPS 请求。")
                    .font(.caption2).foregroundColor(.secondary)
            }
            Text("扫描不会上传硬件基线或完整报告。服务端证明仅在单独启用并手动发起时使用。")
                .font(.caption2)
                .foregroundColor(.secondary)
                .padding(9)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.elevated.opacity(0.65))
                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
        }
        .diagnosticCard()
    }

    private var applyCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Button {
                do {
                    try coordinator.apply(draft)
                    draft = coordinator.config
                    configError = nil
                } catch {
                    configError = (error as? ProbeError)?.reason ?? "请检查配置"
                }
            } label: {
                Label(changed ? "应用更改并重新扫描" : "按当前配置重扫",
                      systemImage: changed ? "checkmark.circle.fill" : "arrow.clockwise")
            }
            .buttonStyle(PrimaryActionButtonStyle(color: changed ? Theme.medium : Theme.accent))

            if let configError {
                Label(configError, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption).foregroundColor(Theme.high)
            }
            if changed {
                Label("修改尚未应用，当前扫描沿用已生效的设置。", systemImage: "info.circle")
                    .font(.caption2).foregroundColor(Theme.medium)
            }
        }
        .diagnosticCard()
    }

    private var activeProbesCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            SectionHeaderView("按需采样 · 完成后自动重扫", symbol: "bolt.circle.fill", color: Theme.indigo)

            if coordinator.config.enableNetworkProbes {
                probeRow(
                    title: "检查 HTTPS 连接与证书", tag: "NET-02",
                    symbol: "lock.rotation", color: Theme.teal,
                    busy: coordinator.networking, disabled: coordinator.networking || changed,
                    statusText: coordinator.networkStatus
                ) { coordinator.runLiveNetworkProbe() }
                Divider()
                if coordinator.config.enableAttestation {
                    probeRow(title: "请求 App Attest 证明", tag: "HW-01 / NET-08 / 10",
                             symbol: "checkmark.shield", color: Theme.teal, busy: coordinator.attesting,
                             disabled: coordinator.attesting || coordinator.isScanning || changed,
                             statusText: coordinator.attestationStatus) { coordinator.requestAttestation() }
                    Divider()
                }
            }

            probeRow(
                title: "定位授权后采样 3 秒", tag: "VM-05/06",
                symbol: "location.fill", color: Theme.accent,
                busy: coordinator.sampling, disabled: coordinator.sampling,
                statusText: coordinator.locationStatus
            ) { coordinator.requestLocationAndSample() }
            Divider()

            probeRow(
                title: "生物识别与安全隔区签名", tag: "VM-11",
                symbol: "faceid", color: Theme.carrier,
                busy: coordinator.authenticating, disabled: coordinator.authenticating,
                statusText: coordinator.biometryStatus
            ) { coordinator.runBiometry() }
            Divider()

            probeRow(
                title: "本地 WebView 环境", tag: "VM-13",
                symbol: "safari.fill", color: Theme.medium,
                busy: coordinator.webRunning, disabled: coordinator.webRunning,
                statusText: coordinator.webStatus
            ) { coordinator.runWebProbe() }

            Text("仅复用最近 60 秒的手动结果。摄像头和音频项只枚举设备与现有路由，不采集音视频。")
                .font(.caption2).foregroundColor(.secondary).padding(.top, 2)
        }
        .diagnosticCard()
    }

    private func probeRow(
        title: String, tag: String, symbol: String, color: Color,
        busy: Bool, disabled: Bool, statusText: String, action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 11) {
                IconChip(symbol: symbol, color: color, size: 32)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(title)
                            .font(.subheadline.weight(.semibold))
                            .foregroundColor(disabled ? .secondary : .primary)
                        BadgeView(text: tag, color: color)
                    }
                    Text(statusText)
                        .font(.caption2).foregroundColor(.secondary)
                        .lineLimit(2).multilineTextAlignment(.leading)
                }
                Spacer()
                if busy {
                    ProgressView().scaleEffect(0.85)
                } else {
                    Image(systemName: "play.circle.fill")
                        .font(.title3)
                        .foregroundColor(disabled ? Color(UIColor.tertiaryLabel) : color)
                }
            }
        }
        .buttonStyle(.plain)
        .disabled(disabled)
    }

    private func touchPadCard(height: CGFloat) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            SectionHeaderView("触控与运动统计 · AUTO-06 至 09", symbol: "hand.draw.fill", color: Theme.accent)

            GeometryReader { geo in
                ZStack {
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .fill(
                            LinearGradient(
                                colors: [Theme.accent.opacity(0.11), Theme.teal.opacity(0.08)],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing
                            )
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 14, style: .continuous)
                                .strokeBorder(Theme.accent.opacity(0.28), style: StrokeStyle(lineWidth: 1, dash: [5, 5]))
                        )

                    if let pt = lastTouchPoint {
                        Circle()
                            .fill(Theme.accent.opacity(0.22))
                            .frame(width: 48, height: 48)
                            .overlay(Circle().strokeBorder(Theme.accent, lineWidth: 1.5))
                            .position(x: min(max(pt.x, 24), geo.size.width - 24),
                                      y: min(max(pt.y, 24), geo.size.height - 24))
                            .allowsHitTesting(false)
                    }

                    VStack(spacing: 6) {
                        Image(systemName: "hand.tap.fill").font(.title3).foregroundColor(Theme.accent)
                        Text("在此区域连续点击或滑动").font(.subheadline.weight(.semibold)).foregroundColor(.primary)
                        Text("用于采样触控物理特征、轨迹熵与机身微震耦合").font(.caption2).foregroundColor(.secondary)
                    }
                    .allowsHitTesting(false)
                }
                .contentShape(Rectangle())
                .gesture(
                    DragGesture(minimumDistance: 0)
                        .onChanged { value in lastTouchPoint = value.location }
                        .onEnded { _ in
                            stats = InteractionMonitor.shared.snapshot()
                            DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) {
                                withAnimation(.easeOut(duration: 0.25)) { lastTouchPoint = nil }
                            }
                        }
                )
            }
            .frame(height: height)

            LazyVGrid(columns: [
                GridItem(.flexible(), spacing: 8),
                GridItem(.flexible(), spacing: 8),
                GridItem(.flexible(), spacing: 8)
            ], spacing: 8) {
                miniCounter("完整触控", stats.completedTouches)
                miniCounter("滑动轨迹", stats.swipeSamples)
                miniCounter("间隔样本", stats.intervalSamples)
                miniCounter("耦合样本", stats.couplingSamples)
                miniCounter("加速度帧", stats.motionSamples)
                miniCounter("截图次数", stats.screenshotCount)
            }

            HStack(spacing: 10) {
                Button { refreshStats() } label: {
                    Label("刷新并重扫", systemImage: "arrow.clockwise")
                        .font(.subheadline.weight(.semibold))
                        .frame(maxWidth: .infinity).padding(.vertical, 10)
                        .foregroundColor(Theme.accent)
                        .background(Theme.accent.opacity(0.12))
                        .clipShape(RoundedRectangle(cornerRadius: 11, style: .continuous))
                }
                .buttonStyle(.plain)

                Button(role: .destructive) {
                    InteractionMonitor.shared.reset()
                    refreshStats()
                } label: {
                    Label("清空统计", systemImage: "trash")
                        .font(.subheadline.weight(.semibold))
                        .frame(maxWidth: .infinity).padding(.vertical, 10)
                        .foregroundColor(Theme.high)
                        .background(Theme.high.opacity(0.10))
                        .clipShape(RoundedRectangle(cornerRadius: 11, style: .continuous))
                }
                .buttonStyle(.plain)
            }

            Text("仅前台采样，统计保存在内存中。辅助功能状态、剪贴板变化等只作背景信息。")
                .font(.caption2).foregroundColor(.secondary)
        }
        .diagnosticCard()
    }

    private func miniCounter(_ label: String, _ value: Int) -> some View {
        VStack(spacing: 2) {
            Text("\(value)")
                .font(.system(.callout, design: .rounded).weight(.bold))
                .monospacedDigit()
                .foregroundColor(.primary)
            Text(label)
                .font(.system(size: 10, weight: .medium))
                .foregroundColor(.secondary)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 8)
        .background(Theme.elevated.opacity(0.75))
        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
    }

    private func styledField(_ label: String, _ value: Binding<String>) -> some View {
        TextField(label, text: value)
            .textInputAutocapitalization(.never)
            .disableAutocorrection(true)
            .font(.system(.footnote, design: .monospaced))
            .padding(.horizontal, 11)
            .padding(.vertical, 9)
            .background(Theme.elevated)
            .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Theme.hairline, lineWidth: 0.7))
    }

    private func refreshStats() {
        stats = InteractionMonitor.shared.snapshot()
        coordinator.runScan()
    }
}
