import SwiftUI

public struct CarrierView: View {
    @ObservedObject var coordinator: ScanCoordinator

    public var body: some View {
        NavigationView {
            List {
                if let c = coordinator.report?.carrier {
                    Section("签名载体概要") {
                        row("签名模式", c.signingMode)
                        row("Bundle ID", c.bundleIdentifier)
                        row("Team ID", c.teamID.isEmpty ? "无" : c.teamID)
                        row("LaunchServices 类型", c.launchServicesAppType)
                        row("TrollStore 标记", c.hasTrollStoreMarker ? c.trollStoreMarkerName : "无")
                        row("CMS SignerInfo 数", "\(c.cmsSignerCount)")
                        row("cryptid (磁盘)", "\(c.cryptID)")
                        row("收据文件", c.appReceiptKind)
                    }
                    Section("CodeSignature 与哈希") {
                        row("csops 状态值", c.codeSignStatusHex)
                        row("状态标志位", c.codeSignFlags.isEmpty ? "无" : c.codeSignFlags.joined(separator: ", "))
                        row("CDHash (磁盘)", c.cdHashDisk.isEmpty ? "无" : c.cdHashDisk)
                        row("CDHash (内核)", c.cdHashKernel.isEmpty ? "无" : c.cdHashKernel)
                        row("Golden Manifest", c.goldenManifestLoaded ? (c.goldenManifestMatched ? "已加载且匹配" : "未完全核验") : "未内置")
                    }
                    Section("基线明细") {
                        ForEach(c.baselineChecks.keys.sorted(), id: \.self) { key in
                            row(key, c.baselineChecks[key]?.displayName ?? "未执行")
                        }
                    }
                    Section("embedded.mobileprovision") {
                        row("是否存在", c.hasMobileProvision ? "是" : "否")
                        if c.hasMobileProvision {
                            row("描述文件名", c.provisionName)
                            row("过期时间", c.provisionExpiration)
                            row("企业全设备签", c.provisionsAllDevices ? "是" : "否")
                            row("授权设备数", "\(c.provisionedDeviceCount)")
                        }
                    }
                    Section("内核实际生效 Entitlements (\(c.entitlements.count))") {
                        if c.entitlements.isEmpty {
                            Text("未读取到有效 Entitlements").foregroundColor(.secondary)
                        } else {
                            ForEach(c.entitlements, id: \.self) { e in
                                Text(e)
                                    .font(.caption.monospaced())
                                    .textSelection(.enabled)
                            }
                        }
                    }
                    Section("Bundle 路径") {
                        Text(c.bundlePath)
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                    }
                } else {
                    Text("尚未完成扫描").foregroundColor(.secondary)
                }
            }
            .navigationTitle("App 载体信息")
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
