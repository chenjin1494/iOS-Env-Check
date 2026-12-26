import Foundation
import AVFoundation
import ARKit
import CoreMotion
import CoreTelephony
import Metal
import VideoToolbox
import ExternalAccessory

// All reads here are metadata-only. No capture session or permission prompt is started.
struct CameraInventory {
    let allowed, frontDepth, lidar: Bool
    let back: [String]
    init() {
        let status = AVCaptureDevice.authorizationStatus(for: .video)
        allowed = status != .restricted && status != .denied
        var types: [AVCaptureDevice.DeviceType] = [
            .builtInWideAngleCamera, .builtInUltraWideCamera, .builtInTelephotoCamera,
            .builtInTrueDepthCamera
        ]
        if #available(iOS 15.4, *) { types.append(.builtInLiDARDepthCamera) }
        let devices = allowed ? AVCaptureDevice.DiscoverySession(
            deviceTypes: types, mediaType: .video, position: .unspecified).devices : []
        frontDepth = devices.contains { $0.position == .front && $0.deviceType == .builtInTrueDepthCamera }
        if #available(iOS 15.4, *) {
            lidar = devices.contains { $0.position == .back && $0.deviceType == .builtInLiDARDepthCamera }
        } else {
            lidar = ARWorldTrackingConfiguration.supportsFrameSemantics(.sceneDepth)
        }
        back = devices.filter { $0.position == .back }.compactMap { device -> String? in
            switch device.deviceType {
            case .builtInWideAngleCamera: return "wide"
            case .builtInTelephotoCamera: return "telephoto"
            case .builtInUltraWideCamera: return "ultraWide"
            default: return nil
            }
        }.sorted()
    }

    func requireReadable() throws {
        guard allowed else { throw ProbeError("相机访问受隐私设置或设备管理限制", .skippedPermission) }
        guard !back.isEmpty else { throw ProbeError("系统未提供摄像头元数据", .insufficientData) }
    }
}

enum FactoryChecks {
    static func spec(_ context: DetectorContext) throws -> DeviceSpec {
        guard !context.isMac, !context.isSimulator else { throw ProbeError("仅比对 iOS 或 iPadOS 实机", .notApplicable) }
        guard !DeviceSpecs.table.isEmpty else { throw ProbeError("设备库校验失败，已停止查表") }
        guard let machine = context.hwSysctl.data["hw_machine"] as? String, !machine.isEmpty else {
            throw ProbeError("缺少机型标识", .insufficientData)
        }
        guard let spec = DeviceSpecs.table[machine] else {
            throw ProbeError("当前版本没有收录 \(machine)，请更新规则库", .unavailable)
        }
        return spec
    }

    static func coverage(_ c: DetectorContext) throws -> CheckResult {
        let model = try spec(c)
        let ev = ["catalog": CatalogPins.revision, "machine": model.machine, "soc": model.soc,
                  "models": model.modelNumbers.joined(separator: " / "), "specs": model.appleURL,
                  "ram_source": model.ramOfficial ? "Apple" : "实测参考", "cache_sample": model.sample.url,
                  "tiers_gb": model.storageTiers.map(String.init).joined(separator: ", ")]
        guard let mg = c.mg.data["answers"] as? [String: String], let alternate = mg["ProductType"], !alternate.isEmpty else {
            return .note("HW-15", "机型规格库覆盖", .clean, "已找到 \(model.marketingName) 的规格，交叉来源不可读", evidence: ev)
        }
        guard alternate == model.machine else {
            return .note("HW-15", "机型规格库覆盖", .insufficientData, "两个来源的设备标识不同，查表依据待复核", evidence: ev)
        }
        return .note("HW-15", "机型规格库覆盖", .clean, "两路标识一致 · \(model.marketingName)", evidence: ev)
    }

    static func chip(_ c: DetectorContext) throws -> CheckResult {
        let model = try spec(c)
        let hw = c.hwSysctl.data
        let board = (hw["hw_model"] as? String ?? "").uppercased()
        let mg = c.mg.data["answers"] as? [String: String]
        let platform = mg?["HardwarePlatform"] ?? ""
        var ev = ["board": board, "soc": model.soc, "platform": platform,
                  "expected": model.boardPlatforms[board] ?? "未知主板"]
        let kernel = (hw["kern_version"] as? String ?? "").uppercased()
        if let tail = kernel.components(separatedBy: "RELEASE_ARM64_").dropFirst().first {
            let target = String(tail.prefix(while: { $0.isLetter || $0.isNumber }))
            ev["kernel_target"] = target
        }
        guard !board.isEmpty, model.boardPlatforms[board] != nil else {
            throw ProbeError("机型与主板配对未确认，详见 HW-03", .insufficientData)
        }
        guard let match = model.platformMatches(board: board, platform: platform) else {
            return .note("HW-16", "芯片平台与板号", .insufficientData, "平台标识不可读，内核目标仅作参考", evidence: ev)
        }
        return match ? .note("HW-16", "芯片平台与板号", .clean, "\(model.soc) 与板号及平台一致", evidence: ev)
            : .discrepancy("HW-16", "芯片平台与板号", "平台标识与该主板的记录不一致", ev)
    }

    static func caches(_ c: DetectorContext) throws -> CheckResult {
        let sample = try spec(c).sample
        let fields = ["l1icachesize", "l1dcachesize", "l2cachesize"]
        let values = fields.map { c.hwSysctl.data[$0] as? Int ?? 0 }
        guard values.allSatisfy({ $0 > 0 }) else { throw ProbeError("系统未开放完整的 L1I、L1D 和 L2 读数", .insufficientData) }
        let expected = [sample.l1iKiB, sample.l1dKiB, sample.l2KiB]
        let ev = ["observed_bytes": values.map(String.init).joined(separator: "/"),
                  "reference_kib": expected.map(String.init).joined(separator: "/"), "reference": sample.model]
        guard values.allSatisfy({ $0.isMultiple(of: 1024) }), values[2] >= max(values[0], values[1]) else {
            return .note("HW-17", "CPU 缓存层级", .observation, "缓存读数单位或层级异常，请复核系统接口", evidence: ev)
        }
        let same = values == expected.map { $0 * 1024 }
        return .note("HW-17", "CPU 缓存层级", same ? .clean : .observation,
                     same ? "缓存容量与实测参考一致" : "缓存容量与参考样本不同，可能来自不同核心簇", evidence: ev)
    }

    static func instructionSet(_ c: DetectorContext) throws -> CheckResult {
        let model = try spec(c)
        guard let raw = c.hwSysctl.data["features"] as? [String: Int], !raw.isEmpty else {
            throw ProbeError("处理器能力标志不可读", .insufficientData)
        }
        let key: (String) -> String = { $0 == "neon" ? "hw.optional.neon" : "hw.optional.arm.FEAT_\($0)" }
        let missing = model.isa.filter { raw[key($0)] == nil }
        let off = model.isa.filter { raw[key($0)] == 0 }
        let ev = ["chip": model.soc, "unreadable": missing.joined(separator: ", "), "disabled": off.joined(separator: ", "),
                  "enabled": raw.filter { $0.value == 1 }.keys.sorted().joined(separator: ", ")]
        if !off.isEmpty { return .note("HW-18", "CPU 指令集能力", .observation, "部分参考能力未开启，系统也可能屏蔽标志", evidence: ev) }
        return .note("HW-18", "CPU 指令集能力", missing.isEmpty ? .clean : .insufficientData,
                     "匹配 \(model.isa.count - missing.count)/\(model.isa.count) 项参考指令集", evidence: ev)
    }

    static func combination(_ c: DetectorContext, _ h: HardwareSnapshot) throws -> CheckResult {
        let model = try spec(c)
        guard let storage = h.storageGB, h.memBytes > 0, h.ncpu > 0 else {
            throw ProbeError("存储、内存或 CPU 读数不足，无法确认具体配置", .insufficientData)
        }
        let ram = Double(h.memBytes) / 1_073_741_824
        let matched = model.matches(ramGiB: ram, cores: h.ncpu, performance: h.pCores, efficiency: h.eCores, storageGB: storage)
        let ev = ["storage_gb": "\(storage)", "memory_gib": String(format: "%.2f", ram), "cpu": "\(h.ncpu)",
                  "ram_reference": model.ramOfficial ? "Apple" : "实测档位",
                  "expected": model.configurations.map { sku in
                      "\(sku.storageGB) GB · \(sku.ram) GB · \(sku.cores) 核"
                  }.joined(separator: " / ")]
        if matched { return .note("HW-19", "容量、内存与 CPU 组合", .clean, "匹配同一出厂配置", evidence: ev) }
        if !model.ramOfficial && model.configurations.contains(where: { $0.storageGB.contains(storage) && ($0.cores == h.ncpu || model.isFusion) }) {
            return .note("HW-19", "容量、内存与 CPU 组合", .observation, "内存与实测参考不同，需要人工核对", evidence: ev)
        }
        return .discrepancy("HW-19", "容量、内存与 CPU 组合", "未匹配同一容量的硬件配置，请先核对标称容量", ev)
    }

    static func family(_ c: DetectorContext, _ h: HardwareSnapshot) throws -> CheckResult {
        let spec = try spec(c)
        guard let actual = h.maxGPUFamily else { throw ProbeError("未取得 Apple GPU Family", .insufficientData) }
        let ev = ["soc": spec.soc, "observed": "Apple\(actual)", "expected": spec.gpuFamily.map(String.init) ?? "未公布"]
        guard let expected = spec.gpuFamily else {
            return .note("HW-20", "Metal GPU Family", .observation, "当前 Apple 表未列此芯片，保留实际能力", evidence: ev)
        }
        let match = actual == expected
        return .note("HW-20", "Metal GPU Family", match ? .clean : .observation,
                     match ? "\(spec.soc) 对应 Apple \(expected)" : "系统报告的最高代际与参考表不同，请核对 SDK 支持", evidence: ev)
    }

    static func gpuLimit(_ c: DetectorContext, _ h: HardwareSnapshot) throws -> CheckResult {
        _ = try spec(c)
        guard let family = h.maxGPUFamily, let bytes = h.gpuMemoryLimit, bytes > 0, let gpu = MTLCreateSystemDefaultDevice() else {
            throw ProbeError("未取得 Metal 能力上限", .insufficientData)
        }
        let target = family == 2 ? 16_352 : family == 3 ? 16_384 : 32_768
        let threads = family < 4 ? 512 : 1024
        let width = gpu.maxThreadsPerThreadgroup.width
        let ev = ["threadgroup_bytes": "\(bytes)", "min_bytes": "\(target)", "threads_x": "\(width)",
                  "expected_threads": "\(threads)", "buffer_bytes": "\(gpu.maxBufferLength)"]
        let valid = bytes >= target && width >= threads && gpu.maxBufferLength > 0
        return .note("HW-21", "GPU 硬件能力上限", valid ? .clean : .observation,
                     valid ? "线程组内存及线程数达到该代际参考值" : "当前驱动限制低于代际参考值，需复核运行环境", evidence: ev)
    }

    static func modem(_ c: DetectorContext) throws -> CheckResult {
        let model = try spec(c)
        let radio = CTTelephonyNetworkInfo().serviceCurrentRadioAccessTechnology?.count ?? 0
        let value = (c.mg.data["answers"] as? [String: String])?["HasBaseband"]?.lowercased()
        let ev = ["cellular_sku": "\(model.cellular)", "baseband": value ?? "不可读", "active_services": "\(radio)"]
        guard let value, ["true", "false", "0", "1"].contains(value) else {
            if radio > 0 && model.cellular { return .note("HW-22", "蜂窝基带", .clean, "存在蜂窝服务，与机型一致", evidence: ev) }
            return .note("HW-22", "蜂窝基带", .insufficientData, "基带信息不可用，未插卡不能证明没有调制解调器", evidence: ev)
        }
        let baseband = value == "true" || value == "1"
        return baseband == model.cellular ? .note("HW-22", "蜂窝基带", .clean, "基带能力与 Wi-Fi / 蜂窝版本一致", evidence: ev)
            : .discrepancy("HW-22", "蜂窝基带", "基带标志与该机型的蜂窝版本不同", ev, score: 15)
    }

    static func display(_ c: DetectorContext) throws -> CheckResult {
        let model = try spec(c), ui = c.ui
        let match = model.scaleMatches(width: ui.nativeWidth, height: ui.nativeHeight,
                                      boundsWidth: ui.pointWidth, boundsHeight: ui.pointHeight, nativeScale: ui.scale)
        let ev = ["points": ui.bounds, "native": ui.nativeBounds, "scale": String(ui.uiScale),
                  "native_scale": String(ui.scale), "panels": model.displayNames.joined(separator: " / ")]
        guard match != nil else { return .note("HW-23", "屏幕缩放与分辨率", .insufficientData, "缩放、裁剪或多窗口模式下无法精确换算", evidence: ev) }
        let ok = match == true && model.panel(width: ui.nativeWidth, height: ui.nativeHeight)
        return .note("HW-23", "屏幕缩放与分辨率", ok ? .clean : .observation,
                     ok ? "逻辑尺寸与原生像素可对应" : "屏幕换算偏差较大，建议复核显示缩放与外接屏幕", evidence: ev)
    }

    static func cameras(_ c: DetectorContext, _ data: CameraInventory, _ snapshot: inout HardwareSnapshot) throws -> CheckResult {
        let model = try spec(c)
        try data.requireReadable()
        snapshot.cameraLenses = data.back + (data.frontDepth ? ["trueDepth"] : []) + (data.lidar ? ["lidar"] : [])
        let match = model.backLenses == data.back
        let evidence = ["rear": data.back.joined(separator: ", "), "expected": model.backLenses.joined(separator: ", "),
                        "count": "\(data.back.count)"]
        return .note("HW-24", "后摄数量与镜头组合", match ? .clean : .observation,
                     match ? "后置物理镜头组合与规格一致" : "后摄枚举不同，请排除系统策略与硬件维修影响", evidence: evidence)
    }

    static func depth(_ c: DetectorContext, _ data: CameraInventory, lidar: Bool) throws -> CheckResult {
        let model = try spec(c)
        try data.requireReadable()
        let (id, title, found, expected) = lidar ? ("HW-25", "LiDAR 深度摄像头", data.lidar, model.lidar)
            : ("HW-26", "TrueDepth 前置摄像头", data.frontDepth, model.frontDepth)
        let evidence = ["observed": "\(found)", "expected": "\(expected)"]
        if !found && expected {
            return .note(id, title, .insufficientData, "未枚举到预期设备，访问限制也可能导致此结果", evidence: evidence)
        }
        return .note(id, title, found == expected ? .clean : .observation,
                     found == expected ? "深度硬件枚举与机型一致" : "额外检测到深度硬件", evidence: evidence)
    }

    static func motion(_ c: DetectorContext) throws -> CheckResult {
        let model = try spec(c)
        let sensors = CMMotionManager()
        let actual = ["accelerometer": sensors.isAccelerometerAvailable, "gyro": sensors.isGyroAvailable,
                      "magnetometer": sensors.isMagnetometerAvailable, "barometer": CMAltimeter.isRelativeAltitudeAvailable(),
                      "fusion": sensors.isDeviceMotionAvailable]
        let required = ["accelerometer", "gyro", "fusion"] + (model.magnetometer ? ["magnetometer"] : []) +
            (model.barometer ? ["barometer"] : [])
        let missing = required.filter { actual[$0] != true }
        return .note("HW-27", "运动传感器组合", missing.isEmpty ? .clean : .insufficientData,
                     missing.isEmpty ? "可用传感器覆盖机型参考组合" : "未开放 \(missing.joined(separator: "、"))",
                     evidence: actual.mapValues { String($0) })
    }

    static func video(_ c: DetectorContext) throws -> CheckResult {
        let model = try spec(c)
        let h264 = VTIsHardwareDecodeSupported(kCMVideoCodecType_H264)
        let hevc = VTIsHardwareDecodeSupported(kCMVideoCodecType_HEVC)
        let av1 = VTIsHardwareDecodeSupported(kCMVideoCodecType_AV1)
        var raw: CFArray?
        let status = VTCopyVideoEncoderList(nil, &raw)
        let rows = (raw as? [[String: Any]]) ?? []
        let hardware = rows.filter { ($0[kVTVideoEncoderList_IsHardwareAccelerated as String] as? Bool) == true }
            .compactMap { ($0[kVTVideoEncoderList_CodecType as String] as? NSNumber)?.uint32Value }
        let evidence = ["h264_decode": "\(h264)", "hevc_decode": "\(hevc)", "av1_decode": "\(av1)",
                        "h264_encoder_listed": "\(hardware.contains(kCMVideoCodecType_H264))",
                        "hevc_encoder_listed": "\(hardware.contains(kCMVideoCodecType_HEVC))",
                        "encoder_status": "\(status)"]
        guard status == noErr, !hardware.isEmpty else {
            return .note("HW-28", "视频编解码硬件", .insufficientData, "已查询解码器，编码器列表未给出硬件标志", evidence: evidence)
        }
        let matched = h264 && (!model.hevc || hevc) && (!model.av1 || av1) && hardware.contains(kCMVideoCodecType_H264)
        return .note("HW-28", "视频编解码硬件", matched ? .clean : .observation,
                     matched ? "硬件解码和 H.264 编码能力符合参考值" : "部分预期编解码能力未开放", evidence: evidence)
    }

    static func accessories(_ c: DetectorContext) throws -> CheckResult {
        let model = try spec(c)
        let count = EAAccessoryManager.shared().connectedAccessories.count
        return .note("HW-29", "接口与外设能力", .observation, "机型接口为 \(model.port)，可见 \(count) 个配件、\(c.ui.screens) 个屏幕。系统未提供物理插座鉴定。",
                     evidence: ["port_spec": model.port, "accessory_count": "\(count)", "screens": "\(c.ui.screens)"])
    }

    static func repeatability(_ c: DetectorContext, _ h: HardwareSnapshot) throws -> CheckResult {
        _ = try spec(c)
        let rows = try (0..<2).map { _ -> [String: Any] in
            try NativeJSON.consume(env_hardware_sysctl_json(), requiring: ["hw_machine", "hw_model", "memsize", "ncpu"])
        }
        let samples = [c.hwSysctl.data] + rows
        let ram = samples.compactMap { ($0["memsize"] as? NSNumber)?.uint64Value }
        let counts = samples.compactMap { $0["ncpu"] as? Int }
        guard ram.count == 3, counts.count == 3, ram.allSatisfy({ $0 > 0 }), counts.allSatisfy({ $0 > 0 }),
              !h.hwMachine.isEmpty, !h.hwModel.isEmpty else { throw ProbeError("三次读数不完整", .insufficientData) }
        let median = ram.sorted()[1]
        let count = counts.sorted()[1]
        let stable = samples.allSatisfy { ($0["hw_machine"] as? String) == h.hwMachine &&
            ($0["hw_model"] as? String) == h.hwModel }
        let ev = ["cpu_median": "\(count)", "ram_median_bytes": "\(median)",
                  "ram_span_bytes": "\(ram.max()! - ram.min()!)", "sample_count": "3",
                  "consistent_identity": "\(stable)", "cpu_consensus": "\(counts.filter { $0 == count }.count)/3"]
        guard stable, Set(ram).count == 1, Set(counts).count == 1 else {
            return .note("HW-31", "重复采样一致性", .insufficientData, "三次采样存在离群值，暂不采纳为本机基线", evidence: ev)
        }
        let cross = ProcessInfo.processInfo.physicalMemory == median && ProcessInfo.processInfo.processorCount == count
        return .note("HW-31", "重复采样一致性", cross ? .clean : .observation,
                     cross ? "三次读数与 ProcessInfo 一致" : "系统接口与三次采样的中位数不同", evidence: ev)
    }

    static func energy(_ c: DetectorContext) throws -> CheckResult {
        _ = try spec(c)
        let process = ProcessInfo.processInfo
        let limited = process.isLowPowerModeEnabled || process.thermalState.rawValue >= ProcessInfo.ThermalState.serious.rawValue
        return .note("HW-32", "电源与热状态对性能的影响", .observation,
                     limited ? "节能或温控限制生效，计时及刷新率不参与独立判定" : "无显著温控或节能限制",
                     evidence: ["low_power": "\(process.isLowPowerModeEnabled)", "thermal": "\(process.thermalState.rawValue)"])
    }

    static func repairs(_ c: DetectorContext) throws -> CheckResult {
        let model = try spec(c)
        guard model.machine.hasPrefix("iPhone") || model.machine.hasPrefix("iPad") else {
            throw ProbeError("该产品没有可用的官方维修记录入口", .notApplicable)
        }
        let os = ProcessInfo.processInfo.operatingSystemVersion
        let eligible = model.isPhone ? ((Int(model.machine.dropFirst(6).prefix(while: \.isNumber)) ?? 0) >= 11 &&
            (os.majorVersion > 15 || os.minorVersion >= 2)) :
            (os.majorVersion >= 18 && ["M4", "M5", "M2", "M3", "A16", "A17 Pro", "A20 Pro"].contains(model.soc))
        guard eligible else { throw ProbeError("该机型或系统没有已确认的维修记录入口", .notApplicable) }
        return .note("HW-33", "部件与维修记录辅助核验", .notRun,
                     "请在“设置 → 通用 → 关于本机”核对部件与维修历史。普通应用无法读取官方记录，无条目也不能证明未维修。",
                     evidence: ["guide": model.isPhone ? "https://support.apple.com/zh-cn/102658" : "https://support.apple.com/zh-cn/ipad/repair"])
    }

    static func motionTiming(_ c: DetectorContext) throws -> CheckResult {
        _ = try spec(c)
        let stats = c.stats
        guard stats.pairedMotionCount >= 15 else { throw ProbeError("请保持应用在前台数秒后重扫，需至少 15 组配对样本", .insufficientData) }
        let steady = stats.invalidMotionCount == 0 && stats.pairedMotionSkewMs <= 25 && stats.accelerationResidual < 0.35
        return .note("HW-34", "运动采样时差与物理一致性", steady ? .clean : .observation,
                     steady ? "加速度与重力、用户加速度之和接近" : "存在时差或较大残差，建议静置后复核",
                     evidence: ["pairs": "\(stats.pairedMotionCount)", "invalid": "\(stats.invalidMotionCount)",
                                "median_skew_ms": String(format: "%.2f", stats.pairedMotionSkewMs),
                                "median_residual_g": String(format: "%.3f", stats.accelerationResidual)])
    }
}
