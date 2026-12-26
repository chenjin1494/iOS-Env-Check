import Foundation
import UIKit
import GameController

public enum AutomationDetector {
    public static func runAll(context: DetectorContext, stats: InteractionStatsSnapshot) -> [CheckResult] {
        var out: [CheckResult] = []
        out.append(.run("AUTO-01", "UI 自动化框架 (XCUITest/WDA/Appium)", inputs: [context.dyld, context.environ]) { try checkAUTO01Frameworks(context: context) })
        out.append(.run("AUTO-02", "辅助功能状态 (严格防误报仅作弱上下文)") { try checkAUTO02Accessibility(context: context) })
        out.append(.run("AUTO-03", "外部 HID 鼠标/键盘/机械点击器线索") { try checkAUTO03HIDAndClicker(context: context, stats: stats) })
        out.append(.run("AUTO-04", "录屏 / AirPlay 投屏 / 外接采集卡") { try checkAUTO04ScreenCapture(context: context) })
        out.append(.run("AUTO-05", "远程控制 / VNC (5900/5901) 探测", inputs: [context.ports]) { try checkAUTO05VNCAndRemote(context: context) })
        out.append(.run("AUTO-06", "UITouch 物理特征 (面积/时长/相位)") { try checkAUTO06TouchPhysics(stats: stats) })
        out.append(.run("AUTO-07", "点击坐标离散度与滑动轨迹熵") { try checkAUTO07CoordAndTrajectory(stats: stats) })
        out.append(.run("AUTO-08", "触控 ↔ CoreMotion 微震耦合校验") { try checkAUTO08MotionCoupling(stats: stats) })
        out.append(.run("AUTO-09", "操作间隔变异系数") { try checkAUTO09TimingRhythm(stats: stats) })
        out.append(.run("AUTO-10", "前台输入与系统事件") { try checkAUTO10InputAndLifecycle(stats: stats) })
        out.append(.run("AUTO-11", "亮度与方向变化") { try checkAUTO11StaticEnvironment(stats: stats) })
        return out
    }

    private static func checkAUTO01Frameworks(context: DetectorContext) throws -> CheckResult {
        let env = (context.environ.data["entries"] as? [String]) ?? []
        let xctEnv = env.filter { $0.hasPrefix("_XCT_") || $0.hasPrefix("XCTest") || $0.hasPrefix("USE_PORT=") || $0.hasPrefix("MJPEG_SERVER_PORT=") }
        let suspImgs = ((context.dyld.data["suspicious"] as? [String]) ?? []).filter {
            let l = $0.lowercased()
            return l.contains("xctest") || l.contains("webdriveragent") || l.contains("earlgrey") || l.contains("detox")
        }
        let hit = !xctEnv.isEmpty || !suspImgs.isEmpty
        return CheckResult(
            id: "AUTO-01", title: "UI 自动化框架 (XCUITest/WDA/Appium)", category: .automationBehavior,
            status: hit ? .hit : .clean, strength: hit ? .critical : .info,
            score: hit ? 85 : 0, confidence: 0.98, layer: "Public / LowLevel",
            summary: hit ? "进程中检测到 XCTest/WDA/自动化环境变量或框架" : "未发现进程内自动化框架注入",
            evidence: ["env": xctEnv.map { String($0.prefix { $0 != "=" }) }.joined(separator: ", "), "images": suspImgs.joined(separator: ", ")],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkAUTO02Accessibility(context: DetectorContext) throws -> CheckResult {
        let res = { () -> (Bool, [String: String]) in
            let sc = context.ui.switchControl, at = context.ui.assistiveTouch
            let vo = context.ui.voiceOver, ga = context.ui.guidedAccess
            return (sc || at || vo || ga, [
                "switch_control": "\(sc)", "assistive_touch": "\(at)",
                "voice_over": "\(vo)", "guided_access": "\(ga)"
            ])
        }()
        return CheckResult(
            id: "AUTO-02", title: "辅助功能状态 (严格防误报仅作弱上下文)", category: .automationBehavior,
            status: .observation, strength: .info,
            score: 0, confidence: 0.6, layer: "Public",
            summary: res.0 ? "存在开启的辅助功能（正常用户亦会使用，绝不单判）" : "未开启 SwitchControl/AssistiveTouch/VoiceOver/GuidedAccess",
            evidence: res.1, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkAUTO03HIDAndClicker(context: DetectorContext, stats: InteractionStatsSnapshot) throws -> CheckResult {
        let mice = GCMouse.mice().count
        let keyboards = GCKeyboard.coalesced != nil
        let controllers = GCController.controllers().count
        let isPhone = context.ui.isPhone
        let indirectHits = stats.indirectPointerCount
        let susp = (isPhone && (mice > 0 || indirectHits >= 3))
        return CheckResult(
            id: "AUTO-03", title: "外部 HID 鼠标/键盘/机械点击器线索", category: .automationBehavior,
            status: susp ? .hit : .clean, strength: susp ? .medium : .info,
            score: susp ? 25 : 0, confidence: 0.75, layer: "Public",
            summary: susp ? "iPhone 上检测到外置鼠标或 indirectPointer 输入" : "未发现可疑 HID 指针自动化迹象",
            evidence: ["is_phone": "\(isPhone)", "mice": "\(mice)", "keyboard": "\(keyboards)", "controllers": "\(controllers)", "indirect_touches": "\(indirectHits)"],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkAUTO04ScreenCapture(context: DetectorContext) throws -> CheckResult {
        let res = { () -> (Bool, [String: String]) in
            let captured = context.ui.captured, screens = context.ui.screens, sceneCap = context.ui.sceneCapture
            return (captured || screens > 1, ["is_captured": "\(captured)", "screen_count": "\(screens)", "scene_capture_state": sceneCap])
        }()
        return CheckResult(
            id: "AUTO-04", title: "录屏 / AirPlay 投屏 / 外接采集卡", category: .automationBehavior,
            status: res.0 ? .hit : .clean, strength: res.0 ? .weak : .info,
            score: res.0 ? 5 : 0, confidence: 0.9, layer: "Public",
            summary: res.0 ? "当前存在录屏、投屏或外接显示器（正常会议/教学可见）" : "未检测到屏幕捕获或多屏连接",
            evidence: res.1, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkAUTO05VNCAndRemote(context: DetectorContext) throws -> CheckResult {
        let j = context.ports.data
        let ports = (j["ports"] as? [[String: Any]]) ?? []
        let vnc = ports.filter { let p = ($0["port"] as? Int) ?? 0; return p == 5900 || p == 5901 }
        if vnc.isEmpty && (j["unknown_count"] as? Int ?? 0) > 0 { throw ProbeError("回环服务采样不完整", .insufficientData) }
        let confirmed = vnc.contains { ($0["confirmed"] as? Bool) == true }
        return CheckResult(
            id: "AUTO-05", title: "远程控制 / VNC (5900/5901) 探测", category: .automationBehavior,
            status: vnc.isEmpty ? .clean : .hit, strength: confirmed ? .strong : (vnc.isEmpty ? .info : .medium),
            score: confirmed ? 55 : (vnc.isEmpty ? 0 : 25), confidence: confirmed ? 0.96 : 0.72, layer: "LowLevel / Public",
            summary: vnc.isEmpty ? "未发现本地 VNC 监听端口" : "VNC 常用端口有监听，请核对服务类型",
            evidence: ["vnc_hits": vnc.map { "\($0["port"] ?? 0)(confirmed=\($0["confirmed"] ?? false))" }.joined(separator: ", ")],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkAUTO06TouchPhysics(stats: InteractionStatsSnapshot) throws -> CheckResult {
        guard stats.completedTouches >= 6 else {
            return CheckResult(
                id: "AUTO-06", title: "UITouch 物理特征 (面积/时长/相位)", category: .automationBehavior,
                status: .insufficientData, strength: .info, score: 0, confidence: 0, layer: "Public",
                summary: "需 6 次完整触控（当前 \(stats.completedTouches) 次，可在工具页触控测试板操作积累）",
                evidence: ["touch_count": "\(stats.touchCount)"], timestampMs: NativeJSON.nowMs()
            )
        }
        let zeroRadRatio = Double(stats.zeroRadiusCount) / Double(max(stats.touchCount, 1))
        let hit = zeroRadRatio > 0.7 || stats.zeroDurationCount >= 3 || stats.skippedBeganCount >= 3
        return CheckResult(
            id: "AUTO-06", title: "UITouch 物理特征 (面积/时长/相位)", category: .automationBehavior,
            status: hit ? .hit : .clean, strength: hit ? .medium : .info,
            score: hit ? 25 : 0, confidence: 0.68, layer: "Public",
            summary: hit ? "触控面积恒零、零时长或跳相位" : "触控物理属性正常",
            evidence: [
                "touch_count": "\(stats.touchCount)",
                "zero_radius_ratio": String(format: "%.2f", zeroRadRatio),
                "radius_stddev": String(format: "%.3f", stats.radiusStdDev),
                "zero_duration": "\(stats.zeroDurationCount)",
                "skipped_began": "\(stats.skippedBeganCount)",
                "multi_zero_sync": "\(stats.multiTouchZeroSyncCount)"
            ],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkAUTO07CoordAndTrajectory(stats: InteractionStatsSnapshot) throws -> CheckResult {
        guard stats.touchCount >= 10 else {
            return CheckResult(
                id: "AUTO-07", title: "点击坐标离散度与滑动轨迹熵", category: .automationBehavior,
                status: .insufficientData, strength: .info, score: 0, confidence: 0, layer: "Public",
                summary: "需至少 10 次点击样本（当前 \(stats.touchCount)）",
                evidence: ["touch_count": "\(stats.touchCount)"], timestampMs: NativeJSON.nowMs()
            )
        }
        let hit = stats.coordStdDevMean < 0.5 || (stats.swipeSamples >= 5 && stats.straightSwipeRatio > 0.85)
        return CheckResult(
            id: "AUTO-07", title: "点击坐标离散度与滑动轨迹熵", category: .automationBehavior,
            status: hit ? .hit : .clean, strength: hit ? .medium : .info,
            score: hit ? 25 : 0, confidence: 0.66, layer: "Public",
            summary: hit ? "点击坐标几乎恒定或滑动轨迹过度笔直" : "有足够样本的坐标或滑动指标未见异常",
            evidence: [
                "coord_stddev_mean": String(format: "%.2f", stats.coordStdDevMean),
                "swipe_count": String(stats.swipeSamples),
                "straight_swipe_ratio": String(format: "%.2f", stats.straightSwipeRatio)
            ],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkAUTO08MotionCoupling(stats: InteractionStatsSnapshot) throws -> CheckResult {
        guard stats.couplingSamples >= 12 else {
            return CheckResult(
                id: "AUTO-08", title: "触控 ↔ CoreMotion 微震耦合校验", category: .automationBehavior,
                status: .insufficientData, strength: .info, score: 0, confidence: 0, layer: "Public",
                summary: "耦合样本不足（当前 \(stats.couplingSamples)/12，点击测试板可快速积累）",
                evidence: ["coupling_samples": "\(stats.couplingSamples)"], timestampMs: NativeJSON.nowMs()
            )
        }
        let hit = stats.couplingRatio < 1.03
        return CheckResult(
            id: "AUTO-08", title: "触控 ↔ CoreMotion 微震耦合校验", category: .automationBehavior,
            status: hit ? .hit : .clean, strength: hit ? .medium : .info,
            score: hit ? 30 : 0, confidence: 0.78, layer: "Public",
            summary: hit ? "点击与机身加速度脉冲缺乏相关性（疑软件注入或支架）" : "触控瞬间观察到自然物理微震响应",
            evidence: ["samples": "\(stats.couplingSamples)", "ratio": String(format: "%.3f", stats.couplingRatio)],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkAUTO09TimingRhythm(stats: InteractionStatsSnapshot) throws -> CheckResult {
        guard stats.intervalSamples >= 7 else {
            return CheckResult(
                id: "AUTO-09", title: "操作间隔变异系数", category: .automationBehavior,
                status: .insufficientData, strength: .info, score: 0, confidence: 0, layer: "Public / Opt-Server",
                summary: "需至少 7 个有效点击间隔（当前 \(stats.intervalSamples)）",
                evidence: ["touch_count": "\(stats.touchCount)"], timestampMs: NativeJSON.nowMs()
            )
        }
        let hit = stats.intervalCV < 0.08
        return CheckResult(
            id: "AUTO-09", title: "操作间隔变异系数", category: .automationBehavior,
            status: hit ? .hit : .clean, strength: hit ? .medium : .info,
            score: hit ? 20 : 0, confidence: 0.6, layer: "Public / Opt-Server",
            summary: hit ? "点击间隔过于规律，请排除节奏性操作" : "交互时序节奏正常",
            evidence: ["interval_cv": String(format: "%.3f", stats.intervalCV), "min_response_ms": String(format: "%.1f", stats.minResponseMs)],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkAUTO10InputAndLifecycle(stats: InteractionStatsSnapshot) throws -> CheckResult {
        guard stats.touchCount + stats.indirectPointerCount > 0 else { throw ProbeError("尚无交互事件", .insufficientData) }
        return .note("AUTO-10", "前台输入与系统事件", .observation, "仅统计系统通知，剪贴板变化不能确定粘贴行为",
                     evidence: ["pasteboard_changes": "\(stats.pasteboardChanges)",
                                "kb_show_count": "\(stats.keyboardShowCount)", "screenshots": "\(stats.screenshotCount)"])
    }

    private static func checkAUTO11StaticEnvironment(stats: InteractionStatsSnapshot) throws -> CheckResult {
        guard stats.brightnessHistory.count >= 16, stats.orientationHistory.count >= 16 else {
            throw ProbeError("需要至少 16 组前台亮度和方向样本", .insufficientData)
        }
        let brightSet = Set(stats.brightnessHistory.map { Int(($0 * 100).rounded()) })
        let orientSet = Set(stats.orientationHistory.map { $0.rawValue })
        let staticLong = stats.brightnessHistory.count >= 16 && brightSet.count <= 1 && orientSet.count <= 1
        return CheckResult(
            id: "AUTO-11", title: "亮度与方向变化", category: .automationBehavior,
            status: staticLong ? .hit : .clean, strength: staticLong ? .weak : .info,
            score: staticLong ? 5 : 0, confidence: 0.6, layer: "Public / Opt-Server",
            summary: staticLong ? "长周期亮度与方向完全静止（仅作机房弱特征）" : "亮度或方向出现变化",
            evidence: ["samples": "\(stats.brightnessHistory.count)", "unique_brightness": "\(brightSet.count)", "unique_orient": "\(orientSet.count)"],
            timestampMs: NativeJSON.nowMs()
        )
    }
}
