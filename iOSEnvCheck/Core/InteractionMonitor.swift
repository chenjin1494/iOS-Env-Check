import Foundation
import UIKit
import CoreMotion

private struct MotionSample {
    let timestamp: TimeInterval
    let ax, ay, az: Double
}

public struct InteractionStatsSnapshot: Sendable {
    public var touchCount: Int = 0
    public var zeroRadiusCount: Int = 0
    public var radiusStdDev: Double = 0
    public var zeroDurationCount: Int = 0
    public var indirectPointerCount: Int = 0
    public var multiTouchZeroSyncCount: Int = 0
    public var skippedBeganCount: Int = 0
    public var coordStdDevMean: Double = 0
    public var swipeSamples = 0
    public var intervalSamples = 0
    public var completedTouches = 0
    public var intervalCV: Double = 0
    public var minResponseMs: Double = 99999
    public var straightSwipeRatio: Double = 0
    public var couplingRatio: Double = 0
    public var couplingSamples: Int = 0
    public var screenshotCount: Int = 0
    public var pasteboardChanges: Int = 0
    public var keyboardShowCount: Int = 0
    public var backgroundInteractionCount: Int = 0
    public var motionSamples: Int = 0
    public var pairedMotionCount = 0
    public var invalidMotionCount = 0
    public var pairedMotionSkewMs: Double = 0
    public var accelerationResidual: Double = 0
    public var accelMagnitudeMean: Double = 0
    public var accelStdDevMax: Double = 0
    public var accelExactRepeatCount: Int = 0
    public var brightnessHistory: [CGFloat] = []
    public var orientationHistory: [UIDeviceOrientation] = []
}

/// Captures non-invasive UITouch + CoreMotion telemetry (skipping secure text inputs)
/// for VM-10 and AUTO-03 / AUTO-06 / AUTO-07 / AUTO-08 / AUTO-09 / AUTO-10 / AUTO-11.
@MainActor
public final class InteractionMonitor {
    public static let shared = InteractionMonitor()

    private let motionManager = CMMotionManager()
    private var generation = 0
    private var activeTouches: [ObjectIdentifier: (start: TimeInterval, points: [CGPoint])] = [:]
    private var completedTouches = 0
    private var tapCoords: [CGPoint] = []
    private var tapRadii: [Double] = []
    private var tapTimes: [TimeInterval] = []
    private var swipeResiduals: [Double] = []
    private var motionRing: [MotionSample] = []
    private var fusedRing: [MotionSample] = []
    private var couplingRatios: [Double] = []

    private var touchCount = 0
    private var zeroRadiusCount = 0
    private var zeroDurationCount = 0
    private var indirectPointerCount = 0
    private var multiTouchZeroSyncCount = 0
    private var skippedBeganCount = 0
    private var screenshotCount = 0
    private var pasteCount = 0
    private var keyboardShowCount = 0
    private var backgroundInteractionCount = 0
    private var lastTouchBeganTime: TimeInterval = 0
    private var lastAppearanceTime: TimeInterval = 0
    private var minResponseMs: Double = 99999
    private var brightnessHistory: [CGFloat] = []
    private var orientationHistory: [UIDeviceOrientation] = []
    private var isRunning = false
    private var lastTick: TimeInterval = 0
    private var tickTask: Task<Void, Never>?

    private init() {
        for name in [UIApplication.userDidTakeScreenshotNotification, UIResponder.keyboardWillShowNotification,
                     UIPasteboard.changedNotification] {
            _ = NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated {
                    guard let self, self.isRunning else { return }
                    switch name {
                    case UIApplication.userDidTakeScreenshotNotification: self.screenshotCount += 1
                    case UIResponder.keyboardWillShowNotification: self.keyboardShowCount += 1
                    default: self.pasteCount += 1
                    }
                }
            }
        }
    }

    public func start() {
        guard !isRunning else { return }
        isRunning = true
        let token = generation
        UIDevice.current.beginGeneratingDeviceOrientationNotifications()
        if motionManager.isAccelerometerAvailable {
            motionManager.accelerometerUpdateInterval = 0.02
            motionManager.startAccelerometerUpdates(to: .main) { [weak self] data, _ in
                guard let d = data else { return }
                let sample = MotionSample(timestamp: d.timestamp, ax: d.acceleration.x,
                                          ay: d.acceleration.y, az: d.acceleration.z)
                MainActor.assumeIsolated {
                    guard let self, self.isRunning, self.generation == token else { return }
                    self.motionRing.append(sample)
                    if self.motionRing.count > 160 { self.motionRing.removeFirst() }
                }
            }
        }
        if motionManager.isDeviceMotionAvailable {
            motionManager.deviceMotionUpdateInterval = 0.05
            motionManager.startDeviceMotionUpdates(to: .main) { [weak self] data, _ in
                guard let data else { return }
                let g = data.gravity, u = data.userAcceleration
                let reading = MotionSample(timestamp: data.timestamp, ax: g.x + u.x, ay: g.y + u.y, az: g.z + u.z)
                MainActor.assumeIsolated {
                    guard let self, self.isRunning, self.generation == token else { return }
                    self.fusedRing.append(reading)
                    if self.fusedRing.count > 64 { self.fusedRing.removeFirst() }
                }
            }
        }
        tickTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 5_000_000_000)
                guard !Task.isCancelled, let self, self.isRunning, self.generation == token else { return }
                self.recordEnvironmentTick()
            }
        }
    }

    public func stop() {
        guard isRunning else { return }
        generation += 1
        isRunning = false
        tickTask?.cancel()
        tickTask = nil
        motionManager.stopAccelerometerUpdates()
        motionManager.stopDeviceMotionUpdates()
        fusedRing.removeAll()
        UIDevice.current.endGeneratingDeviceOrientationNotifications()
        activeTouches.removeAll()
        motionRing.removeAll()
        lastTouchBeganTime = 0
        lastAppearanceTime = 0
        lastTick = 0
    }

    public func markScreenAppeared() {
        lastAppearanceTime = ProcessInfo.processInfo.systemUptime
        recordEnvironmentTick()
    }

    private func recordEnvironmentTick() {
        let now = ProcessInfo.processInfo.systemUptime
        guard isRunning, now - lastTick >= 4.9, UIDevice.current.orientation != .unknown else { return }
        lastTick = now
        brightnessHistory.append(UIScreen.main.brightness)
        orientationHistory.append(UIDevice.current.orientation)
        if brightnessHistory.count > 32 { brightnessHistory.removeFirst(); orientationHistory.removeFirst() }
    }

    public func reset() {
        let resume = isRunning
        stop()
        activeTouches.removeAll()
        completedTouches = 0
        brightnessHistory.removeAll()
        orientationHistory.removeAll()
        screenshotCount = 0
        pasteCount = 0
        keyboardShowCount = 0
        backgroundInteractionCount = 0
        tapCoords.removeAll()
        tapRadii.removeAll()
        tapTimes.removeAll()
        swipeResiduals.removeAll()
        couplingRatios.removeAll()
        touchCount = 0
        zeroRadiusCount = 0
        zeroDurationCount = 0
        indirectPointerCount = 0
        multiTouchZeroSyncCount = 0
        skippedBeganCount = 0
        minResponseMs = 99999
        if resume { start() }
    }

    public func ingest(event: UIEvent, in window: UIWindow) {
        guard isRunning, event.type == .touches, let touches = event.allTouches,
              UIApplication.shared.applicationState == .active else { return }
        for t in touches {
            var view = t.view
            while let node = view, !(node is UITextField || node is UITextView) { view = node.superview }
            let oid = ObjectIdentifier(t)
            guard view == nil, t.window === window else {
                activeTouches.removeValue(forKey: oid)
                continue
            }
            if t.type != .direct {
                if t.phase == .began && (t.type == .indirectPointer || t.type == .indirect) { indirectPointerCount += 1 }
                continue
            }
            let loc = t.location(in: window)
            switch t.phase {
            case .began:
                touchCount += 1
                if t.majorRadius <= 0.01 { zeroRadiusCount += 1 }
                if abs(t.timestamp - lastTouchBeganTime) < 0.000001 && lastTouchBeganTime > 0 && touches.count > 1 {
                    multiTouchZeroSyncCount += 1
                }
                lastTouchBeganTime = t.timestamp
                if lastAppearanceTime > 0 {
                    let resp = (t.timestamp - lastAppearanceTime) * 1000.0
                    if resp > 0 && resp < 10_000 { minResponseMs = min(minResponseMs, resp) }
                }
                tapRadii.append(Double(t.majorRadius))
                if tapRadii.count > 64 { tapRadii.removeFirst() }
                tapCoords.append(loc)
                if tapCoords.count > 64 { tapCoords.removeFirst() }
                tapTimes.append(t.timestamp)
                if tapTimes.count > 64 { tapTimes.removeFirst() }
                activeTouches[oid] = (start: t.timestamp, points: [loc])
                scheduleCouplingSample(atUptime: t.timestamp)

            case .moved:
                if var entry = activeTouches[oid] {
                    if entry.points.count < 120 { entry.points.append(loc) }
                    activeTouches[oid] = entry
                }

            case .cancelled:
                activeTouches.removeValue(forKey: oid)
            case .ended:
                if let entry = activeTouches.removeValue(forKey: oid) {
                    let dur = t.timestamp - entry.start
                    if dur <= 0.0005 { zeroDurationCount += 1 }
                    completedTouches += 1
                    if entry.points.count >= 5, let first = entry.points.first, let last = entry.points.last,
                       hypot(last.x - first.x, last.y - first.y) >= 20 {
                        let residual = Self.lineResidual(points: entry.points)
                        swipeResiduals.append(residual)
                        if swipeResiduals.count > 32 { swipeResiduals.removeFirst() }
                    }
                } else {
                    skippedBeganCount += 1
                }
            default:
                break
            }
        }
    }

    private func scheduleCouplingSample(atUptime t0: TimeInterval) {
        let token = generation
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.11) { [weak self] in
            guard let self = self, self.isRunning, self.generation == token else { return }
            let before = self.motionRing.filter { $0.timestamp >= t0 - 0.10 && $0.timestamp <= t0 - 0.01 }
            let after = self.motionRing.filter { $0.timestamp >= t0 && $0.timestamp <= t0 + 0.08 }
            guard before.count >= 2 && after.count >= 2 else { return }
            let bStd = Self.stdDev(before.map { sqrt($0.ax * $0.ax + $0.ay * $0.ay + $0.az * $0.az) })
            let aStd = Self.stdDev(after.map { sqrt($0.ax * $0.ax + $0.ay * $0.ay + $0.az * $0.az) })
            let ratio = bStd > 1e-6 ? (aStd / bStd) : (aStd > 1e-4 ? 3.0 : 1.0)
            self.couplingRatios.append(ratio)
            if self.couplingRatios.count > 48 { self.couplingRatios.removeFirst() }
        }
    }

    public func snapshot() -> InteractionStatsSnapshot {

        var s = InteractionStatsSnapshot()
        s.touchCount = touchCount
        s.completedTouches = completedTouches
        s.swipeSamples = swipeResiduals.count
        s.zeroRadiusCount = zeroRadiusCount
        s.radiusStdDev = Self.stdDev(tapRadii)
        s.zeroDurationCount = zeroDurationCount
        s.indirectPointerCount = indirectPointerCount
        s.multiTouchZeroSyncCount = multiTouchZeroSyncCount
        s.skippedBeganCount = skippedBeganCount
        s.screenshotCount = screenshotCount
        s.pasteboardChanges = pasteCount
        s.keyboardShowCount = keyboardShowCount
        s.backgroundInteractionCount = backgroundInteractionCount
        s.minResponseMs = minResponseMs
        s.brightnessHistory = brightnessHistory
        s.orientationHistory = orientationHistory

        if tapCoords.count >= 5 {
            let sx = Self.stdDev(tapCoords.map { Double($0.x) })
            let sy = Self.stdDev(tapCoords.map { Double($0.y) })
            s.coordStdDevMean = (sx + sy) / 2.0
        }
        if tapTimes.count >= 5 {
            var diffs: [Double] = []
            for i in 1..<tapTimes.count {
                let d = tapTimes[i] - tapTimes[i - 1]
                if d > 0 && d < 10 { diffs.append(d) }
            }
            s.intervalSamples = diffs.count
            if diffs.count >= 4 {
                let mean = diffs.reduce(0, +) / Double(diffs.count)
                let sd = Self.stdDev(diffs)
                s.intervalCV = mean > 0 ? sd / mean : 0
            }
        }
        if !swipeResiduals.isEmpty {
            let straight = swipeResiduals.filter { $0 < 0.35 }.count
            s.straightSwipeRatio = Double(straight) / Double(swipeResiduals.count)
        }
        if !couplingRatios.isEmpty {
            s.couplingSamples = couplingRatios.count
            s.couplingRatio = couplingRatios.reduce(0, +) / Double(couplingRatios.count)
        }

        // Compare raw acceleration with the nearest fused gravity + user acceleration.
        // Both APIs use monotonic sensor time. Keep only bounded foreground samples.
        var skews: [Double] = [], residuals: [Double] = []
        for series in [motionRing, fusedRing] {
            s.invalidMotionCount += zip(series, series.dropFirst()).filter { $0.timestamp >= $1.timestamp }.count
        }
        for f in fusedRing {
            guard let a = motionRing.min(by: { abs($0.timestamp - f.timestamp) < abs($1.timestamp - f.timestamp) }) else { continue }
            let skew = abs(a.timestamp - f.timestamp)
            let distance = hypot(hypot(a.ax - f.ax, a.ay - f.ay), a.az - f.az)
            guard skew.isFinite && distance.isFinite else { s.invalidMotionCount += 1; continue }
            guard skew <= 0.05 else { continue }
            skews.append(skew * 1000)
            residuals.append(distance)
        }
        s.pairedMotionCount = skews.count
        if !skews.isEmpty {
            s.pairedMotionSkewMs = skews.sorted()[skews.count / 2]
            s.accelerationResidual = residuals.sorted()[residuals.count / 2]
        }
        s.motionSamples = motionRing.count
        if let last = motionRing.last, ProcessInfo.processInfo.systemUptime - last.timestamp <= 1 {
            let mags = motionRing.map { sqrt($0.ax * $0.ax + $0.ay * $0.ay + $0.az * $0.az) }
            s.accelMagnitudeMean = mags.reduce(0, +) / Double(mags.count)
            s.accelStdDevMax = max(
                Self.stdDev(motionRing.map { $0.ax }),
                max(Self.stdDev(motionRing.map { $0.ay }), Self.stdDev(motionRing.map { $0.az }))
            )
            var repeats = 0
            for i in 1..<motionRing.count {
                let a = motionRing[i - 1], b = motionRing[i]
                if a.ax == b.ax && a.ay == b.ay && a.az == b.az { repeats += 1 }
            }
            s.accelExactRepeatCount = repeats
        } else { s.motionSamples = 0 }
        return s
    }

    private static func stdDev(_ arr: [Double]) -> Double {
        guard arr.count >= 2 else { return 0 }
        let mean = arr.reduce(0, +) / Double(arr.count)
        let variance = arr.reduce(0) { $0 + ($1 - mean) * ($1 - mean) } / Double(arr.count)
        return sqrt(variance)
    }

    private static func lineResidual(points: [CGPoint]) -> Double {
        guard let p0 = points.first, let p1 = points.last, points.count >= 3 else { return 0 }
        let dx = Double(p1.x - p0.x), dy = Double(p1.y - p0.y)
        let denom = sqrt(dx * dx + dy * dy)
        guard denom > 1.0 else { return 0 }
        var sum = 0.0
        for p in points {
            let num = abs(dy * Double(p.x - p0.x) - dx * Double(p.y - p0.y))
            sum += num / denom
        }
        return sum / Double(points.count)
    }
}
