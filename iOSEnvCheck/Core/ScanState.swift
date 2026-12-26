import Foundation

// A busy scanner keeps one pending request. Superseded work is never published.
struct ScanQueue {
    private(set) var running: UUID?
    private(set) var pending: UUID?

    mutating func request(_ id: UUID = UUID()) -> Bool {
        guard running == nil else { pending = id; return false }
        running = id
        return true
    }

    mutating func finish(_ id: UUID) -> Bool {
        guard id == running else { return false }
        running = pending
        pending = nil
        return running == nil
    }

    mutating func clear() { running = nil; pending = nil }
}

struct ActiveSample: Sendable {
    let status: CheckStatus
    let summary: String
    let timestamp: Date
    let data: Data?

    init(_ status: CheckStatus, _ summary: String, timestamp: Date = Date(), data: Data? = nil) {
        self.status = status
        self.summary = summary
        self.timestamp = timestamp
        self.data = data
    }

    static func isFresh(_ date: Date, now: Date = Date()) -> Bool {
        (0...60).contains(now.timeIntervalSince(date))
    }

    var current: Self? { Self.isFresh(timestamp) ? self : nil }
}

extension LiveResult {
    func matches(_ config: ScanConfig, now: Date = Date()) -> Bool {
        ActiveSample.isFresh(timestamp, now: now) && config.certificatePin == pin &&
            (try? config.httpsTarget()) == target
    }
}

struct LocationWindow {
    var start: Date
    var latest: Date?

    mutating func accept(_ date: Date, accuracy: Double, now: Date = Date()) -> Bool {
        guard date >= start, date <= now, accuracy.isFinite, accuracy >= 0,
              latest.map({ date > $0 }) ?? true else { return false }
        latest = date
        return true
    }
}
