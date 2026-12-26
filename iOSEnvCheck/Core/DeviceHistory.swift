import Foundation
import CryptoKit
import Security

// Local only. Never include this structure in SharedPayload, analytics or network probes.
struct DeviceReading: Codable, Sendable, Equatable {
    let machine, board, os, build, screen: String
    let cpu, performance, efficiency, memoryMiB: Int
    let storage, family, gpuLimit: Int?
    let cameras: [String]?
    let biometry: String?
    let time: Date
    let uptime: TimeInterval

    init(_ h: HardwareSnapshot, time: Date = Date(), uptime: TimeInterval = ProcessInfo.processInfo.systemUptime) {
        machine = h.hwMachine
        board = h.hwModel.uppercased()
        os = h.osVersion
        build = h.buildVersion
        cpu = h.ncpu
        performance = h.pCores
        efficiency = h.eCores
        memoryMiB = Int(h.memBytes / 1_048_576)
        storage = h.storageGB
        family = h.maxGPUFamily
        gpuLimit = h.gpuMemoryLimit
        cameras = h.cameraLenses?.sorted()
        biometry = h.biometry
        // A folding device can legitimately report either factory panel.
        if let spec = DeviceSpecs.table[machine], spec.displays.count > 1,
           spec.displayNames.contains(h.screenNativeBounds.replacingOccurrences(of: "x", with: "×")) {
            screen = "factoryPanels"
        } else { screen = h.screenNativeBounds }
        self.time = time
        self.uptime = uptime
    }

    var coreAvailable: Bool {
        !machine.isEmpty && !board.isEmpty && !build.isEmpty && OSVersion(os) != nil &&
            cpu > 0 && memoryMiB > 0 && !screen.isEmpty && uptime.isFinite && uptime >= 0
    }

    var suitable: Bool {
        guard coreAvailable, let spec = DeviceSpecs.table[machine], spec.boardModels.contains(board),
              let storage, family != nil, gpuLimit != nil else { return false }
        return spec.matches(ramGiB: Double(memoryMiB) / 1024, cores: cpu, performance: performance,
                            efficiency: efficiency, storageGB: storage)
    }

    func sameClockSequence(as old: Self) -> Bool {
        let elapsed = time.timeIntervalSince(old.time)
        guard elapsed >= -120 else { return false }
        // Uptime can reset on reboot. Longer wall intervals also include device sleep.
        return uptime < old.uptime || uptime - old.uptime <= elapsed + 120
    }

    enum Field: String, CaseIterable {
        case identity = "型号与主板", cpu = "CPU", memory = "内存", storage = "容量", gpu = "GPU"
        case cameras = "摄像头", screen = "屏幕", biometry = "生物识别"
    }

    func compare(_ field: Field, with other: DeviceReading) -> Bool? {
        switch field {
        case .identity:
            guard !machine.isEmpty, !board.isEmpty else { return nil }
            return machine == other.machine && board == other.board
        case .cpu:
            guard cpu > 0, other.cpu > 0 else { return nil }
            if cpu != other.cpu { return false }
            if performance >= 0 && other.performance >= 0 && performance != other.performance { return false }
            if efficiency >= 0 && other.efficiency >= 0 && efficiency != other.efficiency { return false }
            return true
        case .memory:
            guard memoryMiB > 0, other.memoryMiB > 0 else { return nil }
            // The OS can reserve different memory across releases.
            return abs(memoryMiB - other.memoryMiB) <= max(192, other.memoryMiB / 12)
        case .storage:
            guard let storage, let previous = other.storage else { return nil }
            return storage == previous
        case .gpu:
            guard let family, let old = other.family, let gpuLimit, let limit = other.gpuLimit else { return nil }
            return family == old && gpuLimit == limit
        case .cameras:
            guard let cameras, let previous = other.cameras else { return nil }
            return cameras == previous
        case .screen:
            guard !screen.isEmpty && !other.screen.isEmpty else { return nil }
            return screen == other.screen
        case .biometry:
            guard let biometry, let previous = other.biometry else { return nil }
            return biometry == previous
        }
    }

    func changes(from old: Self) -> [String] {
        Field.allCases.filter { compare($0, with: old) == false }.map(\.rawValue)
    }
}

struct DeviceHistory: Codable, Sendable, Equatable {
    static let schema = 1
    let version: Int
    let revision: String
    let reference: DeviceReading
    private(set) var last: DeviceReading
    private(set) var scans: Int
    private(set) var consecutive: Int

    init(_ confirmed: DeviceReading) {
        version = Self.schema
        revision = CatalogPins.revision
        reference = confirmed
        last = confirmed
        scans = 1
        consecutive = 1
    }

    func appending(_ reading: DeviceReading) -> Self? {
        guard reading.coreAvailable, reading.sameClockSequence(as: last),
              reading.machine == reference.machine, reading.board == reference.board,
              reading.time > last.time, reading.storage != nil, reading.family != nil, scans < Int.max else { return nil }
        var next = self
        next.scans += 1
        next.consecutive = reading.changes(from: reference).isEmpty ? consecutive + 1 : 0
        next.last = reading
        return next
    }
}

enum HistoryState: Sendable {
    case empty, loaded(DeviceHistory), inaccessible, damaged, incompatible
    var history: DeviceHistory? { if case .loaded(let value) = self { return value }; return nil }
    var mayEnroll: Bool { if case .empty = self { return true }; return false }
    var mayReset: Bool {
        switch self {
        case .loaded, .damaged, .incompatible: return true
        default: return false
        }
    }

    func require() throws -> DeviceHistory {
        switch self {
        case .loaded(let h): return h
        case .empty: throw ProbeError("尚未在硬件页确认本机基线", .notRun)
        case .inaccessible: throw ProbeError("请解锁设备并检查钥匙串权限", .unavailable)
        case .damaged: throw ProbeError("记录未通过完整性验证，保留原件", .unavailable)
        case .incompatible: throw ProbeError("记录版本与当前版本不兼容，请手动复核", .unavailable)
        }
    }
}

enum HistoryVault {
    private struct Envelope: Codable { let payload, mac: Data }
    private static var folder: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("HardwareBaseline", isDirectory: true)
    }
    private static var file: URL { folder.appendingPathComponent("confirmed.json") }
    private static var query: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "iOSEnvCheck.history",
         kSecAttrAccount as String: "local-integrity-v1", kSecAttrSynchronizable as String: false]
    }

    static func seal(_ history: DeviceHistory, key: SymmetricKey) throws -> Data {
        let payload = try JSONEncoder().encode(history)
        let mac = Data(HMAC<SHA256>.authenticationCode(for: payload, using: key))
        return try JSONEncoder().encode(Envelope(payload: payload, mac: mac))
    }

    static func open(_ data: Data, key: SymmetricKey) -> HistoryState {
        guard data.count <= 32_768, let envelope = try? JSONDecoder().decode(Envelope.self, from: data),
              HMAC<SHA256>.isValidAuthenticationCode(envelope.mac, authenticating: envelope.payload, using: key) else {
            return .damaged
        }
        guard let h = try? JSONDecoder().decode(DeviceHistory.self, from: envelope.payload),
              h.version == DeviceHistory.schema else { return .incompatible }
        guard h.reference.coreAvailable, h.last.coreAvailable, h.scans >= 1, (0...h.scans).contains(h.consecutive),
              h.last.time >= h.reference.time, h.last.machine == h.reference.machine,
              h.last.board == h.reference.board else { return .damaged }
        return .loaded(h)
    }

    private static func key(create: Bool) throws -> SymmetricKey {
        var search = query
        search[kSecReturnData as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(search as CFDictionary, &result)
        if status == errSecSuccess, let data = result as? Data, data.count == 32 { return SymmetricKey(data: data) }
        if status == errSecItemNotFound && !create { throw ProbeError("基线密钥缺失", .insufficientData) }
        guard status == errSecItemNotFound, create else { throw ProbeError("本机密钥不可用", .unavailable) }
        let value = SymmetricKey(size: .bits256)
        var insert = query
        insert[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        insert[kSecValueData as String] = value.withUnsafeBytes { Data($0) }
        guard SecItemAdd(insert as CFDictionary, nil) == errSecSuccess else { throw ProbeError("无法保存本机密钥", .unavailable) }
        return value
    }

    static func load(protectedData: Bool) -> HistoryState {
        guard protectedData else { return .inaccessible }
        guard FileManager.default.fileExists(atPath: file.path) else { return .empty }
        guard let data = try? Data(contentsOf: file, options: .mappedIfSafe) else { return .inaccessible }
        do { return open(data, key: try key(create: false)) }
        catch let error as ProbeError where error.status == .insufficientData { return .damaged }
        catch { return .inaccessible }
    }

    static func save(_ history: DeviceHistory, replacing previous: DeviceHistory?) throws {
        let state = load(protectedData: true)
        guard (previous == nil ? state.mayEnroll : state.history == previous),
              history.reference.suitable else { throw ProbeError("基线已变化或证据不足，未覆盖原记录") }
        let key = try key(create: previous == nil)
        var directory = folder
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try directory.setResourceValues(values)
        let data = try seal(history, key: key)
        guard open(data, key: key).history != nil else { throw ProbeError("无法验证待写入的记录") }
        try data.write(to: file, options: [.atomic, .completeFileProtection])
        guard load(protectedData: true).history == open(data, key: key).history else { throw ProbeError("记录回读失败") }
    }

    static func reset() throws {
        if FileManager.default.fileExists(atPath: file.path) { try FileManager.default.removeItem(at: file) }
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw ProbeError("密钥清理失败") }
    }
}
