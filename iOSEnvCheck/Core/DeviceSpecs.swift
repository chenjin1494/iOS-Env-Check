import Foundation
import CryptoKit

struct HardwareSKU: Codable, Sendable {
    let storageGB: [Int]
    let ram, cores, performance, efficiency, gpu: Int

    // hw.memsize excludes memory reserved by the system. Do not round 3 GB into 4 GB.
    func acceptsRAM(_ visible: Double) -> Bool {
        visible.isFinite && visible >= Double(ram) * 0.82 && visible <= Double(ram) * 1.04
    }
}

struct HardwareSample: Decodable, Sendable {
    let model, url: String
    let l1iKiB, l1dKiB, l2KiB, visibleCores: Int
    let visibleGiB: Double
}

public struct DeviceSpec: Decodable, Sendable {
    let machine, marketingName, soc, appleKB, minimumOS, factoryBuild: String
    let modelNumbers, backLenses, isa: [String]
    let boardPlatforms: [String: String]
    let configurations: [HardwareSKU]
    let displays: [[Int]]
    let maxFPS: Int
    let gpuFamily: Int?
    let hasBiometry, port: String
    let supportsP3, supportsNFC, supportsHaptics, cellular, ramOfficial: Bool
    let lidar, frontDepth, barometer, magnetometer, av1, hevc: Bool
    let sample: HardwareSample

    var boardModels: [String] { boardPlatforms.keys.sorted() }
    var nominalRAMGB: [Double] { configurations.map { Double($0.ram) } }
    var cpuCores: Int { configurations.first?.cores ?? 0 }
    var pCores: Int { configurations.first?.performance ?? -1 }
    var eCores: Int { configurations.first?.efficiency ?? -1 }
    var storageTiers: [Int] { configurations.flatMap(\.storageGB).sorted() }
    var isPhone: Bool { machine.hasPrefix("iPhone") }
    var isFusion: Bool { soc == "A10" || soc == "A10X" }
    var displayNames: [String] { displays.map { $0.map(String.init).joined(separator: "×") } }
    var appleURL: String { "https://support.apple.com/zh-cn/\(appleKB)" }

    func matches(ramGiB: Double, cores: Int, performance: Int, efficiency: Int, storageGB: Int? = nil) -> Bool {
        configurations.contains { sku in
            guard storageGB.map(sku.storageGB.contains) ?? true, sku.acceptsRAM(ramGiB) else { return false }
            // A10 Fusion exposes a single cluster at a time. Older chips have no P/E distinction.
            if isFusion { return cores == sku.cores || cores == sku.performance }
            guard cores == sku.cores else { return false }
            if sku.efficiency == 0 { return true }
            return (performance == -1 || performance == sku.performance) &&
                   (efficiency == -1 || efficiency == sku.efficiency)
        }
    }

    func platformMatches(board: String, platform: String) -> Bool? {
        let input = platform.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard let value = boardPlatforms[board.uppercased()], !input.isEmpty,
              input.first == "t" || input.first == "s", input.dropFirst().count == 4,
              input.dropFirst().allSatisfy(\.isNumber) else { return nil }
        return input == value.lowercased()
    }

    func panel(width: Int, height: Int) -> Bool {
        displays.contains([min(width, height), max(width, height)])
    }

    // A secondary readout can be an exact match, inconclusive, or genuinely contradictory.
    func scaleMatches(width: Int, height: Int, boundsWidth: Double, boundsHeight: Double, nativeScale: Double) -> Bool? {
        guard width > 0, height > 0, boundsWidth > 0, boundsHeight > 0, nativeScale.isFinite,
              boundsWidth.isFinite, boundsHeight.isFinite, nativeScale > 0 else { return nil }
        let a = min(boundsWidth, boundsHeight) * nativeScale
        let b = max(boundsWidth, boundsHeight) * nativeScale
        let delta = max(abs(a - Double(min(width, height))), abs(b - Double(max(width, height))))
        if delta <= max(3, nativeScale * 2) { return true }
        // Zoom modes can resample and crop. A difference alone is not evidence of identity change.
        return delta > Double(max(width, height)) * 0.15 ? false : nil
    }
}

struct OSVersion: Equatable, Comparable, Sendable {
    let major, minor, patch: Int
    init?(_ input: String) {
        let pieces = input.split(separator: ".", omittingEmptySubsequences: false)
        guard (2...3).contains(pieces.count),
              pieces.allSatisfy({ (1...3).contains($0.count) && $0.allSatisfy({ $0.isASCII && $0.isNumber }) }),
              let a = Int(pieces[0]), let b = Int(pieces[1]) else { return nil }
        major = a
        minor = b
        patch = pieces.count > 2 ? Int(pieces[2]) ?? 0 : 0
    }
    static func < (a: Self, b: Self) -> Bool { (a.major, a.minor, a.patch) < (b.major, b.minor, b.patch) }
}

struct FirmwareIndex: Decodable, Sendable {
    struct Release: Decodable, Sendable {
        let build, version, channel, date, source: String
        let expires: String?
        let group: Int
    }
    let schema: Int
    let revision: String
    let groups: [Set<String>]
    let releases: [Release]
    func supports(_ entry: Release, _ machine: String) -> Bool {
        groups.indices.contains(entry.group) && groups[entry.group].contains(machine)
    }
    func latestPublic(machine: String, today: String) -> Release? {
        guard today >= revision.replacingOccurrences(of: ".", with: "-") else { return nil }
        return releases.filter { entry in
            entry.source == "applePublic" && entry.channel == "release" && entry.date <= today &&
            (entry.expires.map { $0 > today } ?? false) && supports(entry, machine)
        }.max { lhs, rhs in
            guard let a = OSVersion(lhs.version), let b = OSVersion(rhs.version) else { return lhs.date < rhs.date }
            return a < b
        }
    }
}

public enum DeviceSpecs {
    private struct Catalogue: Decodable {
        let schema: Int
        let revision: String
        let devices: [DeviceSpec]
    }

    static func verified(_ data: Data, name: String) -> Bool {
        guard let expected = CatalogPins.digests[name] else { return false }
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() == expected
    }

    static func resource(_ name: String) -> Data? {
        #if os(macOS)
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Resources").appendingPathComponent(name)
        #else
        guard let url = Bundle.main.url(forResource: name, withExtension: nil) else { return nil }
        #endif
        guard let data = try? Data(contentsOf: url), data.count <= 4_194_304, verified(data, name: name) else { return nil }
        return data
    }

    public static let table: [String: DeviceSpec] = {
        guard let data = resource("DeviceCatalog.json"),
              let catalog = try? JSONDecoder().decode(Catalogue.self, from: data),
              catalog.schema == 1, catalog.revision == CatalogPins.revision,
              catalog.devices.count == CatalogPins.modelCount else { return [:] }
        var result: [String: DeviceSpec] = [:]
        for spec in catalog.devices {
            guard result[spec.machine] == nil, !spec.boardPlatforms.isEmpty, !spec.configurations.isEmpty,
                  spec.displays.allSatisfy({ $0.count == 2 && $0.allSatisfy { $0 > 0 } }) else { return [:] }
            result[spec.machine] = spec
        }
        return result
    }()

    static let firmware: FirmwareIndex? = {
        guard let data = resource("FirmwareCatalog.json"),
              let index = try? JSONDecoder().decode(FirmwareIndex.self, from: data),
              index.schema == 1, index.revision == CatalogPins.revision,
              Set(index.releases.map(\.build)).count == CatalogPins.buildCount,
              index.releases.allSatisfy({ index.groups.indices.contains($0.group) }) else { return nil }
        return index
    }()

    public static func expectedDarwinMajor(forOSMajor version: Int) -> ClosedRange<Int>? {
        switch version {
        case 15...18: return (version + 6)...(version + 6)
        case 26...27: return (version - 1)...(version - 1)
        default: return nil
        }
    }

    static let validStorageTiersGB = [16, 32, 64, 128, 256, 512, 1024, 2048]
    static func storageTier(decimalGB: Double) -> Int? {
        // An APFS volume reports usable capacity, not flash package size. Reject ambiguous readings.
        guard decimalGB.isFinite, decimalGB > 0 else { return nil }
        let candidates = validStorageTiersGB.filter {
            let nominal = Double($0)
            return (0.78...1.09).contains(decimalGB / nominal)
        }
        return candidates.count == 1 ? candidates.first : nil
    }
}
