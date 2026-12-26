import Foundation

public struct DeviceSpec: Sendable {
    public let machine: String
    public let marketingName: String
    public let boardModels: [String]
    public let nominalRAMGB: [Double]
    public let cpuCores: Int
    public let pCores: Int
    public let eCores: Int
    public let cacheLineBytes: UInt64
    public let nativeWidths: [Int]    // includes standard & Display Zoom
    public let nativeHeights: [Int]
    public let maxFPS: Int
    public let supportsP3: Bool
    public let hasBiometry: String    // "faceID" / "touchID" / "none"
    public let supportsHaptics: Bool
    public let supportsNFC: Bool
    public let isPhone: Bool
    public let minReleaseYear: Int

    // Apple M4 iPad Pro 11/13 specifications, https://support.apple.com/119892 and /119891.
    // Store the options as tuples so that 8 GB and a 10-core CPU cannot cross-match.
    var configurations: [(ram: Double, cores: Int, performance: Int, efficiency: Int)] {
        if ["iPad16,3", "iPad16,4", "iPad16,5", "iPad16,6"].contains(machine) {
            return [(8, 9, 3, 6), (16, 10, 4, 6)]
        }
        return nominalRAMGB.map { ($0, cpuCores, pCores, eCores) }
    }

    // Negative performance/efficiency counts indicate unavailable optional sysctls.
    func matches(ramGiB: Double, cores: Int, performance: Int, efficiency: Int) -> Bool {
        configurations.contains { sku in
            abs(ramGiB - sku.ram) <= 1.2 && cores == sku.cores &&
                (performance < 0 || performance == sku.performance) &&
                (efficiency < 0 || efficiency == sku.efficiency)
        }
    }
}

public enum DeviceSpecs {
    /// Unlisted models have no comparison baseline.
    public static let table: [String: DeviceSpec] = [
        // iPhone 13 family
        "iPhone14,5": .init(machine: "iPhone14,5", marketingName: "iPhone 13", boardModels: ["D17AP"], nominalRAMGB: [4], cpuCores: 6, pCores: 2, eCores: 4, cacheLineBytes: 128, nativeWidths: [1170, 960], nativeHeights: [2532, 2079], maxFPS: 60, supportsP3: true, hasBiometry: "faceID", supportsHaptics: true, supportsNFC: true, isPhone: true, minReleaseYear: 2021),
        "iPhone14,2": .init(machine: "iPhone14,2", marketingName: "iPhone 13 Pro", boardModels: ["D63AP"], nominalRAMGB: [6], cpuCores: 6, pCores: 2, eCores: 4, cacheLineBytes: 128, nativeWidths: [1170, 960], nativeHeights: [2532, 2079], maxFPS: 120, supportsP3: true, hasBiometry: "faceID", supportsHaptics: true, supportsNFC: true, isPhone: true, minReleaseYear: 2021),
        "iPhone14,3": .init(machine: "iPhone14,3", marketingName: "iPhone 13 Pro Max", boardModels: ["D64AP"], nominalRAMGB: [6], cpuCores: 6, pCores: 2, eCores: 4, cacheLineBytes: 128, nativeWidths: [1284, 1125], nativeHeights: [2778, 2436], maxFPS: 120, supportsP3: true, hasBiometry: "faceID", supportsHaptics: true, supportsNFC: true, isPhone: true, minReleaseYear: 2021),
        // iPhone 14 family
        "iPhone14,7": .init(machine: "iPhone14,7", marketingName: "iPhone 14", boardModels: ["D27AP"], nominalRAMGB: [6], cpuCores: 6, pCores: 2, eCores: 4, cacheLineBytes: 128, nativeWidths: [1170, 960], nativeHeights: [2532, 2079], maxFPS: 60, supportsP3: true, hasBiometry: "faceID", supportsHaptics: true, supportsNFC: true, isPhone: true, minReleaseYear: 2022),
        "iPhone15,2": .init(machine: "iPhone15,2", marketingName: "iPhone 14 Pro", boardModels: ["D73AP"], nominalRAMGB: [6], cpuCores: 6, pCores: 2, eCores: 4, cacheLineBytes: 128, nativeWidths: [1179, 960], nativeHeights: [2556, 2079], maxFPS: 120, supportsP3: true, hasBiometry: "faceID", supportsHaptics: true, supportsNFC: true, isPhone: true, minReleaseYear: 2022),
        "iPhone15,3": .init(machine: "iPhone15,3", marketingName: "iPhone 14 Pro Max", boardModels: ["D74AP"], nominalRAMGB: [6], cpuCores: 6, pCores: 2, eCores: 4, cacheLineBytes: 128, nativeWidths: [1290, 1125], nativeHeights: [2796, 2436], maxFPS: 120, supportsP3: true, hasBiometry: "faceID", supportsHaptics: true, supportsNFC: true, isPhone: true, minReleaseYear: 2022),
        // iPhone 15 family
        "iPhone15,4": .init(machine: "iPhone15,4", marketingName: "iPhone 15", boardModels: ["D37AP"], nominalRAMGB: [6], cpuCores: 6, pCores: 2, eCores: 4, cacheLineBytes: 128, nativeWidths: [1179, 960], nativeHeights: [2556, 2079], maxFPS: 60, supportsP3: true, hasBiometry: "faceID", supportsHaptics: true, supportsNFC: true, isPhone: true, minReleaseYear: 2023),
        "iPhone15,5": .init(machine: "iPhone15,5", marketingName: "iPhone 15 Plus", boardModels: ["D38AP"], nominalRAMGB: [6], cpuCores: 6, pCores: 2, eCores: 4, cacheLineBytes: 128, nativeWidths: [1290, 1125], nativeHeights: [2796, 2436], maxFPS: 60, supportsP3: true, hasBiometry: "faceID", supportsHaptics: true, supportsNFC: true, isPhone: true, minReleaseYear: 2023),
        "iPhone16,1": .init(machine: "iPhone16,1", marketingName: "iPhone 15 Pro", boardModels: ["D83AP"], nominalRAMGB: [8], cpuCores: 6, pCores: 2, eCores: 4, cacheLineBytes: 128, nativeWidths: [1179, 960], nativeHeights: [2556, 2079], maxFPS: 120, supportsP3: true, hasBiometry: "faceID", supportsHaptics: true, supportsNFC: true, isPhone: true, minReleaseYear: 2023),
        "iPhone16,2": .init(machine: "iPhone16,2", marketingName: "iPhone 15 Pro Max", boardModels: ["D84AP"], nominalRAMGB: [8], cpuCores: 6, pCores: 2, eCores: 4, cacheLineBytes: 128, nativeWidths: [1290, 1125], nativeHeights: [2796, 2436], maxFPS: 120, supportsP3: true, hasBiometry: "faceID", supportsHaptics: true, supportsNFC: true, isPhone: true, minReleaseYear: 2023),
        // iPhone 16 family
        "iPhone17,1": .init(machine: "iPhone17,1", marketingName: "iPhone 16 Pro", boardModels: ["D93AP"], nominalRAMGB: [8], cpuCores: 6, pCores: 2, eCores: 4, cacheLineBytes: 128, nativeWidths: [1206, 960], nativeHeights: [2622, 2079], maxFPS: 120, supportsP3: true, hasBiometry: "faceID", supportsHaptics: true, supportsNFC: true, isPhone: true, minReleaseYear: 2024),
        "iPhone17,2": .init(machine: "iPhone17,2", marketingName: "iPhone 16 Pro Max", boardModels: ["D94AP"], nominalRAMGB: [8], cpuCores: 6, pCores: 2, eCores: 4, cacheLineBytes: 128, nativeWidths: [1320, 1125], nativeHeights: [2868, 2436], maxFPS: 120, supportsP3: true, hasBiometry: "faceID", supportsHaptics: true, supportsNFC: true, isPhone: true, minReleaseYear: 2024),
        "iPhone17,3": .init(machine: "iPhone17,3", marketingName: "iPhone 16", boardModels: ["D47AP"], nominalRAMGB: [8], cpuCores: 6, pCores: 2, eCores: 4, cacheLineBytes: 128, nativeWidths: [1179, 960], nativeHeights: [2556, 2079], maxFPS: 60, supportsP3: true, hasBiometry: "faceID", supportsHaptics: true, supportsNFC: true, isPhone: true, minReleaseYear: 2024),
        "iPhone17,4": .init(machine: "iPhone17,4", marketingName: "iPhone 16 Plus", boardModels: ["D48AP"], nominalRAMGB: [8], cpuCores: 6, pCores: 2, eCores: 4, cacheLineBytes: 128, nativeWidths: [1290, 1125], nativeHeights: [2796, 2436], maxFPS: 60, supportsP3: true, hasBiometry: "faceID", supportsHaptics: true, supportsNFC: true, isPhone: true, minReleaseYear: 2024),
        // iPad examples
        "iPad13,18": .init(machine: "iPad13,18", marketingName: "iPad (10th gen, Wi-Fi)", boardModels: ["J271AP"], nominalRAMGB: [4], cpuCores: 6, pCores: 2, eCores: 4, cacheLineBytes: 128, nativeWidths: [1640], nativeHeights: [2360], maxFPS: 60, supportsP3: false, hasBiometry: "touchID", supportsHaptics: false, supportsNFC: false, isPhone: false, minReleaseYear: 2022),
        "iPad14,5": .init(machine: "iPad14,5", marketingName: "iPad Pro 12.9 (M2, Wi-Fi)", boardModels: ["J620AP"], nominalRAMGB: [8, 16], cpuCores: 8, pCores: 4, eCores: 4, cacheLineBytes: 128, nativeWidths: [2048], nativeHeights: [2732], maxFPS: 120, supportsP3: true, hasBiometry: "faceID", supportsHaptics: false, supportsNFC: false, isPhone: false, minReleaseYear: 2022),
        "iPad16,3": .init(machine: "iPad16,3", marketingName: "iPad Pro 11 (M4, Wi-Fi)", boardModels: ["J717AP"], nominalRAMGB: [8, 16], cpuCores: 9, pCores: 3, eCores: 6, cacheLineBytes: 128, nativeWidths: [1668], nativeHeights: [2420], maxFPS: 120, supportsP3: true, hasBiometry: "faceID", supportsHaptics: false, supportsNFC: false, isPhone: false, minReleaseYear: 2024),
        "iPad16,4": .init(machine: "iPad16,4", marketingName: "iPad Pro 11 (M4, Wi-Fi + Cellular)", boardModels: ["J718AP"], nominalRAMGB: [8, 16], cpuCores: 9, pCores: 3, eCores: 6, cacheLineBytes: 128, nativeWidths: [1668], nativeHeights: [2420], maxFPS: 120, supportsP3: true, hasBiometry: "faceID", supportsHaptics: false, supportsNFC: false, isPhone: false, minReleaseYear: 2024),
        "iPad16,5": .init(machine: "iPad16,5", marketingName: "iPad Pro 13 (M4, Wi-Fi)", boardModels: ["J720AP"], nominalRAMGB: [8, 16], cpuCores: 9, pCores: 3, eCores: 6, cacheLineBytes: 128, nativeWidths: [2064], nativeHeights: [2752], maxFPS: 120, supportsP3: true, hasBiometry: "faceID", supportsHaptics: false, supportsNFC: false, isPhone: false, minReleaseYear: 2024),
        "iPad16,6": .init(machine: "iPad16,6", marketingName: "iPad Pro 13 (M4, Wi-Fi + Cellular)", boardModels: ["J721AP"], nominalRAMGB: [8, 16], cpuCores: 9, pCores: 3, eCores: 6, cacheLineBytes: 128, nativeWidths: [2064], nativeHeights: [2752], maxFPS: 120, supportsP3: true, hasBiometry: "faceID", supportsHaptics: false, supportsNFC: false, isPhone: false, minReleaseYear: 2024),
    ]

    /// Expected Darwin major version range mapped from iOS/iPadOS major version
    public static func expectedDarwinMajor(forOSMajor osMajor: Int) -> ClosedRange<Int>? {
        switch osMajor {
        case 15: return 21...21
        case 16: return 22...22
        case 17: return 23...23
        case 18: return 24...24
        case 26: return 25...25   // Apple unified OS numbering (iOS 26 -> Darwin 25)
        default: return nil
        }
    }

    public static let validStorageTiersGB: [Double] = [16, 32, 64, 128, 256, 512, 1024, 2048]
}
