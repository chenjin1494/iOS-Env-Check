import Foundation

public enum AnomalyCategory: String, Codable, CaseIterable, Identifiable, Sendable {
    case jailbreak = "JB"
    case unofficialHardware = "HW"
    case runtimeTamper = "RT"
    case trollStore = "TS"
    case osIntegrity = "OS"
    case networkProxy = "NET"
    case virtualizationSpoof = "VM"
    case automationBehavior = "AUTO"
    case deviceHistory = "DEV"
    case selfIntegrity = "SELF"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .jailbreak: return "越狱环境"
        case .unofficialHardware: return "非官方硬件/引导"
        case .runtimeTamper: return "运行时篡改/调试"
        case .trollStore: return "巨魔商店/签名绕过"
        case .osIntegrity: return "系统完整性"
        case .networkProxy: return "网络与代理"
        case .virtualizationSpoof: return "虚拟化与伪造"
        case .automationBehavior: return "自动化与行为"
        case .deviceHistory: return "本机硬件基线"
        case .selfIntegrity: return "检测器自校验"
        }
    }

    public var symbolName: String {
        switch self {
        case .jailbreak: return "lock.open.trianglebadge.exclamationmark"
        case .unofficialHardware: return "cpu"
        case .runtimeTamper: return "ladybug"
        case .trollStore: return "shippingbox.and.arrow.backward"
        case .osIntegrity: return "checkmark.shield"
        case .networkProxy: return "network"
        case .virtualizationSpoof: return "desktopcomputer"
        case .automationBehavior: return "hand.tap"
        case .deviceHistory: return "clock.arrow.circlepath"
        case .selfIntegrity: return "eye.trianglebadge.exclamationmark"
        }
    }
}

public enum CheckStatus: String, Codable, CaseIterable, Sendable {
    case clean
    case hit
    case carrierNote
    case skippedPermission
    case skippedEntitlement
    case skippedOffline
    case sandboxBlocked
    case errorAPI
    case notRun, insufficientData, unavailable, notApplicable, observation

    public var displayName: String {
        switch self {
        case .clean: return "正常"
        case .hit: return "异常"
        case .carrierNote: return "载体信息"
        case .skippedPermission: return "未授权跳过"
        case .skippedEntitlement: return "无权限项跳过"
        case .skippedOffline: return "离线跳过"
        case .sandboxBlocked: return "访问受限"
        case .notRun: return "未执行"
        case .insufficientData: return "样本不足"
        case .unavailable: return "暂不可用"
        case .notApplicable: return "不适用"
        case .observation: return "仅记录"
        case .errorAPI: return "接口异常"
        }
    }
}

public enum SignalStrength: Int, Codable, Comparable, Sendable {
    case info = 0
    case weak = 1
    case medium = 2
    case strong = 3
    case critical = 4

    public static func < (lhs: SignalStrength, rhs: SignalStrength) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    public var displayName: String {
        switch self {
        case .info: return "信息"
        case .weak: return "弱"
        case .medium: return "中"
        case .strong: return "强"
        case .critical: return "严重"
        }
    }
}

public enum RiskLevel: String, Codable, Sendable {
    case incomplete = "检测不完整"
    case safe = "安全"
    case low = "低风险"
    case medium = "中风险"
    case high = "高风险"
}

public struct CheckResult: Codable, Identifiable, Sendable {
    public let id: String
    public let title: String
    public let category: AnomalyCategory
    public let status: CheckStatus
    public let strength: SignalStrength
    public let score: Int
    public let confidence: Double
    public let layer: String
    public let summary: String
    public let evidence: [String: String]
    public var durationUs: UInt64?
    public var contribution: Int = 0
    public let timestampMs: Int64
}

public struct CarrierProfile: Codable, Sendable {
    public var bundleIdentifier: String = ""
    public var bundlePath: String = ""
    public var signingMode: String = "unknown"
    public var teamID: String = ""
    public var cdHashDisk: String = ""
    public var cdHashKernel: String = ""
    public var codeSignStatusHex: String = "0x0"
    public var codeSignFlags: [String] = []
    public var cryptID: Int = 0
    public var hasMobileProvision: Bool = false
    public var provisionName: String = ""
    public var provisionExpiration: String = ""
    public var provisionsAllDevices: Bool = false
    public var provisionedDeviceCount: Int = 0
    public var hasTrollStoreMarker: Bool = false
    public var trollStoreMarkerName: String = ""
    public var launchServicesAppType: String = "sandbox_blocked"
    public var cmsSignerCount: Int = 0
    public var entitlements: [String] = []
    public var goldenManifestLoaded: Bool = false
    public var baselineChecks: [String: CheckStatus] = [:]
    public var goldenManifestMatched: Bool {
        goldenManifestLoaded && ["代码", "依赖", "资源与配置", "包内框架"].allSatisfy { baselineChecks[$0] == .clean }
    }
    public var diskSignatureChecked = false
    public var kernelStatusChecked = false
    public var appReceiptKind: String = "none"
    public var appTransactionEnv: String = "unavailable"
}

public struct ChainAssessment: Codable, Identifiable, Sendable {
    public let id: String
    public let name: String
    public let status: RiskLevel
    public let score: Int
    public let hitIDs: [String]
    public let note: String
}

public struct ScanConfig: Codable, Sendable, Equatable {
    public var strictBindingMode: Bool = false
    public var expectedBundleID: String = ""
    public var expectedTeamID: String = ""
    public var expectedCDHash: String = ""
    public var allowDebugEnvironment: Bool = false
    public var enableNetworkProbes = false
    public var certificatePin = ""
    public var manifestPin = ""
    public var enableAttestation = false
    public var managedPublicKey = ""
    public var bindingFields: [String] {
        [("Bundle ID", expectedBundleID), ("Team ID", expectedTeamID), ("CDHash", expectedCDHash)]
            .compactMap { $0.1.isEmpty ? nil : $0.0 }
    }
    public var optionalServerBaseURL: String = ""
    public var customEntitlementAllowlist: [String] = []
    public var dnsProbeHost: String = "www.apple.com"
}

public struct HardwareSnapshot: Codable, Sendable {
    public var storageGB: Int?
    public var storageDecimalGB: Double?
    public var cameraLenses: [String]?
    public var biometry: String?
    public var maxGPUFamily: Int?
    public var gpuMemoryLimit: Int?
    public var hwMachine: String = ""
    public var hwModel: String = ""
    public var marketingName: String = ""
    public var osVersion: String = ""
    public var buildVersion: String = ""
    public var darwinRelease: String = ""
    public var kernVersion: String = ""
    public var memBytes: UInt64 = 0
    public var pageSize: UInt64 = 0
    public var cacheLineSize: UInt64 = 0
    public var ncpu: Int = 0
    public var pCores: Int = -1
    public var eCores: Int = -1
    public var machFreqHz: Double = 0
    public var cntfrqHz: UInt64 = 0
    public var gpuName: String = ""
    public var gpuFamily: String = ""
    public var screenNativeBounds: String = ""
    public var screenScale: Double = 0
    public var maxFPS: Int = 0
    public var displayGamut: String = ""
    public var bootargsStatus: String = ""
    public var iokitReadCount: Int = 0
    public var iokitServices: [String] = []
    public var mgAnswers: [String: String] = [:]
}

public struct EnvironmentReport: Sendable {
    public let schemaVersion: Int
    public let generatedAtISO: String
    public let riskLevel: RiskLevel
    public let totalScore: Int
    public let criticalHitCount: Int
    public let strongHitCount: Int
    public let hitCount: Int
    public let totalChecks: Int
    public let completionBitmapHex: String
    public let carrier: CarrierProfile
    public let hardware: HardwareSnapshot
    public let chains: [ChainAssessment]
    public let results: [CheckResult]
    public let scanID: UUID
    public let configuration: ScanSettingsSummary
    public let coverage: Coverage
    public let sharedProbeUs: [String: UInt64]
}

public struct ScanSettingsSummary: Codable, Sendable {
    public let networkEnabled: Bool
    public let strictBinding: Bool
    public let bindingFields: [String]
    public let allowsDebug: Bool
    public let serverConfigured: Bool

    init(_ config: ScanConfig) {
        networkEnabled = config.enableNetworkProbes
        strictBinding = config.strictBindingMode
        bindingFields = config.bindingFields
        allowsDebug = config.allowDebugEnvironment
        serverConfigured = !config.optionalServerBaseURL.isEmpty
    }
}
