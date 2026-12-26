import Foundation
import CryptoKit

struct ScanOutcome: Sendable {
    let report: EnvironmentReport
    let exportData: Data?
    var reading: DeviceReading?
    var historyState: HistoryState = .empty
    var canEnroll = false
}

// The export schema deliberately has no place for free-form evidence, summaries,
// device or carrier properties, user-entered settings, paths or endpoint names.
struct SharedPayload: Codable {
    struct Row: Codable {
        let id: String
        let status: CheckStatus
        let strength: SignalStrength
        let score, contribution: Int
        let durationUs: UInt64?
    }
    let schemaVersion: Int
    let scanID: UUID
    let generatedAtISO: String
    let configuration: ScanSettingsSummary
    let coverage: Coverage
    let riskLevel: RiskLevel
    let totalScore: Int
    let results: [Row]

    init(_ report: EnvironmentReport) throws {
        guard report.coverage.validIDs else { throw ProbeError("检测目录不完整，无法安全导出") }
        schemaVersion = report.schemaVersion
        scanID = report.scanID
        generatedAtISO = report.generatedAtISO
        configuration = report.configuration
        coverage = report.coverage
        riskLevel = report.riskLevel
        totalScore = report.totalScore
        results = report.results.map {
            Row(id: $0.id, status: $0.status, strength: $0.strength, score: $0.score,
                contribution: $0.contribution, durationUs: $0.id == "SELF-03" ? nil : $0.durationUs)
        }
    }
}

struct ReportSignature: Codable {
    let algorithm: String
    let publicKeyX963Base64: String
    let signatureBase64: String

    init(publicKey: P256.Signing.PublicKey, signature: P256.Signing.ECDSASignature) {
        algorithm = "ECDSA-P256-SHA256-DER"
        publicKeyX963Base64 = publicKey.x963Representation.base64EncodedString()
        signatureBase64 = signature.derRepresentation.base64EncodedString()
    }

    func verifies(_ data: Data) -> Bool {
        guard algorithm == "ECDSA-P256-SHA256-DER",
              let keyData = Data(base64Encoded: publicKeyX963Base64),
              let key = try? P256.Signing.PublicKey(x963Representation: keyData),
              let der = Data(base64Encoded: signatureBase64),
              let signature = try? P256.Signing.ECDSASignature(derRepresentation: der) else { return false }
        return key.isValidSignature(signature, for: data)
    }
}

struct ReportEnvelope: Codable {
    // Signature input is exactly Data(payloadJSON.utf8), never a re-encoded JSON object.
    let payloadJSON: String
    let signature: ReportSignature?
}

enum ReportExporter {
    static func signWithSEP(_ data: Data) throws -> ReportSignature {
        guard SecureEnclave.isAvailable else { throw ProbeError("安全隔区不可用，报告未签名", .unavailable) }
        // A fresh, non-persisted key avoids adding a stable identifier to public reports.
        let key = try SecureEnclave.P256.Signing.PrivateKey()
        return try ReportSignature(publicKey: key.publicKey, signature: key.signature(for: data))
    }

    static func finalize(_ input: [CheckResult], scanID: UUID, config: ScanConfig, carrier: CarrierProfile,
                         hardware: HardwareSnapshot, sharedProbeUs: [String: UInt64], protectedData: Bool,
                         signer: (Data) throws -> ReportSignature = signWithSEP) -> ScanOutcome {
        let started = DispatchTime.now().uptimeNanoseconds
        let generatedAt = ISO8601DateFormatter().string(from: Date())
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]

        func makeReport(status: CheckStatus, summary: String, elapsed: UInt64?) -> EnvironmentReport {
            let items = input.map { item -> CheckResult in
                guard item.id == "SELF-03" else { return item }
                var result = CheckResult.note("SELF-03", "脱敏报告签名", status, summary)
                result.durationUs = elapsed
                return result
            }
            let coverage = Coverage(items)
            let assessment = ScoringEngine.assess(items)
            let hits = items.filter { $0.status == .hit }
            return EnvironmentReport(schemaVersion: 3, generatedAtISO: generatedAt, riskLevel: assessment.level,
                totalScore: assessment.total, criticalHitCount: hits.filter { $0.strength == .critical }.count,
                strongHitCount: hits.filter { $0.strength == .strong }.count, hitCount: hits.count,
                totalChecks: items.count, completionBitmapHex: coverage.completedBitmap, carrier: carrier,
                hardware: hardware, chains: assessment.chains, results: assessment.results,
                scanID: scanID, configuration: ScanSettingsSummary(config), coverage: coverage, sharedProbeUs: sharedProbeUs)
        }

        func encode(_ bytes: Data, proof: ReportSignature?) throws -> Data {
            try encoder.encode(ReportEnvelope(payloadJSON: String(decoding: bytes, as: UTF8.self), signature: proof))
        }

        // Publish this candidate only after signing AND independent verification succeed.
        // SELF-03 elapsed time cannot be known until signing finishes, so it stays local.
        do {
            try ProbeValidation.requireProtectedData(protectedData)
            let message = "脱敏报告已签名并完成本地验签，公钥仅对应本次扫描"
            let candidate = makeReport(status: .clean, summary: message, elapsed: nil)
            let bytes = try encoder.encode(SharedPayload(candidate))
            let proof = try signer(bytes)
            guard proof.verifies(bytes) else { throw ProbeError("签名未通过本地验证，报告未签名") }
            let envelope = try encode(bytes, proof: proof)
            let report = makeReport(status: .clean, summary: message, elapsed: NativeJSON.elapsedUs(since: started))
            return ScanOutcome(report: report, exportData: envelope)
        } catch {
            let failure = error as? ProbeError ?? ProbeError("无法使用安全隔区签名，报告未签名", .unavailable)
            let report = makeReport(status: failure.status, summary: failure.reason, elapsed: NativeJSON.elapsedUs(since: started))
            let envelope = try? encode(encoder.encode(SharedPayload(report)), proof: nil)
            return ScanOutcome(report: report, exportData: envelope)
        }
    }
}

enum ExportFiles {
    private static let directory = FileManager.default.temporaryDirectory
        .appendingPathComponent("iOSEnvCheck-shares", isDirectory: true)

    static func write(_ data: Data) throws -> URL {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let file = directory.appendingPathComponent("report-\(UUID().uuidString).json")
        #if os(iOS)
        try data.write(to: file, options: [.atomic, .completeFileProtection])
        #else
        try data.write(to: file, options: .atomic)
        #endif
        return file
    }

    static func remove(_ file: URL) {
        guard file.deletingLastPathComponent().standardizedFileURL == directory.standardizedFileURL,
              file.lastPathComponent.hasPrefix("report-"), file.pathExtension == "json" else { return }
        try? FileManager.default.removeItem(at: file)
    }

    static func removeAbandoned() {
        let fm = FileManager.default
        let old = (try? fm.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? []
        for file in old { remove(file) }
        // Old releases wrote cleartext reports with a timestamp to the temp root.
        let legacy = (try? fm.contentsOfDirectory(at: fm.temporaryDirectory, includingPropertiesForKeys: nil)) ?? []
        for file in legacy where file.lastPathComponent.hasPrefix("iOSEnvCheck-report-") && file.pathExtension == "json" {
            let suffix = file.deletingPathExtension().lastPathComponent.dropFirst("iOSEnvCheck-report-".count)
            if Int64(suffix) != nil { try? fm.removeItem(at: file) }
        }
    }
}
