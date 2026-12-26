import Foundation
import CryptoKit

struct AttestationSample: Sendable {
    let target: URL
    let pin: String
    let time: Date
    let counter: UInt32
    let challengeAccepted: Bool
    let status: CheckStatus
    let summary: String
    var ipVersion: Int?
    var addressScope: String?
    var httpVersion: String?
    var tlsVersion: String?
    var extensionsVerified = false

    func matches(_ config: ScanConfig, now: Date = Date()) -> Bool {
        config.enableAttestation && config.enableNetworkProbes && !pin.isEmpty && config.certificatePin == pin &&
            (try? config.httpsTarget()) == target && ActiveSample.isFresh(time, now: now)
    }

    func result(_ id: String, _ title: String) -> CheckResult {
        let confirmed = status == .clean && counter > 0 && challengeAccepted
        let resolved: CheckStatus = status == .clean && !confirmed ? .insufficientData : status
        if confirmed && id == "NET-05" {
            guard let version = ipVersion, [4, 6].contains(version), let scope = addressScope,
                  ["public", "nonPublic"].contains(scope) else {
                return .note(id, title, .unavailable, "服务未提供直连出口证据")
            }
            return .note(id, title, .observation, "服务器观察到 IPv\(version) 出口，仅记录地址范围，不推断代理风险",
                         evidence: ["scope": scope, "family": "IPv\(version)"], layer: "Opt-Server")
        }
        if confirmed && id == "NET-06" {
            guard let httpVersion, ["HTTP/1.1", "HTTP/2", "HTTP/3"].contains(httpVersion),
                  let tlsVersion, ["TLSv1.2", "TLSv1.3"].contains(tlsVersion) else {
                return .note(id, title, .unavailable, "服务未提供当前连接的协议数据")
            }
            return .note(id, title, .observation, "服务器观察到 \(httpVersion) 和 \(tlsVersion)",
                         evidence: ["http": httpVersion, "tls": tlsVersion], layer: "Opt-Server")
        }
        return .note(id, title, resolved, confirmed ? (id == "NET-08" ? "一次性挑战已由固定证书的服务器确认" : summary) :
            (resolved == .insufficientData ? "缺少新鲜挑战或计数器证据" : summary),
            evidence: ["verified_counter": "\(counter)", "fresh_challenge": "\(challengeAccepted)", "app_extensions": "\(extensionsVerified)"], layer: "Opt-Server")
    }
}

struct ManagedChallenge: Sendable {
    let nonce: String
    let issued: Date
    init(now: Date = Date()) {
        issued = now
        nonce = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0).base64EncodedString() }
    }
    func current(_ time: Date) -> Bool { (0...600).contains(time.timeIntervalSince(issued)) }
}

// A management service, not this app, requests DeviceInformation with DeviceAttestationNonce.
// The app accepts only a response signed with an independently supplied organization key.
enum ManagedEvidence {
    struct Receipt: Codable {
        let schema: Int
        let nonce, model, source: String
        let issuedAt, expiresAt: Int64
        let verified: Bool
    }

    static func verify(payload: Data, signature: Data, publicKey: String, machine: String,
                       challenge: ManagedChallenge, now: Date = Date()) throws -> Receipt {
        guard challenge.current(now), payload.count <= 4096, signature.count <= 128,
              let bytes = Data(base64Encoded: publicKey),
              let key = try? P256.Signing.PublicKey(x963Representation: bytes),
              let proof = try? P256.Signing.ECDSASignature(derRepresentation: signature),
              key.isValidSignature(proof, for: payload) else { throw ProbeError("企业证明签名无效或挑战过期", .insufficientData) }
        let r = try JSONDecoder().decode(Receipt.self, from: payload)
        let seconds = Int64(now.timeIntervalSince1970)
        guard r.schema == 1, r.source == "AppleDeviceInformation", r.nonce == challenge.nonce,
              r.model == machine, r.issuedAt >= Int64(challenge.issued.timeIntervalSince1970) - 30,
              r.issuedAt <= seconds + 30, r.expiresAt > seconds, r.expiresAt > r.issuedAt,
              r.expiresAt <= r.issuedAt + 600 else { throw ProbeError("证明的机型、挑战或有效期不符", .insufficientData) }
        return r
    }

    static func check(config: ScanConfig, machine: String, challenge: ManagedChallenge?) throws -> CheckResult {
        guard #available(iOS 16.0, *), let spec = DeviceSpecs.table[machine],
              (spec.gpuFamily ?? 11) >= 5 else { throw ProbeError("托管设备证明需要受支持的芯片与 iOS 16 或更高版本", .notApplicable) }
        guard !config.managedPublicKey.isEmpty, let challenge, challenge.current(Date()) else {
            throw ProbeError("需企业验证公钥和新的 MDM 挑战。普通托管配置不能证明设备可信", .notRun)
        }
        guard let managed = UserDefaults.standard.dictionary(forKey: "com.apple.configuration.managed"),
              let encoded = managed["EnvCheckReceipt"] as? String, encoded.count <= 8192,
              let body = Data(base64Encoded: encoded), let signed = managed["EnvCheckSignature"] as? String,
              signed.count <= 256, let signature = Data(base64Encoded: signed) else {
            throw ProbeError("等待 MDM 返回签名证明", .notRun)
        }
        let response = try verify(payload: body, signature: signature, publicKey: config.managedPublicKey,
                                  machine: machine, challenge: challenge)
        let metadata = ["provider": response.source, "scope": "本次 MDM 挑战"]
        return response.verified ? .note("OS-20", "企业托管设备证明", .clean, "已验证企业返回的本次设备证明回执", evidence: metadata)
            : .discrepancy("OS-20", "企业托管设备证明", "企业验证服务未通过本次设备证明", metadata, score: 30)
    }
}
