import Foundation
import Security
import DeviceCheck
import CryptoKit

private final class AttestationTLS: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    let host: String
    let pin: String
    private let lock = NSLock()
    private var trusted = false
    init(host: String, pin: String) {
        self.host = host
        self.pin = pin
    }

    var verified: Bool { lock.withLock { trusted } }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        let space = challenge.protectionSpace
        guard space.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              space.host.lowercased() == host.lowercased(), let trust = space.serverTrust,
              SecTrustEvaluateWithError(trust, nil),
              let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate], let leaf = chain.first else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        let hash = SHA256.hash(data: SecCertificateCopyData(leaf) as Data).map { String(format: "%02x", $0) }.joined()
        let allowed = hash == pin
        lock.withLock { trusted = allowed }
        completionHandler(allowed ? .performDefaultHandling : .cancelAuthenticationChallenge, nil)
    }
}

// Invoked only by an explicit action in Tools, never during a passive scan.
enum AppAttestation {
    private struct Reply: Decodable {
        let requestID: String
        let challenge: String
        let purpose: String
        let verified: Bool?
        let counter: UInt32?
        let extensions: Bool?
        let ipVersion: Int?
        let addressScope, httpVersion, tlsVersion: String?
    }

    private static func post(_ route: String, body: [String: String], endpoint: URL,
                             session: URLSession, tls: AttestationTLS) async throws -> Reply {
        try Task.checkCancellation()
        var request = URLRequest(url: endpoint.appendingPathComponent("v1").appendingPathComponent(route))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(body)
        let (stream, response) = try await session.bytes(for: request)
        guard tls.verified, let http = response as? HTTPURLResponse, http.statusCode == 200,
              http.url == request.url, response.expectedContentLength <= 8192 else {
            throw ProbeError("服务器未确认当前证明，请核对证书与服务配置", .unavailable)
        }
        var bytes = Data()
        for try await byte in stream {
            guard bytes.count < 8192 else { throw ProbeError("证明响应过大") }
            bytes.append(byte)
        }
        let reply = try JSONDecoder().decode(Reply.self, from: bytes)
        guard reply.requestID == body["requestID"], Data(base64Encoded: reply.challenge)?.count == 32,
              ["register", "assert"].contains(reply.purpose) else { throw ProbeError("证明服务返回内容不匹配", .insufficientData) }
        return reply
    }

    static func request(config: ScanConfig, entitled: Bool) async throws -> AttestationSample {
        try config.validate()
        guard config.enableAttestation, !config.certificatePin.isEmpty else { throw ProbeError("证明功能未开启", .notRun) }
        guard entitled else { throw ProbeError("重签载体没有 App Attest 权限", .skippedEntitlement) }
        let service = DCAppAttestService.shared
        guard service.isSupported else { throw ProbeError("该设备不支持 App Attest", .unavailable) }
        let endpoint = try config.httpsTarget()
        guard let host = endpoint.host else { throw ProbeError("证明服务地址不可用") }
        let tls = AttestationTLS(host: host, pin: config.certificatePin)
        let settings = URLSessionConfiguration.ephemeral
        settings.httpShouldSetCookies = false
        settings.urlCredentialStorage = nil
        settings.urlCache = nil
        settings.timeoutIntervalForRequest = 10
        settings.timeoutIntervalForResource = 20
        let session = URLSession(configuration: settings, delegate: tls, delegateQueue: nil)
        defer { session.invalidateAndCancel() }

        // Only the opaque, application-scoped key handle is cached locally. No hardware identifier is sent.
        let origin = SHA256.hash(data: Data(endpoint.absoluteString.utf8)).map { String(format: "%02x", $0) }.joined()
        var dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("AppAttest", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        var properties = URLResourceValues()
        properties.isExcludedFromBackup = true
        try dir.setResourceValues(properties)
        let file = dir.appendingPathComponent(origin)
        let keyID: String
        if FileManager.default.fileExists(atPath: file.path) {
            keyID = try String(contentsOf: file, encoding: .utf8)
        } else {
            keyID = try await service.generateKey()
            try Data(keyID.utf8).write(to: file, options: [.atomic, .completeFileProtection])
        }
        guard Data(base64Encoded: keyID)?.count == 32 else { throw ProbeError("证明密钥句柄无效", .unavailable) }

        for attempt in 0...1 {
            let token = UUID().uuidString
            var body = ["keyID": keyID, "requestID": token]
            let start = try await post("challenge", body: body, endpoint: endpoint, session: session, tls: tls)
            guard let nonce = Data(base64Encoded: start.challenge), attempt == 0 || start.purpose == "assert" else {
                throw ProbeError("未收到有效的断言挑战", .insufficientData)
            }
            let hash = Data(SHA256.hash(data: nonce))
            let proof: Data
            try Task.checkCancellation()
            do {
                if start.purpose == "register" {
                    proof = try await service.attestKey(keyID, clientDataHash: hash)
                } else {
                    proof = try await service.generateAssertion(keyID, clientDataHash: hash)
                }
            } catch {
                // Invalid handles cannot be reused after reinstall. Never rotate keys on an ordinary timeout.
                if (error as NSError).domain == DCError.errorDomain && (error as NSError).code == DCError.invalidKey.rawValue {
                    try? FileManager.default.removeItem(at: file)
                }
                throw error
            }
            body["challenge"] = start.challenge
            body["proof"] = proof.base64EncodedString()
            let reply = try await post(start.purpose, body: body, endpoint: endpoint, session: session, tls: tls)
            guard reply.challenge == start.challenge, reply.purpose == start.purpose, reply.verified == true else {
                throw ProbeError("挑战未通过服务端验证", .insufficientData)
            }
            if start.purpose == "assert", let counter = reply.counter, counter > 0 {
                let extended = reply.extensions == true
                return AttestationSample(target: endpoint, pin: config.certificatePin, time: Date(), counter: counter,
                    challengeAccepted: true, status: .clean,
                    summary: extended ? "服务端已验证密钥、断言及应用版本扩展" : "服务端已验证密钥及断言，未确认版本扩展",
                    ipVersion: reply.ipVersion, addressScope: reply.addressScope, httpVersion: reply.httpVersion,
                    tlsVersion: reply.tlsVersion, extensionsVerified: extended)
            }
        }
        throw ProbeError("没有获得有效的服务端断言", .insufficientData)
    }
}
