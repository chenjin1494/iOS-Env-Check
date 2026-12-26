import Foundation
import CryptoKit
import Security

// Only the first callback can publish. Waiters cannot read a partial or late update.
final class OneShot<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private let semaphore = DispatchSemaphore(value: 0)
    private var value: T?
    func finish(_ result: T) {
        lock.lock()
        defer { lock.unlock() }
        guard value == nil else { return }
        value = result
        semaphore.signal()
    }

    func wait(seconds: Double) -> T? {
        guard semaphore.wait(timeout: .now() + seconds) == .success else { return nil }
        lock.lock()
        defer { lock.unlock() }
        return value
    }
}

extension ScanConfig {
    func httpsTarget() throws -> URL {
        guard enableNetworkProbes else { throw ProbeError("联网探测已关闭", .skippedOffline) }
        let text = optionalServerBaseURL.isEmpty ? "https://\(dnsProbeHost)" : optionalServerBaseURL
        guard let url = URL(string: text), url.scheme?.lowercased() == "https",
              let host = url.host, !host.isEmpty, url.user == nil, url.password == nil,
              url.fragment == nil, url.query == nil else {
            throw ProbeError("请输入不含凭据、查询参数和片段的 HTTPS 地址")
        }
        guard certificatePin.isEmpty || (certificatePin.utf8.count == 64 && certificatePin.allSatisfy({ $0.isASCII && $0.isHexDigit })) else {
            throw ProbeError("证书 SHA-256 必须是 64 位十六进制")
        }
        return url
    }

    func validate() throws {
        if enableNetworkProbes { _ = try httpsTarget() }
        if !manifestPin.isEmpty && (manifestPin.utf8.count != 64 || !manifestPin.allSatisfy({ $0.isASCII && $0.isHexDigit })) {
            throw ProbeError("外部清单 SHA-256 应为 64 位十六进制")
        }
        if !managedPublicKey.isEmpty {
            guard let bytes = Data(base64Encoded: managedPublicKey), (try? P256.Signing.PublicKey(x963Representation: bytes)) != nil else {
                throw ProbeError("请填写企业 P-256 公钥的 X9.63 Base64")
            }
        }
        if enableAttestation && (!enableNetworkProbes || optionalServerBaseURL.isEmpty || certificatePin.isEmpty) {
            throw ProbeError("App Attest 需要开启联网、配置专用 HTTPS 地址及叶证书摘要")
        }
        guard strictBindingMode else { return }
        guard !bindingFields.isEmpty else { throw ProbeError("严格绑定至少需要一个身份期望值") }
        if !expectedCDHash.isEmpty && (expectedCDHash.utf8.count != 40 ||
            !expectedCDHash.allSatisfy({ $0.isASCII && $0.isHexDigit })) {
            throw ProbeError("CDHash 必须是 40 位十六进制")
        }
        if !expectedTeamID.isEmpty && (expectedTeamID.count != 10 ||
            !expectedTeamID.allSatisfy({ $0.isASCII && ($0.isUppercase || $0.isNumber) })) {
            throw ProbeError("Team ID 应为 10 位大写字母或数字")
        }
        if !expectedBundleID.isEmpty && (!expectedBundleID.allSatisfy({
            $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == ".")
        }) || expectedBundleID.split(separator: ".", omittingEmptySubsequences: false).contains(where: \.isEmpty)) {
            throw ProbeError("Bundle ID 格式无效")
        }
    }

    func normalized() -> Self {
        var copy = self
        copy.expectedTeamID = expectedTeamID.trimmingCharacters(in: .whitespacesAndNewlines)
        copy.expectedBundleID = expectedBundleID.trimmingCharacters(in: .whitespacesAndNewlines)
        copy.expectedCDHash = expectedCDHash.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        copy.optionalServerBaseURL = optionalServerBaseURL.trimmingCharacters(in: .whitespacesAndNewlines)
        copy.certificatePin = certificatePin.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        copy.manifestPin = manifestPin.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        copy.managedPublicKey = managedPublicKey.trimmingCharacters(in: .whitespacesAndNewlines)
        if !copy.enableNetworkProbes { copy.enableAttestation = false }
        return copy
    }
}

struct LiveResult: Sendable {
    let target: URL
    let pin: String
    let status: CheckStatus
    let summary: String
    let details: [String: String]
    let timestamp: Date

    func check(_ id: String, _ title: String) -> CheckResult {
        guard status == .hit else { return .note(id, title, status, summary, evidence: details) }
        return CheckResult(id: id, title: title, category: CheckCatalog.category(id), status: .hit,
            strength: .strong, score: 45, confidence: 0.92, layer: "Public", summary: summary,
            evidence: details, timestampMs: NativeJSON.nowMs())
    }
}

// Each invocation owns its session and serial delegate queue. No metrics survive a new request.
final class LiveNetworkProbe: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let target: URL
    private let pin: String
    private let completion: @Sendable (LiveResult) -> Void
    private var details = [String: String]()
    private var trusted = false
    private var pinMismatch = false

    init(target: URL, pin: String, completion: @escaping @Sendable (LiveResult) -> Void) {
        self.target = target
        self.pin = pin
        self.completion = completion
    }

    func start() -> URLSessionTask {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForResource = 10
        config.httpShouldSetCookies = false
        config.urlCredentialStorage = nil
        let queue = OperationQueue()
        queue.maxConcurrentOperationCount = 1
        let session = URLSession(configuration: config, delegate: self, delegateQueue: queue)
        var request = URLRequest(url: target, timeoutInterval: 6)
        request.httpMethod = "HEAD"
        let task = session.dataTask(with: request)
        task.resume()
        return task
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              challenge.protectionSpace.host.lowercased() == target.host?.lowercased(),
              let trust = challenge.protectionSpace.serverTrust,
              SecTrustEvaluateWithError(trust, nil),
              let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              let leaf = chain.first else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        let digest = SHA256.hash(data: SecCertificateCopyData(leaf) as Data).map { String(format: "%02x", $0) }.joined()
        details["leaf_sha256"] = digest
        pinMismatch = !pin.isEmpty && digest != pin
        trusted = !pinMismatch
        completionHandler(pinMismatch ? .cancelAuthenticationChallenge : .performDefaultHandling, nil)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
        if let m = metrics.transactionMetrics.last {
            details["protocol"] = m.networkProtocolName ?? "unknown"
            details["is_proxy"] = String(m.isProxyConnection)
            details["tls_version"] = m.negotiatedTLSProtocolVersion.map { String($0.rawValue) } ?? "unknown"
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        defer { session.finishTasksAndInvalidate() }
        let http = task.response as? HTTPURLResponse
        if let http { details["http_status"] = String(http.statusCode) }
        let status: CheckStatus
        let summary: String
        if pinMismatch {
            status = .hit
            summary = "叶证书与预期值不一致，请核对证书轮换或配置"
        } else if let error {
            status = (error as? URLError)?.code == .notConnectedToInternet ? .skippedOffline : .errorAPI
            summary = "HTTPS 探测失败 · \(error.localizedDescription)"
        } else if !trusted || http == nil {
            status = .insufficientData
            summary = "未收到完整的服务器信任回调"
        } else {
            status = .clean
            summary = pin.isEmpty ? "系统 TLS 信任检查通过，未设置证书固定值" : "系统 TLS 信任与叶证书固定值均通过"
        }
        let timestamp = Date()
        details["sampled_at"] = ISO8601DateFormatter().string(from: timestamp)
        details["host"] = target.host
        completion(LiveResult(target: target, pin: pin, status: status, summary: summary, details: details, timestamp: timestamp))
    }
}
