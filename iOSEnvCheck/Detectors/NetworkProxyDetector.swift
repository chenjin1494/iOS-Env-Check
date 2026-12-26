import Foundation
import CFNetwork
import Network
import Security
import CryptoKit

public enum NetworkProxyDetector {
    static func runAll(config: ScanConfig, live: LiveResult?, attestation: AttestationSample? = nil) -> [CheckResult] {
        let interfaces = ProbeSample {
            let result = try NativeJSON.consume(env_interfaces_audit_json(), requiring: ["interfaces"])
            guard let interfaces = result["interfaces"] as? [[String: Any]], !interfaces.isEmpty else {
                throw ProbeError("无可用网络接口", .insufficientData)
            }
            return result
        }
        let scoped = (CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any])?["__SCOPED__"] as? [String: Any] ?? [:]
        let proof = attestation?.matches(config) == true ? attestation : nil
        let before = interfaces.error == nil ? samplePath() : nil
        var initialDNS: Set<String>?
        return [
            .run("NET-01", "系统代理与 PAC") { try checkNET01SystemProxy(config: config) },
            .run("NET-02", "HTTPS 连接与证书验证") {
                guard config.enableNetworkProbes else { throw ProbeError("联网探测已关闭", .skippedOffline) }
                _ = try config.httpsTarget()
                guard let live, live.matches(config) else { throw ProbeError("请在工具页发起 HTTPS 检查", .notRun) }
                return live.check("NET-02", "HTTPS 连接与证书验证")
            },
            .run("NET-03", "VPN 与虚拟网卡", inputs: [interfaces]) {
                checkNET03VPNAndUTun(ifJSON: interfaces.data, scoped: scoped)
            },
            .run("NET-04", "DNS 解析") { try checkNET04DNSFakeIP(config: config, initial: &initialDNS) },
            .run("NET-05", "出口 IP 情报") { proof?.result("NET-05", "服务器出口地址范围") ?? serverOnly("NET-05", "出口 IP 情报", config) },
            .run("NET-06", "服务端协议栈指纹") { proof?.result("NET-06", "服务端 HTTP 与 TLS 协议") ?? serverOnly("NET-06", "服务端协议栈指纹", config) },
            .run("NET-07", "共享网络接口", inputs: [interfaces]) { checkNET07BridgeAndLoopback(ifJSON: interfaces.data) },
            .run("NET-08", "上报与防重放挑战") { proof?.result("NET-08", "上报与防重放挑战") ?? serverOnly("NET-08", "上报与防重放挑战", config) },
            .run("NET-09", "网络路径一致性", inputs: [interfaces]) { try checkNET09PathConsistency(ifJSON: interfaces.data, before: before) },
            .run("NET-10", "服务端 App Attest 断言") { proof?.result("NET-10", "服务端 App Attest 断言") ?? serverOnly("NET-10", "服务端 App Attest 断言", config) },
            .run("NET-11", "路径切换、IPv6 与 NAT64") { try pathChanges(config, before: before) },
            .run("NET-12", "DNS 多次解析一致性") { try repeatDNS(config, initial: initialDNS) }
        ]
    }

    private static func serverOnly(_ id: String, _ title: String, _ config: ScanConfig) -> CheckResult {
        let offline = !config.enableNetworkProbes
        return .note(id, title, offline ? .skippedOffline : .unavailable,
                     offline ? "联网探测已关闭" : "未接入对应后端验证服务，HTTPS 连通性不能证明此项通过",
                     layer: "Opt-Server")
    }

    private static func checkNET01SystemProxy(config: ScanConfig) throws -> CheckResult {
        let res = try { () throws -> (Bool, [String: String]) in
            var ev: [String: String] = [:]
            var hit = false
            let keys = ["HTTPEnable", "HTTPSEnable", "ProxyAutoConfigEnable", "SOCKSEnable"]
            if let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] {
                for k in keys where (settings[k] as? Int) == 1 {
                    hit = true
                    ev["global_\(k)"] = "1"
                }
                if let h = settings["HTTPProxy"] as? String { ev["http_proxy"] = h }
                if let p = settings["HTTPPort"] { ev["http_port"] = "\(p)" }
                if settings["ProxyAutoConfigURLString"] != nil { ev["pac_configured"] = "true" }
                if let target = try? config.httpsTarget() {
                    let proxies = CFNetworkCopyProxiesForURL(target as CFURL, settings as CFDictionary).takeRetainedValue() as? [[String: Any]] ?? []
                    for pr in proxies {
                        if let t = pr[kCFProxyTypeKey as String] as? String, t != (kCFProxyTypeNone as String) {
                            hit = true
                            ev["resolved_type"] = t
                            if let rh = pr[kCFProxyHostNameKey as String] as? String { ev["resolved_host"] = rh }
                        }
                    }
                }
                if let scoped = settings["__SCOPED__"] as? [String: [String: Any]] {
                    for (iface, s) in scoped {
                        for k in keys where (s[k] as? Int) == 1 {
                            hit = true
                            ev["scoped_\(iface)_\(k)"] = "1"
                        }
                    }
                }
            }
            else { throw ProbeError("无法读取系统代理配置") }
            for envKey in ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"] {
                if let v = ProcessInfo.processInfo.environment[envKey], !v.isEmpty {
                    hit = true
                    ev["env_\(envKey)"] = "已设置"
                }
            }
            for key in ["http_proxy", "resolved_host"] {
                if let host = ev[key] { ev[key] = ["127.0.0.1", "::1", "localhost"].contains(host) ? "回环" : "已设置" }
            }
            return (hit, ev)
        }()
        let isLocalProxy = res.0 && (res.1["http_proxy"] == "回环" || res.1["resolved_host"] == "回环")
        return CheckResult(
            id: "NET-01", title: "系统 HTTP/HTTPS/SOCKS/PAC 代理", category: .networkProxy,
            status: res.0 ? .hit : .clean, strength: isLocalProxy ? .strong : (res.0 ? .medium : .info),
            score: isLocalProxy ? 45 : (res.0 ? 25 : 0), confidence: 0.92, layer: "Public",
            summary: res.0 ? "检测到活跃的系统代理、PAC 或代理环境变量" : "未发现活跃系统代理或代理环境变量",
            evidence: res.1, timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkNET03VPNAndUTun(ifJSON: [String: Any], scoped: [String: Any]) -> CheckResult {
        let ifaces = (ifJSON["interfaces"] as? [[String: Any]]) ?? []
        var sysUtun: [String] = []
        var activeVPN: [String] = []
        for it in ifaces {
            let name = (it["name"] as? String) ?? ""
            let ip = (it["ip"] as? String) ?? ""
            let routable = (it["routable"] as? Bool) ?? false
            let isUtun = (it["utun"] as? Bool) ?? false
            let isTunnel = (it["tunnel"] as? Bool) ?? false
            if isTunnel && routable {
                activeVPN.append("\(name)(\(ip))")
            } else if isUtun {
                if routable && scoped.keys.contains(name) {
                    activeVPN.append("\(name)(\(ip),scoped)")
                } else {
                    sysUtun.append(name)
                }
            }
        }
        let hit = !activeVPN.isEmpty
        return CheckResult(
            id: "NET-03", title: "VPN 与虚拟网卡智能检测 (防系统 utun 误报)", category: .networkProxy,
            status: hit ? .hit : .clean, strength: hit ? .medium : .info,
            score: hit ? 20 : 0, confidence: 0.8, layer: "Public / LowLevel",
            summary: hit ? "检测到活跃 VPN/隧道接口（合法 VPN 或 Private Relay 亦可触发）" : "仅存在常规网卡/系统内部 utun 接口",
            evidence: ["active_vpn": activeVPN.joined(separator: ", "), "ignored_system_utun": sysUtun.joined(separator: ", ")],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func lookup(_ host: String) throws -> [String: Any] {
        guard !Task.isCancelled else { throw ProbeError("本批已取消", .notRun) }
        let response = env_dns_probe_json(host) { Task.isCancelled }
        let j = try NativeJSON.consume(response, requiring: ["gai_ret", "ips", "fakeip", "loopback", "private"])
        if (j["gai_ret"] as? Int) == Int(ECANCELED) { throw ProbeError("解析已取消", .notRun) }
        if (j["gai_ret"] as? Int) == Int(ETIMEDOUT) { throw ProbeError("DNS 查询超时") }
        try ProbeValidation.dns(j)
        return j
    }

    private static func checkNET04DNSFakeIP(config: ScanConfig, initial: inout Set<String>?) throws -> CheckResult {
        let host = try config.httpsTarget().host ?? config.dnsProbeHost
        let j = try lookup(host)
        initial = (j["ips"] as? [String]).map { Set($0) }
        let fakeip = (j["fakeip"] as? Bool) ?? false
        let loopback = (j["loopback"] as? Bool) ?? false
        let priv = (j["private"] as? Bool) ?? false
        let ips = (j["ips"] as? [String]) ?? []
        let hit = fakeip || (loopback && config.optionalServerBaseURL.isEmpty)
        return CheckResult(
            id: "NET-04", title: "DNS 解析与 FakeIP (198.18.0.0/15) 检测", category: .networkProxy,
            status: hit ? .hit : (priv || loopback ? .observation : .clean),
            strength: hit ? .medium : .info,
            score: hit ? 25 : 0,
            confidence: 0.9, layer: "Public / LowLevel",
            summary: fakeip ? "域名解析落入 198.18.0.0/15 (FakeIP/TUN 代理特征)" : (loopback ? "域名指向本机，请确认目标配置" : (priv ? "返回私有地址，请结合网络配置复核" : "DNS 未返回异常地址")),
            evidence: ["host": host, "ips": ips.joined(separator: ", "), "gai_ret": "\(j["gai_ret"] ?? 0)"],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private static func checkNET07BridgeAndLoopback(ifJSON: [String: Any]) -> CheckResult {
        let ifaces = (ifJSON["interfaces"] as? [[String: Any]]) ?? []
        let bridges = ifaces.filter { ($0["bridge"] as? Bool) == true }.compactMap { $0["name"] as? String }
        return CheckResult(
            id: "NET-07", title: "USB 共享网络 / bridge 接口探测", category: .networkProxy,
            status: bridges.isEmpty ? .clean : .hit, strength: bridges.isEmpty ? .info : .weak,
            score: bridges.isEmpty ? 0 : 8, confidence: 0.7, layer: "Public / LowLevel",
            summary: bridges.isEmpty ? "未发现活跃 bridge 共享网络接口" : "发现 bridge 接口，有线网络和热点也可能出现",
            evidence: ["bridges": bridges.joined(separator: ", ")],
            timestampMs: NativeJSON.nowMs()
        )
    }

    private struct PathSample: Equatable, Sendable {
        let connected: Bool
        let kind: String
        let v4, v6: Bool
    }

    private static func samplePath() -> PathSample? {
        let reply = OneShot<PathSample>()
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { path in
            let kind = path.usesInterfaceType(.wifi) ? "wifi" :
                       path.usesInterfaceType(.cellular) ? "cellular" :
                       path.usesInterfaceType(.wiredEthernet) ? "wired" : "other"
            reply.finish(PathSample(connected: path.status == .satisfied, kind: kind, v4: path.supportsIPv4, v6: path.supportsIPv6))
        }
        monitor.start(queue: DispatchQueue(label: "envcheck.nwpath"))
        defer { monitor.cancel() }
        return reply.wait(seconds: 1)
    }

    private static func checkNET09PathConsistency(ifJSON: [String: Any], before: PathSample?) throws -> CheckResult {
        guard let initial = before else { throw ProbeError("读取网络路径超时", .unavailable) }
        let kind = initial.kind
        guard initial.connected else { throw ProbeError("当前没有可用路径", .skippedOffline) }
        let names = (ifJSON["interfaces"] as? [[String: Any]])?.compactMap { $0["name"] as? String } ?? []
        guard !names.isEmpty else { throw ProbeError("无有效接口样本", .insufficientData) }
        let conflict = (kind == "wifi" && !names.contains("en0")) ||
                       (kind == "cellular" && !names.contains { $0.hasPrefix("pdp_ip") })
        return CheckResult(id: "NET-09", title: "网络路径一致性", category: .networkProxy,
                           status: conflict ? .observation : .clean, strength: .info,
                           score: 0, confidence: 0.78, layer: "Public",
                           summary: conflict ? "路径与网卡读数不同，请排除网络切换后复测" : "路径与活跃网卡一致",
                           evidence: ["path_type": kind, "ifaces": names.joined(separator: ",")],
                           timestampMs: NativeJSON.nowMs())
    }

    // RFC 6052 §2.2, RFC 7050. An embedded sentinel suggests DNS64; it does not prove translation works.
    static func dns64PrefixLength(_ ip: String) -> Int? {
        var address = in6_addr()
        guard inet_pton(AF_INET6, ip, &address) == 1 else { return nil }
        let bytes = withUnsafeBytes(of: address) { Array($0) }
        for length in [96, 64, 56, 48, 40, 32] {
            if length != 96 && bytes[8] != 0 { continue }
            let positions = (length / 8 ..< 16).filter { length == 96 || $0 != 8 }.prefix(4)
            let embedded = positions.map { bytes[$0] }
            if embedded == [192, 0, 0, 170] || embedded == [192, 0, 0, 171] { return length }
        }
        return nil
    }

    private static func pathChanges(_ config: ScanConfig, before: PathSample?) throws -> CheckResult {
        guard let before, let after = samplePath() else { throw ProbeError("路径样本不足", .insufficientData) }
        var evidence = ["before": before.kind, "after": after.kind, "ipv6": "\(after.v6)", "ipv4": "\(after.v4)"]
        if before != after {
            return .note("NET-11", "路径切换、IPv6 与 NAT64", .observation,
                         "本轮网络路径变化，DNS 与接口读数可能来自不同网络", evidence: evidence)
        }
        guard after.connected else { throw ProbeError("无有效网络路径", .skippedOffline) }
        var summary = "本轮路径稳定，未进行 DNS64 探测"
        if config.enableNetworkProbes && after.v6 {
            _ = try config.httpsTarget()
            let records = try? lookup("ipv4only.arpa.")["ips"] as? [String]
            let prefixes = Set((records ?? []).compactMap(dns64PrefixLength))
            evidence["dns64_prefix_lengths"] = prefixes.sorted().map(String.init).joined(separator: ",")
            summary = !prefixes.isEmpty ? "存在 DNS64 合成地址特征，NAT64 属正常网络配置" :
                (records == nil ? "DNS64 查询未完成" : "本轮未观察到 DNS64 合成地址")
        }
        return .note("NET-11", "路径切换、IPv6 与 NAT64", .observation, summary, evidence: evidence)
    }

    private static func repeatDNS(_ config: ScanConfig, initial: Set<String>?) throws -> CheckResult {
        let host = try config.httpsTarget().host ?? config.dnsProbeHost
        guard let initial, !initial.isEmpty else { throw ProbeError("首次 DNS 查询未完成", .insufficientData) }
        var ipv4 = in_addr(), ipv6 = in6_addr()
        guard inet_pton(AF_INET, host, &ipv4) != 1, inet_pton(AF_INET6, host, &ipv6) != 1 else {
            throw ProbeError("目标为 IP 字面量，未调用 DNS", .notApplicable)
        }
        let second = Set(try lookup(host)["ips"] as? [String] ?? [])
        let common = initial.intersection(second).count
        let evidence = ["first": "\(initial.count)", "second": "\(second.count)", "common": "\(common)"]
        return .note("NET-12", "DNS 多次解析一致性", initial == second ? .clean : .observation,
                     initial == second ? "两次解析的地址集合相同，可能命中缓存" : "解析集合变化，负载均衡或网络切换也可导致变化",
                     evidence: evidence)
    }
}
