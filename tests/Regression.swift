import Foundation
import CryptoKit

private func expect(_ condition: Bool, _ message: String, line: UInt = #line) {
    guard condition else {
        FileHandle.standardError.write(Data("FAIL at Regression.swift:\(line) \(message)\n".utf8))
        exit(1)
    }
}

private func fails(_ status: CheckStatus, _ body: () throws -> Void, line: UInt = #line) {
    do {
        try body()
        expect(false, "expected \(status)", line: line)
    } catch let e as ProbeError {
        expect(e.status == status, "got \(e.status), expected \(status)", line: line)
    } catch { expect(false, "unexpected error \(error)", line: line) }
}

private func row(_ id: String, _ status: CheckStatus = .clean, _ score: Int = 0,
                 _ strength: SignalStrength = .medium, _ evidence: [String: String] = [:]) -> CheckResult {
    CheckResult(id: id, title: "SECRET-TITLE", category: CheckCatalog.category(id), status: status,
                strength: status == .hit ? strength : .info, score: score, confidence: 0.5, layer: "SECRET-LAYER",
                summary: "SECRET-SUMMARY", evidence: evidence, timestampMs: 0)
}

private let clean = CheckCatalog.ids.map { row($0) }

private func testCoverageAndScoring() {
    let ids = CheckCatalog.ids
    expect(ids.count == 146 && Set(ids).count == 146 && CheckCatalog.priorIDs.count == 136, "catalog")
    expect(AnomalyCategory.allCases.count == 10, "ten categories")
    let full = Coverage(clean)
    expect(full.completed == 146 && full.sufficient && full.completedBitmap == full.returnedBitmap, "full coverage")
    expect(full.completedBitmap == String(repeating: "ff", count: 18) + "03", "stable completed bit order")
    expect(Coverage(Array(clean.reversed())).completedBitmap == full.completedBitmap, "order independence")
    let allSkipped = ids.map { row($0, .skippedOffline) }
    let sc = Coverage(allSkipped)
    expect(sc.completed == 0 && sc.returnedBitmap == full.returnedBitmap && sc.skipped == 146, "skipped")
    expect(sc.completedBitmap != full.completedBitmap && ScoringEngine.assess(allSkipped).level == .incomplete, "all skipped")
    expect(Coverage(Array(clean.dropFirst())).returnedBitmap != Coverage(Array(clean.dropLast())).returnedBitmap, "missing distinct IDs")
    expect(!Coverage(clean + [row("JB-01")]).sufficient && !Coverage(clean + [row("XXX-99")]).validIDs, "duplicate, unexpected")
    expect(ScoringEngine.assess(clean).level == .safe, "clean")
    for id in ids {
        let rows = clean.map { $0.id == id ? row(id, .hit, 35) : $0 }
        let result = ScoringEngine.assess(rows)
        let matching = result.chains.filter { $0.hitIDs.contains(id) }
        expect(matching.count == 1 && matching[0].status != .safe, "\(id) chain")
        expect(result.total == (["SELF-02", "HW-30", "DEV-09", "OS-18", "OS-09"].contains(id) ? 0 : 35), "\(id) score")
        expect(result.chains.reduce(0) { $0 + $1.score } == result.total, "\(id) attribution")
        let gap = clean.map { $0.id == id ? row(id, .errorAPI) : $0 }
        expect(ScoringEngine.assess(gap).level == .incomplete && Coverage(gap).failed == 1, "\(id) API failure")
        let skipped = clean.map { $0.id == id ? row(id, .unavailable) : $0 }
        expect(Coverage(skipped).completed == 145, "\(id) unavailable")
        if CheckCatalog.required.contains(id) {
            expect(ScoringEngine.assess(skipped).level == .incomplete, "\(id) required")
        }
    }
    let dup = [row("AUTO-05", .hit, 55, .strong), row("JB-08", .hit, 75, .critical), row("SELF-02", .hit, 99, .critical)]
    let summary = ScoringEngine.assess(dup)
    expect(summary.total == 75 && summary.results.map(\.contribution) == [0, 75, 0], "deduplicate")
    expect(ScoringEngine.assess([row("JB-05", .hit, 75), row("OS-01", .hit, 80)]).total == 80, "mount evidence")
    let weak = ids.map { row($0, .hit, 10, .weak) }
    expect(ScoringEngine.assess(weak).total == 15, "weak cap")
    let saturated = ScoringEngine.assess(ids.map { row($0, .hit, 60) })
    expect(saturated.total == 100 && saturated.chains.reduce(0) { $0 + $1.score } == 100, "overall cap")
    for (score, level) in [(15, RiskLevel.low), (39, .low), (40, .medium), (79, .medium), (80, .high)] {
        let rows = clean.map { $0.id == "OS-07" ? row($0.id, .hit, score) : $0 }
        expect(ScoringEngine.assess(rows).level == level, "threshold \(score)")
    }
    print("PASS 10 categories, 146 IDs, per-ID chain attribution, gaps, bitmaps, deduplication, caps and thresholds")
}

private func testErrors() throws {
    for invalid in ["", "{", "[]", "{}", "null", #"{"ok":0}"#, #"{"ok":false}"#, #"{"kr":4}"#] {
        fails(.errorAPI) { _ = try NativeJSON.decode(Data(invalid.utf8)) }
    }
    for invalid in [#"{"pages_checked":true}"#, #"{"pages_checked":"0"}"#, #"{"pages_checked":null}"#, #"{"other":0}"#] {
        fails(.errorAPI) { _ = try NativeJSON.decode(Data(invalid.utf8), requiring: ["pages_checked"]) }
    }
    fails(.errorAPI) { _ = try NativeJSON.consume(nil, requiring: []) }
    fails(.sandboxBlocked) { _ = try NativeJSON.decode(Data(#"{"ok":false,"errno":1}"#.utf8)) }
    fails(.unavailable) { try ProbeValidation.requireProtectedData(false) }
    try ProbeValidation.requireProtectedData(true)
    let shared = ProbeSample { try ProbeValidation.mounts(["count": 0, "root_seen": false]) }
    for id in ["JB-05", "OS-01"] {
        let item = CheckResult.run(id, "mount", inputs: [shared]) { row(id, .hit, 80) }
        expect(item.status == .errorAPI && item.score == 0 && item.durationUs != nil, "mount failure \(id)")
    }
    _ = try ProbeValidation.mounts(["count": 1, "root_seen": true, "root_ro": true, "root_snapshot": true, "anomalous_count": 0])
    fails(.sandboxBlocked) { _ = try ProbeValidation.mounts(["root_seen": false, "errno": 1]) }
    fails(.errorAPI) { try ProbeValidation.dns(["gai_ret": -2, "ips": []]) }
    fails(.errorAPI) { try ProbeValidation.dns(["gai_ret": 0, "ips": []]) }
    try ProbeValidation.dns(["gai_ret": 0, "ips": ["192.0.2.1"], "fakeip": false, "private": false, "loopback": false])
    fails(.errorAPI) { try ProbeValidation.text(["disk_ok": false]) }
    let hash = String(repeating: "a", count: 64)
    var text: [String: Any] = ["disk_ok": true, "mem_sha256": hash, "disk_sha256": hash,
        "mem_disk_match": true, "text_writable": false, "text_protection_ok": true, "disk_cryptid": 0]
    try ProbeValidation.text(text)
    text["disk_cryptid"] = 1
    fails(.notApplicable) { try ProbeValidation.text(text) }
    text["disk_sha256"] = String(repeating: "g", count: 64)
    fails(.errorAPI) { try ProbeValidation.text(text) }
    var prior = CheckCatalog.priorIDs.map { row($0) }
    prior[prior.firstIndex { $0.id == "RT-04" }!] = row("RT-04", .errorAPI)
    let checks = SelfIntegrityDetector.runAll(priorResults: prior, config: ScanConfig(), carrier: CarrierProfile())
    expect(checks.map(\.id) == Array(CheckCatalog.ids.suffix(10)), "self IDs")
    expect(checks[1].status == .insufficientData && checks[1].score == 0, "no false contradiction")
    expect(checks[3].status == .insufficientData && checks[5].status == .insufficientData, "self errors")
    expect(checks[4].status == .unavailable && checks[6].status == .notRun && checks[7].status == .clean, "manifest, rules")
    expect(checks.filter { $0.id != "SELF-03" }.allSatisfy { $0.durationUs != nil }, "real row timers")
    let wrongID = CheckResult.run("HW-01", "x") { row("HW-02") }
    expect(wrongID.id == "HW-01" && wrongID.status == .errorAPI, "wrong row guard")
    print("PASS malformed, missing and wrongly typed JSON, mounts, DNS, protected data, code hashes and self checks")
}

private func testNativeSmoke(_ directory: URL) throws {
    let bytes = try Data(contentsOf: directory.appendingPathComponent("smoke.jsonl"))
    let lines = bytes.split(separator: 10).map { Data($0) }
    expect(lines.count == 10, "native smoke results")
    let example = try NativeJSON.decode(lines[0])
    expect(example["sample"] as? String == "A\t\"中文\"\\\n" && (example["long"] as? String)?.count == 16384, "JSON escaping and growth")
    let text = try NativeJSON.decode(lines[1], requiring: ["ok", "disk_ok", "mem_sha256", "disk_sha256",
        "mem_disk_match", "text_writable", "text_protection_ok", "disk_cryptid"])
    try ProbeValidation.text(text)
    expect(text["mem_disk_match"] as? Bool == true && text["text_writable"] as? Bool == false, "host text")
    _ = try NativeJSON.decode(lines[2], requiring: ["hw_machine", "hw_model", "memsize", "ncpu", "osversion",
        "osrelease", "uname_machine", "pagesize", "cachelinesize", "p_cores", "e_cores", "features", "kern_version", "mach_freq_hz"])
    _ = try ProbeValidation.mounts(NativeJSON.decode(lines[3], requiring: ["root_seen", "count", "root_ro", "root_snapshot", "anomalous_count"]))
    _ = try NativeJSON.decode(lines[4], requiring: ["wall_s", "uptime_s", "monotonic_s", "boottime_s"])
    for (index, line) in lines.dropFirst(5).enumerated() {
        let j = try NativeJSON.decode(line, requiring: ["gai_ret", "ips", "fakeip", "loopback", "private"])
        try ProbeValidation.dns(j)
        expect(j["fakeip"] as? Bool == (index == 1), "numeric DNS fake-IP")
        expect(j["loopback"] as? Bool == (index == 2 || index == 3), "numeric DNS loopback")
        expect(j["private"] as? Bool == (index == 4), "IPv6 private classification")
    }
    print("PASS native buffer failure/Unicode, host text hashes, hardware, mounts, clocks, DNS cancellation and numeric addresses")
}

private func testMachO(_ directory: URL) throws {
    func load(_ file: String) throws -> [String: Any] {
        try NativeJSON.decode(Data(contentsOf: directory.appendingPathComponent(file)),
            requiring: ["ok", "has_cs", "superblob_ok", "directory_ok", "expected_pages", "pages_checked",
                        "page_mismatch", "cdhash", "team_id", "load_dylibs", "rpaths", "cms_signers", "cryptid"])
    }
    let unsigned = try load("unsigned.json")
    let signed = try load("signed.json")
    let manifest = try JSONDecoder().decode(GoldenManifest.self, from: Data(contentsOf: directory.appendingPathComponent("manifest.json")))
    expect(GoldenManifest.validResources(Set(manifest.resourcesSHA256.keys)), "packaged UI resources")
    let catalog = Set(CatalogPins.digests.keys).union(["Assets.car"])
    expect(GoldenManifest.validResources(catalog), "compiled asset catalog")
    expect(!GoldenManifest.validResources(catalog.union(["extra.png"])), "unlisted resource")
    expect(!GoldenManifest.validResources(Set(CatalogPins.digests.keys)), "missing UI resources")
    for item in [unsigned, signed] {
        expect(item["load_dylibs"] as? [String] == manifest.loadDylibs, "complete dependency list")
        expect(item["rpaths"] as? [String] == manifest.rpaths, "complete rpaths")
    }
    expect(unsigned["pages_checked"] as? Int == 0 && unsigned["has_cs"] as? Bool == false, "unsigned executable")
    fails(.unavailable) { try ProbeValidation.signature(unsigned) }
    try ProbeValidation.signature(signed)
    expect(signed["page_mismatch"] as? Int == 0, "all pages valid")
    var bad = signed
    bad["pages_checked"] = 0
    fails(.unavailable) { try ProbeValidation.signature(bad) }
    bad.removeValue(forKey: "page_mismatch")
    fails(.errorAPI) { try ProbeValidation.signature(bad) }
    bad = signed
    bad["directory_ok"] = false
    fails(.errorAPI) { try ProbeValidation.signature(bad) }
    bad = signed
    bad["page_mismatch"] = -1
    fails(.errorAPI) { try ProbeValidation.signature(bad) }
    print("PASS Mach-O \(manifest.loadDylibs.count) libraries, unsigned 0 pages, ad hoc \(signed["pages_checked"] ?? "?")/\(signed["expected_pages"] ?? "?") pages")
}

private func testSpecs() {
    for id in ["iPad16,3", "iPad16,4", "iPad16,5", "iPad16,6"] {
        guard let m4 = DeviceSpecs.table[id] else { fatalError("missing M4") }
        expect(m4.matches(ramGiB: 8, cores: 9, performance: 3, efficiency: 6), "M4 8GB")
        expect(m4.matches(ramGiB: 15.6, cores: 10, performance: 4, efficiency: 6), "M4 16GB")
        expect(m4.matches(ramGiB: 16, cores: 10, performance: -1, efficiency: -1), "optional core counts")
        expect(!m4.matches(ramGiB: 16, cores: 9, performance: 3, efficiency: 6), "mixed SKU")
        expect(!m4.matches(ramGiB: 8, cores: 10, performance: 4, efficiency: 6), "mixed SKU")
    }
    for spec in DeviceSpecs.table.values {
        expect(spec.matches(ramGiB: spec.nominalRAMGB[0], cores: spec.cpuCores,
                            performance: spec.pCores, efficiency: spec.eCores), "spec \(spec.machine)")
        expect(spec.displays.allSatisfy { $0.count == 2 }, "screen width/height count")
    }
    expect(DeviceSpecs.table["FuturePhone99,1"] == nil, "unknown model")
    var carrier = CarrierProfile()
    carrier.goldenManifestLoaded = true
    for name in ["代码", "资源与配置", "包内框架", "依赖"] {
        expect(!carrier.goldenManifestMatched, "partial baseline")
        carrier.baselineChecks[name] = .clean
    }
    expect(carrier.goldenManifestMatched, "all baseline components")
    carrier.baselineChecks["依赖"] = .hit
    expect(!carrier.goldenManifestMatched, "dependency drift")
    print("PASS M4 valid and mismatched combinations, \(DeviceSpecs.table.count) model entries, baseline aggregation")
}

private func testStateAndNetwork() throws {
    var q = ScanQueue()
    let first = UUID(), second = UUID(), third = UUID()
    expect(q.request(first), "start")
    expect(!q.request(second) && !q.request(third), "coalesce")
    expect(!q.finish(first) && q.running == third && q.pending == nil, "discard stale")
    expect(!q.finish(second) && q.finish(third), "publish newest")
    expect(q.request(first), "restart")
    q.clear()
    expect(!q.finish(first) && q.running == nil, "discard cancelled")
    let now = Date()
    var window = LocationWindow(start: now.addingTimeInterval(-3))
    expect(!window.accept(now.addingTimeInterval(-4), accuracy: 3, now: now), "cached location")
    expect(!window.accept(now.addingTimeInterval(3), accuracy: 3, now: now), "future location")
    expect(!window.accept(now, accuracy: -1, now: now), "invalid location")
    expect(window.accept(now, accuracy: 10, now: now) && !window.accept(now, accuracy: 10, now: now), "deduplicate")
    expect(!ActiveSample.isFresh(now.addingTimeInterval(-61), now: now), "expired")
    expect(!ActiveSample.isFresh(now.addingTimeInterval(1), now: now), "future")
    let single = OneShot<Int>()
    expect(single.wait(seconds: 0.001) == nil, "explicit timeout")
    single.finish(123)
    single.finish(456)
    expect(single.wait(seconds: 0.1) == 123, "first callback wins")
    var config = ScanConfig()
    fails(.skippedOffline) { _ = try config.httpsTarget() }
    let netIDs = ["NET-02", "NET-04", "NET-05", "NET-06", "NET-08", "NET-10"]
    let offline = NetworkProxyDetector.runAll(config: config, live: nil)
    expect(offline.count == 12 && offline.filter { netIDs.contains($0.id) }.allSatisfy { $0.status == .skippedOffline }, "offline")
    config.optionalServerBaseURL = "invalid-host"
    config.enableNetworkProbes = true
    let invalid = NetworkProxyDetector.runAll(config: config, live: nil)
    expect(invalid.filter { netIDs.contains($0.id) }.allSatisfy { !$0.status.completed }, "invalid backend")
    expect(SelfIntegrityDetector.runAll(priorResults: [], config: config, carrier: CarrierProfile())[6].status == .notRun,
           "rules need service")
    for url in ["http://abc.example.com", "https://", "https://user:pass@example.org",
                "https://example.org?secret", "https://example.org/path#key", "not a URL"] {
        config.optionalServerBaseURL = url
        fails(.errorAPI) { try config.validate() }
    }
    config.optionalServerBaseURL = "https://example.org/path"
    let target = try config.httpsTarget()
    let live = LiveResult(target: target, pin: "", status: .clean, summary: "", details: [:], timestamp: now)
    expect(live.matches(config, now: now) && !live.matches(config, now: now.addingTimeInterval(61)), "TLS TTL")
    config.certificatePin = "xyz"
    fails(.errorAPI) { try config.validate() }
    config.certificatePin = String(repeating: "a", count: 64)
    try config.validate()
    expect(!live.matches(config, now: now), "TLS pin changed")
    config.strictBindingMode = true
    fails(.errorAPI) { try config.validate() }
    config.expectedCDHash = "?"
    fails(.errorAPI) { try config.validate() }
    config.expectedCDHash = "  " + String(repeating: "B", count: 40)
    config.expectedTeamID = "A1B2C3D4E5"
    config.expectedBundleID = "com.example.app"
    try config.normalized().validate()
    expect(config.normalized().bindingFields.count == 3, "three binding values")
    print("PASS pending scans, location freshness, timeouts, offline DNS guard, invalid endpoints, result TTL, binding")
}

private func testExport(_ dir: URL) throws {
    var config = ScanConfig()
    config.expectedBundleID = "SECRET-CONFIG"
    config.certificatePin = "SECRET-PIN"
    config.optionalServerBaseURL = "https://SECRET-URL.example/path"
    var hardware = HardwareSnapshot()
    hardware.mgAnswers = ["SerialNumber": "SECRET-SERIAL", "IDFV": "SECRET-DEVICE"]
    var carrier = CarrierProfile()
    carrier.bundlePath = "/Users/SECRET-PATH"
    carrier.cdHashDisk = "SECRET-CDHASH"
    let items = CheckCatalog.ids.map { row($0, .clean, 0, .info, ["proxy": "https://SECRET-USER:SECRET-PASSWORD@example.org"]) }
    let key = P256.Signing.PrivateKey()
    let signer: (Data) throws -> ReportSignature = { bytes in
        try ReportSignature(publicKey: key.publicKey, signature: key.signature(for: bytes))
    }
    func make(_ available: Bool, _ sign: (Data) throws -> ReportSignature) -> ScanOutcome {
        ReportExporter.finalize(items, scanID: UUID(), config: config, carrier: carrier, hardware: hardware,
                                sharedProbeUs: [:], protectedData: available, signer: sign)
    }
    let result = make(true, signer)
    guard let bytes = result.exportData else { fatalError("missing encoded report") }
    expect(!String(decoding: bytes, as: UTF8.self).contains("SECRET"), "whitelist privacy")
    let decoded = try JSONDecoder().decode(ReportEnvelope.self, from: bytes)
    let signedBytes = Data(decoded.payloadJSON.utf8)
    let body = try JSONDecoder().decode(SharedPayload.self, from: signedBytes)
    expect(decoded.signature?.verifies(signedBytes) == true, "signature")
    expect(decoded.signature?.verifies(signedBytes + Data(" ".utf8)) == false, "altered bytes")
    expect(body.scanID == result.report.scanID && body.results.count == 146 && body.totalScore == result.report.totalScore, "same scan")
    expect(body.results.first { $0.id == "SELF-03" }?.status == .clean, "verified status")
    expect(body.results.first { $0.id == "SELF-03" }?.durationUs == nil, "signing time outside payload")
    expect(result.report.results.first { $0.id == "SELF-03" }?.durationUs != nil, "local signing timed")
    try bytes.write(to: dir.appendingPathComponent("valid.json"))
    let altered = ReportEnvelope(payloadJSON: decoded.payloadJSON + " ", signature: decoded.signature)
    try JSONEncoder().encode(altered).write(to: dir.appendingPathComponent("altered.json"))
    let locked = make(false) { _ in fatalError("must not sign while locked") }
    let failed = make(true) { _ in throw ProbeError("failure", .unavailable) }
    let mismatch = make(true) { _ in try signer(Data("other".utf8)) }
    for outcome in [locked, failed, mismatch] {
        guard let bytes = outcome.exportData else { fatalError("unsigned fallback") }
        let envelope = try JSONDecoder().decode(ReportEnvelope.self, from: bytes)
        let body = try JSONDecoder().decode(SharedPayload.self, from: Data(envelope.payloadJSON.utf8))
        expect(envelope.signature == nil && body.results.first { $0.id == "SELF-03" }?.status != .clean, "not signed")
        expect(outcome.report.coverage.completed == 145 && body.coverage.completed == 145, "coverage after failure")
        try bytes.write(to: dir.appendingPathComponent("no-proof.json"))
    }
    let file = try ExportFiles.write(bytes)
    expect(FileManager.default.fileExists(atPath: file.path), "temporary export exists")
    ExportFiles.remove(file)
    expect(!FileManager.default.fileExists(atPath: file.path), "activity cleanup")
    print("PASS export whitelist, software-key signature, altered bytes, failed signature, locked state and share cleanup")
}

@main
struct Regression {
    static func main() throws {
        let dir = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
        testCoverageAndScoring()
        try testErrors()
        try testNativeSmoke(dir)
        try testMachO(dir)
        testSpecs()
        try testStateAndNetwork()
        try testExport(dir)
    }
}
