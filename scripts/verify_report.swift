#!/usr/bin/env swift
import Foundation
import CryptoKit

// This verifier deliberately shares no decoding or scoring code with the application.
struct Envelope: Decodable {
    struct Proof: Decodable {
        let algorithm, publicKeyX963Base64, signatureBase64: String
    }
    let payloadJSON: String
    let signature: Proof?
}
struct Payload: Decodable {
    struct Item: Decodable {
        let id, status: String
        let score, strength, contribution: Int
    }
    struct Coverage: Decodable {
        let completed, expected, failed, skipped: Int
        let returnedBitmap, completedBitmap: String
        let missing, duplicates, unexpected, requiredGaps: [String]
        let conclusive, observations: Int?
    }
    let schemaVersion, totalScore: Int
    let scanID: UUID
    let generatedAtISO: String
    let results: [Item]
    let coverage: Coverage
}
func reject(_ reason: String, _ status: Int32 = 1) -> Never {
    FileHandle.standardError.write(Data((reason + "\n").utf8))
    exit(status)
}

func bitmap(_ flags: [Bool]) -> String {
    var bytes = [UInt8](repeating: 0, count: (flags.count + 7) / 8)
    for (i, flag) in flags.enumerated() where flag { bytes[i / 8] |= 1 << (i % 8) }
    return bytes.map { String(format: "%02x", $0) }.joined()
}

func validate(_ p: Payload) {
    let groups: [(String, Int)]
    switch p.schemaVersion {
    case 2:
        groups = [("JB", 12), ("HW", 14), ("RT", 16), ("TS", 7), ("OS", 11),
                  ("NET", 10), ("VM", 13), ("AUTO", 11), ("SELF", 7)]
    case 3:
        groups = [("JB", 12), ("HW", 34), ("RT", 17), ("TS", 7), ("OS", 20),
                  ("NET", 12), ("VM", 13), ("AUTO", 11), ("DEV", 10), ("SELF", 10)]
    default: reject("Unknown schema")
    }
    let ids = groups.flatMap { category, count in
        (1...count).map { category + String(format: "-%02d", $0) }
    }
    let complete: Set<String> = ["clean", "hit", "observation", "carrierNote"]
    let known = complete.union(["skippedPermission", "skippedEntitlement", "skippedOffline", "sandboxBlocked",
                                "errorAPI", "notRun", "insufficientData", "unavailable", "notApplicable"])
    let done = p.results.map { complete.contains($0.status) }
    let certain = p.results.filter { $0.status == "clean" || $0.status == "hit" }.count
    var required: Set<String> = ["JB-01", "JB-05", "HW-03", "HW-10", "RT-01", "RT-04", "RT-14",
                                 "RT-15", "RT-16", "TS-05", "OS-01", "SELF-01", "SELF-04", "SELF-06"]
    if p.schemaVersion == 3 { required.formUnion(["HW-15", "SELF-08"]) }
    let gaps = p.results.filter {
        required.contains($0.id) && (p.schemaVersion == 2 ? !complete.contains($0.status) : !["clean", "hit"].contains($0.status))
    }.map(\.id)
    let c = p.coverage
    guard p.results.map(\.id) == ids, c.expected == ids.count, c.missing.isEmpty, c.unexpected.isEmpty,
          c.duplicates.isEmpty, c.requiredGaps == gaps, c.returnedBitmap == bitmap(ids.map { _ in true }),
          c.completed == done.filter({ $0 }).count, c.completedBitmap == bitmap(done),
          c.failed == p.results.filter({ $0.status == "errorAPI" }).count, c.skipped == c.expected - c.completed - c.failed,
          p.schemaVersion == 2 || (c.conclusive == certain && c.observations == c.completed - certain),
          p.results.first(where: { $0.id == "SELF-03" })?.status == "clean",
          p.results.allSatisfy({ known.contains($0.status) && (0...100).contains($0.score) &&
              (0...4).contains($0.strength) && (0...$0.score).contains($0.contribution) &&
              ($0.status == "hit" || $0.contribution == 0) }),
          (0...100).contains(p.totalScore), p.results.reduce(0, { $0 + $1.contribution }) == p.totalScore else {
        reject("Signed payload is inconsistent")
    }
}

let usage = "Usage: swift scripts/verify_report.swift report.json [--max-age seconds] [--seen-dir path] [--key-sha256 hex]"
var args = Array(CommandLine.arguments.dropFirst())
guard !args.isEmpty else { reject(usage) }
let file = args.removeFirst()
var seconds: Int?
var seen: URL?
var trustedKey: String?
while !args.isEmpty {
    guard args.count >= 2 else { reject(usage) }
    let flag = args.removeFirst(), value = args.removeFirst()
    switch flag {
    case "--max-age":
        guard let limit = Int(value), limit > 0, seconds == nil else { reject(usage) }
        seconds = limit
    case "--seen-dir":
        guard seen == nil, !value.isEmpty else { reject(usage) }
        seen = URL(fileURLWithPath: value, isDirectory: true)
    case "--key-sha256":
        guard trustedKey == nil, value.utf8.count == 64, value.allSatisfy({ $0.isASCII && $0.isHexDigit }) else { reject(usage) }
        trustedKey = value.lowercased()
    default: reject(usage)
    }
}

do {
    let data = try Data(contentsOf: URL(fileURLWithPath: file), options: .mappedIfSafe)
    guard data.count <= 2_097_152 else { reject("Report too large") }
    let decoder = JSONDecoder()
    let envelope = try decoder.decode(Envelope.self, from: data)
    guard let proof = envelope.signature else { reject("Unsigned report", 2) }
    guard proof.algorithm == "ECDSA-P256-SHA256-DER",
          let keyBytes = Data(base64Encoded: proof.publicKeyX963Base64),
          let der = Data(base64Encoded: proof.signatureBase64) else { reject("Invalid proof format") }
    let key = try P256.Signing.PublicKey(x963Representation: keyBytes)
    let signature = try P256.Signing.ECDSASignature(derRepresentation: der)
    let bytes = Data(envelope.payloadJSON.utf8)
    guard key.isValidSignature(signature, for: bytes) else { reject("Invalid signature") }
    let fingerprint = SHA256.hash(data: keyBytes).map { String(format: "%02x", $0) }.joined()
    if let trustedKey, trustedKey != fingerprint { reject("Unexpected signing key") }
    let payload = try decoder.decode(Payload.self, from: bytes)
    validate(payload)
    guard let generated = ISO8601DateFormatter().date(from: payload.generatedAtISO) else { reject("Invalid timestamp") }
    let age = Date().timeIntervalSince(generated)
    guard age >= -30, seconds.map({ age <= Double($0) }) ?? true else { reject("Expired or future timestamp") }
    if let seen {
        try FileManager.default.createDirectory(at: seen, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let path = seen.appendingPathComponent(payload.scanID.uuidString)
        // Atomic creation prevents simultaneous verifications from accepting the same scan twice.
        do { try Data(fingerprint.utf8).write(to: path, options: .withoutOverwriting) }
        catch let e as CocoaError where e.code == .fileWriteFileExists { reject("Repeated scan ID") }
    }
    print("Verified \(payload.results.count) rows, scan \(payload.scanID), score \(payload.totalScore)")
    print("Key SHA-256 \(fingerprint) · \(trustedKey == nil ? "embedded key only" : "matches external pin")")
    print("Age limit \(seconds.map(String.init) ?? "not set") · replay checking \(seen == nil ? "off" : "on")")
    print("The signature alone does not establish device identity, key hardware or an uncompromised OS.")
} catch {
    reject("Invalid or unreadable report: \(error.localizedDescription)")
}
