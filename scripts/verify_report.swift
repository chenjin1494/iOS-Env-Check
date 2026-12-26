#!/usr/bin/env swift
import Foundation
import CryptoKit

// Standalone verifier. Deliberately shares no serialization code with the app.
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
        let contribution: Int
    }
    let schemaVersion, totalScore: Int
    let scanID: UUID
    let results: [Item]
}
func reject(_ reason: String, _ status: Int32 = 1) -> Never {
    FileHandle.standardError.write(Data((reason + "\n").utf8))
    exit(status)
}

guard CommandLine.arguments.count == 2 else { reject("Usage: swift scripts/verify_report.swift report.json") }
do {
    let data = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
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
    let payload = try decoder.decode(Payload.self, from: bytes)
    let groups = [("JB", 12), ("HW", 14), ("RT", 16), ("TS", 7), ("OS", 11),
                  ("NET", 10), ("VM", 13), ("AUTO", 11), ("SELF", 7)]
    let ids = groups.flatMap { category, count in
        (1...count).map { category + String(format: "-%02d", $0) }
    }
    guard payload.schemaVersion == 2, payload.results.map(\.id) == ids,
          payload.results.first(where: { $0.id == "SELF-03" })?.status == "clean",
          payload.results.allSatisfy({ (0...100).contains($0.contribution) }),
          (0...100).contains(payload.totalScore),
          payload.results.reduce(0, { $0 + $1.contribution }) == payload.totalScore else {
        reject("Signed payload is inconsistent")
    }
    print("Verified 101 results, scan \(payload.scanID), score \(payload.totalScore)")
    print("The embedded key verifies payload integrity only. Device identity and key origin are unverified.")
} catch {
    reject("Invalid or unreadable report: \(error.localizedDescription)")
}
