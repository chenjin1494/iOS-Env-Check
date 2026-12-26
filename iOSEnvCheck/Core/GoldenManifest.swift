import Foundation

public struct GoldenManifest: Codable {
    public let schemaVersion: Int
    public let generatedAt: String
    public let executableName: String
    public let textSectionSHA256: String
    public let loadDylibs: [String]
    public let rpaths: [String]
    public let frameworksSHA256: [String: String]
    public let resourcesSHA256: [String: String]
    public let infoPlistPin: [String: String]

    public static func loadFromBundle() -> GoldenManifest? {
        guard let url = Bundle.main.url(forResource: "GoldenManifest", withExtension: "json"),
              let data = try? Data(contentsOf: url) else {
            return nil
        }
        guard let manifest = try? JSONDecoder().decode(GoldenManifest.self, from: data),
              manifest.schemaVersion == 1,
              manifest.executableName == Bundle.main.executableURL?.lastPathComponent,
              !manifest.loadDylibs.isEmpty, !manifest.infoPlistPin.isEmpty,
              manifest.textSectionSHA256.count == 64,
              manifest.textSectionSHA256.allSatisfy(\.isHexDigit),
              Set(manifest.resourcesSHA256.keys).subtracting(["Assets.car"]) == Set(CatalogPins.digests.keys),
              manifest.resourcesSHA256.values.allSatisfy({ $0.utf8.count == 64 && $0.allSatisfy(\.isHexDigit) }) else { return nil }
        return manifest
    }
}
