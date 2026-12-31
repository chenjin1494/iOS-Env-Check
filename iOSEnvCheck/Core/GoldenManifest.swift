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

    // The standalone PNG layout is used only when actool has no iOS runtime.
    static func validResources(_ names: Set<String>) -> Bool {
        let catalogs = Set(CatalogPins.digests.keys)
        if names == catalogs.union(["Assets.car"]) { return true }
        let icons = ["20x20", "29x29", "40x40", "60x60"].flatMap { size in
            [2, 3].map { "AppIcon\(size)@\($0)x.png" }
        }
        return names == catalogs.union(icons).union(["AppIcon76x76@2x.png", "AppIcon83.5x83.5@2x.png", "EnvMark.png"])
    }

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
              validResources(Set(manifest.resourcesSHA256.keys)),
              manifest.resourcesSHA256.values.allSatisfy({ $0.utf8.count == 64 && $0.allSatisfy(\.isHexDigit) }) else { return nil }
        return manifest
    }
}
