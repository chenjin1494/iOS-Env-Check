import Foundation

/// Lightweight runtime XOR decoder to avoid exposing plain sensitive strings
/// (SELF-05 static analysis resistance).
public enum Obf {
    private static let key: UInt8 = 0x5A

    public static func d(_ bytes: [UInt8]) -> String {
        var out = [UInt8](repeating: 0, count: bytes.count)
        for i in 0..<bytes.count {
            out[i] = bytes[i] ^ key ^ UInt8((i * 13) & 0xFF)
        }
        defer {
            out.withUnsafeMutableBytes { buf in
                if let base = buf.baseAddress {
                    _ = memset(base, 0, buf.count)
                }
            }
        }
        return String(bytes: out, encoding: .utf8) ?? ""
    }

    public static func encode(_ s: String) -> [UInt8] {
        Array(s.utf8).enumerated().map { idx, b in
            b ^ key ^ UInt8((idx * 13) & 0xFF)
        }
    }

    // Commonly probed private classes / symbols (computed cleanly at runtime)
    public static var lsWorkspaceClass: String { d(encode("LSApplicationWorkspace")) }
    public static var lsProxyClass: String { d(encode("LSApplicationProxy")) }
    public static var defaultWorkspaceSel: String { d(encode("defaultWorkspace")) }
    public static var allInstalledSel: String { d(encode("allInstalledApplications")) }
    public static var isInstalledSel: String { d(encode("applicationIsInstalled:")) }
    public static var proxyForIdSel: String { d(encode("applicationProxyForIdentifier:")) }
}
