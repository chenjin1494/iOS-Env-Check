import Foundation

// No device APIs or outbound network calls in host tests.
func env_free(_ pointer: UnsafeMutablePointer<CChar>?) { free(pointer) }
func env_self_canary_json() -> UnsafeMutablePointer<CChar>? { strdup(#"{"passed":true}"#) }
func env_interfaces_audit_json() -> UnsafeMutablePointer<CChar>? { strdup(#"{"interfaces":[]}"#) }
func env_dns_probe_json(_ host: String, _ cancelled: @convention(c) () -> Bool) -> UnsafeMutablePointer<CChar>? {
    fatalError("Disabled or invalid configurations must never issue DNS queries")
}
