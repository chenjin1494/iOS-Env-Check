#include "NativeJSONBuffer.h"
#include "NativeProbes.h"

#include <assert.h>
#include <string.h>

static bool cancelled(void) { return true; }

static void emit(char *json) {
    assert(json != NULL);
    puts(json);
    env_free(json);
}

int main(int argc, char **argv) {
    assert(argc == 1);
    strbuf_t value;
    sb_init(&value);
    sb_append(&value, "{\"sample\":");
    sb_append_json_str(&value, "A\t\"中文\"\\\n");
    sb_append(&value, ",\"long\":\"");
    for (unsigned i = 0; i < 1024; ++i) sb_append(&value, "0123456789abcdef");
    sb_append(&value, "\"}");
    emit(sb_finish(&value));
    strbuf_t other;
    sb_init(&value);
    sb_init(&other);
    sb_invalidate(&other);
    sb_append(&value, other.buf);
    assert(sb_finish(&value) == NULL);
    sb_init(&value);
    sb_append_raw(&value, "x", SIZE_MAX);
    assert(sb_finish(&value) == NULL);

    // Only inspect this process and local capabilities. Literal IP addresses
    // take the numeric fast path and never reach a network resolver.
    emit(env_macho_text_hashes_json(argv[0]));
    emit(env_hardware_sysctl_json());
    emit(env_mounts_audit_json());
    emit(env_clock_snapshot_json());
    assert(env_dns_probe_json("example.invalid", cancelled) == NULL);
    emit(env_dns_probe_json("192.0.2.1", NULL));
    emit(env_dns_probe_json("198.18.0.1", NULL));
    emit(env_dns_probe_json("127.0.0.1", NULL));
    emit(env_dns_probe_json("::1", NULL));
    emit(env_dns_probe_json("fd00::1", NULL));
    return 0;
}
