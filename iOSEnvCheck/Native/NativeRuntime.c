#include "NativeProbes.h"
#include "NativeJSONBuffer.h"

#include <dlfcn.h>
#include <errno.h>
#include <execinfo.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <mach-o/dyld_images.h>
#include <mach-o/loader.h>
#include <mach/arm/thread_status.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/vm_map.h>
#include <pthread.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>

#if __has_include(<ptrauth.h>)
#include <ptrauth.h>
#define ENV_STRIP_PTR(p) ((void *)ptrauth_strip((void *)(p), ptrauth_key_asia))
#else
#define ENV_STRIP_PTR(p) ((void *)(p))
#endif

extern char **environ;

static bool g_early_ports_captured = false;
static int  g_early_valid_port_count = 0;
static exception_mask_t g_early_valid_masks = 0;

void env_capture_early_exception_ports(void) {
    if (g_early_ports_captured) return;
    exception_mask_t mask = EXC_MASK_BAD_ACCESS | EXC_MASK_BAD_INSTRUCTION |
                            EXC_MASK_ARITHMETIC | EXC_MASK_SOFTWARE |
                            EXC_MASK_BREAKPOINT;
    exception_mask_t masks[EXC_TYPES_COUNT];
    mach_msg_type_number_t count = EXC_TYPES_COUNT;
    mach_port_t ports[EXC_TYPES_COUNT];
    exception_behavior_t behaviors[EXC_TYPES_COUNT];
    thread_state_flavor_t flavors[EXC_TYPES_COUNT];
    kern_return_t kr = task_get_exception_ports(
        mach_task_self(), mask, masks, &count, ports, behaviors, flavors);
    if (kr == KERN_SUCCESS) {
        g_early_ports_captured = true;
        g_early_valid_port_count = 0;
        g_early_valid_masks = 0;
        for (mach_msg_type_number_t i = 0; i < count; i++) {
            if (MACH_PORT_VALID(ports[i])) {
                g_early_valid_port_count++;
                g_early_valid_masks |= masks[i];
                mach_port_deallocate(mach_task_self(), ports[i]);
            }
        }
    }
}

static bool contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle) return false;
    size_t nl = strlen(needle);
    if (nl == 0) return true;
    for (const char *p = hay; *p; p++) {
        size_t k = 0;
        while (k < nl && p[k]) {
            char a = p[k], b = needle[k];
            if (a >= 'A' && a <= 'Z') a += 32;
            if (b >= 'A' && b <= 'Z') b += 32;
            if (a != b) break;
            k++;
        }
        if (k == nl) return true;
    }
    return false;
}

static const char *kSuspiciousImages[] = {
    "frida", "gadget", "cycript", "substrate", "substitute", "libhooker",
    "ellekit", "tweakinject", "rocketbootstrap", "preferenceloader", "libsandy",
    "choicy", "shadow", "liberty", "flyjb", "abypass", "a-bypass", "hestia",
    "vnodebypass", "libroothide", "libjailbreak", "systemhook", "bfdecrypt",
    "sslkillswitch", "dobby", "fishhook", "flexloader", "revealserver",
    "lookinserver", "monkeydev", "trollfools", "objection", "jbroot-", ".jbroot",
    "libxctestbundleinject", "webdriveragent", "earlgrey", "detox", NULL
};

static bool is_allowed_image_prefix(const char *path, const char *bundle_path) {
    if (!path) return false;
    if (strncmp(path, "/System/Library/", 16) == 0) return true;
    if (strncmp(path, "/usr/lib/", 9) == 0) return true;
    if (strncmp(path, "/System/Cryptexes/", 18) == 0) return true;
    if (strncmp(path, "/private/preboot/Cryptexes/", 27) == 0) return true;
    if (bundle_path && strncmp(path, bundle_path, strlen(bundle_path)) == 0) return true;
    return false;
}

char *env_dyld_audit_json(const char *bundle_path) {
    strbuf_t jb, susp, unwhite, dylib_syms;
    sb_init(&jb);
    sb_init(&susp); sb_append(&susp, "[");
    sb_init(&unwhite); sb_append(&unwhite, "[");
    sb_init(&dylib_syms); sb_append(&dylib_syms, "[");
    bool fs = true, fu = true, fsy = true;

    uint32_t dyld_count = _dyld_image_count();
    bool has_developer_img = false;

    /* Collect ranges for cross-check with TASK_DYLD_INFO */
    for (uint32_t i = 0; i < dyld_count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        if (strncmp(name, "/Developer/", 11) == 0) has_developer_img = true;
        bool is_susp = false;
        for (int k = 0; kSuspiciousImages[k]; k++) {
            if (contains_ci(name, kSuspiciousImages[k])) { is_susp = true; break; }
        }
        if (is_susp) {
            if (!fs) sb_append(&susp, ",");
            fs = false; sb_append_json_str(&susp, name);
        } else if (!is_allowed_image_prefix(name, bundle_path)) {
            if (!fu) sb_append(&unwhite, ",");
            fu = false; sb_append_json_str(&unwhite, name);
        }
    }

    /* Cross-enum via TASK_DYLD_INFO */
    uint32_t task_dyld_count = 0;
    bool task_dyld_ok = false;
    struct task_dyld_info tdi;
    mach_msg_type_number_t tcnt = TASK_DYLD_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_DYLD_INFO, (task_info_t)&tdi, &tcnt) == KERN_SUCCESS &&
        tdi.all_image_info_addr != 0) {
        const struct dyld_all_image_infos *infos =
            (const struct dyld_all_image_infos *)(uintptr_t)tdi.all_image_info_addr;
        if (infos && infos->infoArray) {
            task_dyld_ok = true;
            task_dyld_count = infos->infoArrayCount;
            // Do not walk a second live array while images may be loaded or unloaded.
            if (_dyld_image_count() != dyld_count) task_dyld_ok = false;
        }
    }

    /* Probe hook framework exported symbols */
    static const char *kHookSyms[] = {
        "MSHookFunction", "MSHookMessageEx", "MSFindSymbol",
        "SubHookFunction", "LHHookFunctions", "EKHookFunction",
        "JB_RootPath", "jbclient_process_checkin", NULL
    };
    for (int i = 0; kHookSyms[i]; i++) {
        if (dlsym(RTLD_DEFAULT, kHookSyms[i]) != NULL) {
            if (!fsy) sb_append(&dylib_syms, ",");
            fsy = false; sb_append_json_str(&dylib_syms, kHookSyms[i]);
        }
    }

    sb_append(&susp, "]");
    sb_append(&unwhite, "]");
    sb_append(&dylib_syms, "]");

    bool count_mismatch = (task_dyld_ok && dyld_count != task_dyld_count);
    char head[256];
    snprintf(head, sizeof(head),
             "{\"dyld_count\":%u,\"task_dyld_ok\":%s,\"task_dyld_count\":%u,"
             "\"count_mismatch\":%s,\"has_developer_image\":%s,\"suspicious\":",
             dyld_count, task_dyld_ok ? "true" : "false", task_dyld_count,
             count_mismatch ? "true" : "false", has_developer_img ? "true" : "false");
    sb_append(&jb, head);
    sb_append(&jb, susp.buf);
    sb_append(&jb, ",\"unwhitelisted\":");
    sb_append(&jb, unwhite.buf);
    sb_append(&jb, ",\"hook_symbols\":");
    sb_append(&jb, dylib_syms.buf);
    sb_append(&jb, "}");

    free(susp.buf); free(unwhite.buf); free(dylib_syms.buf);
    return sb_finish(&jb);
}

static bool addr_in_known_dyld_image(vm_address_t addr) {
    uint32_t cnt = _dyld_image_count();
    for (uint32_t i = 0; i < cnt; i++) {
        const struct mach_header_64 *h = (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (!h || h->magic != MH_MAGIC_64) continue;
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        const uint8_t *p = (const uint8_t *)(h + 1);
        for (uint32_t c = 0; c < h->ncmds; c++) {
            const struct load_command *lc = (const struct load_command *)p;
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
                vm_address_t start = (vm_address_t)(seg->vmaddr + (uint64_t)slide);
                vm_address_t end = start + (vm_size_t)seg->vmsize;
                if (addr >= start && addr < end) return true;
            }
            p += lc->cmdsize;
        }
    }
    return false;
}

/* Apple's libobjc maps /usr/lib/libobjc-trampolines.dylib directly outside dyld's
 * image list for imp_implementationWithBlock() trampolines. Verify strict Mach-O
 * invariants (r-x only, MH_DYLIB, exact LC_ID_DYLIB, LC_CODE_SIGNATURE, and no
 * writable __DATA segments) so unlinked malicious dylibs cannot spoof this exemption. */
static bool is_apple_objc_trampolines_image(vm_address_t addr, vm_size_t size) {
    struct mach_header_64 hdr;
    vm_size_t got = 0;
    if (size < sizeof(hdr) || size > (256u * 1024u)) return false;
    if (vm_read_overwrite(mach_task_self(), addr, sizeof(hdr),
                          (vm_address_t)&hdr, &got) != KERN_SUCCESS ||
        got != sizeof(hdr)) {
        return false;
    }
    if (hdr.magic != MH_MAGIC_64 || hdr.filetype != MH_DYLIB ||
        hdr.ncmds == 0 || hdr.ncmds > 64 ||
        hdr.sizeofcmds < sizeof(struct dylib_command) || hdr.sizeofcmds > 8192 ||
        (vm_size_t)(sizeof(hdr) + hdr.sizeofcmds) > size) {
        return false;
    }
    uint8_t cmds[8192];
    got = 0;
    if (vm_read_overwrite(mach_task_self(), addr + sizeof(hdr), hdr.sizeofcmds,
                          (vm_address_t)cmds, &got) != KERN_SUCCESS ||
        got != hdr.sizeofcmds) {
        return false;
    }
    bool has_id = false, has_cs = false, has_text = false;
    uint32_t off = 0;
    for (uint32_t i = 0; i < hdr.ncmds; i++) {
        if (off + sizeof(struct load_command) > hdr.sizeofcmds) return false;
        const struct load_command *lc = (const struct load_command *)(cmds + off);
        if (lc->cmdsize < sizeof(struct load_command) || off + lc->cmdsize > hdr.sizeofcmds) return false;
        if (lc->cmd == LC_ID_DYLIB && lc->cmdsize >= sizeof(struct dylib_command)) {
            const struct dylib_command *dc = (const struct dylib_command *)lc;
            uint32_t noff = dc->dylib.name.offset;
            if (noff >= sizeof(struct dylib_command) && noff < lc->cmdsize) {
                size_t maxn = lc->cmdsize - noff;
                const char *name = (const char *)(cmds + off + noff);
                static const char kExpected[] = "/usr/lib/libobjc-trampolines.dylib";
                if (strnlen(name, maxn) == sizeof(kExpected) - 1 &&
                    memcmp(name, kExpected, sizeof(kExpected) - 1) == 0) {
                    has_id = true;
                }
            }
        } else if (lc->cmd == LC_CODE_SIGNATURE && lc->cmdsize >= sizeof(struct linkedit_data_command)) {
            const struct linkedit_data_command *cs = (const struct linkedit_data_command *)lc;
            if (cs->datasize > 0) has_cs = true;
        } else if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strncmp(seg->segname, "__TEXT", 16) == 0) {
                if (seg->vmsize == 0 || seg->vmsize > (256u * 1024u)) return false;
                if (seg->initprot != (VM_PROT_READ | VM_PROT_EXECUTE)) return false;
                has_text = true;
            } else if (strncmp(seg->segname, "__LINKEDIT", 16) == 0) {
                /* Expected read-only linkedit segment. */
            } else {
                return false;
            }
        }
        off += lc->cmdsize;
    }
    return has_id && has_cs && has_text;
}

char *env_vm_region_scan_json(void) {
    strbuf_t jb;
    sb_init(&jb);
    int rwx_count = 0, anon_rx_count = 0, hidden_macho_count = 0, known_trampoline_count = 0;
    vm_address_t addr = 0;
    vm_size_t size = 0;
    natural_t depth = 0;
    int iterations = 0, regions = 0;
    bool complete = false;
    while (iterations++ < 8192) {
        vm_region_submap_info_data_64_t info;
        mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
        kern_return_t kr = vm_region_recurse_64(
            mach_task_self(), &addr, &size, &depth,
            (vm_region_recurse_info_t)&info, &count);
        if (kr != KERN_SUCCESS) {
            complete = kr == KERN_INVALID_ADDRESS;
            break;
        }
        if (info.is_submap) { depth++; continue; }
        regions++;

        bool is_exec = (info.protection & VM_PROT_EXECUTE) != 0;
        bool is_write = (info.protection & VM_PROT_WRITE) != 0;
        bool is_read = (info.protection & VM_PROT_READ) != 0;

        if (is_exec && is_write) rwx_count++;
        if (is_exec && !addr_in_known_dyld_image(addr)) {
            Dl_info dli;
            if (dladdr((void *)addr, &dli) == 0) {
                bool is_known_trampoline = false;
                /* Inspect page start for hidden Mach-O magic only when readable */
                if (is_read && size >= sizeof(uint32_t)) {
                    uint32_t m = 0;
                    vm_size_t read_size = 0;
                    if (vm_read_overwrite(mach_task_self(), addr, sizeof(m),
                                               (vm_address_t)&m, &read_size) == KERN_SUCCESS &&
                        read_size == sizeof(m) && m == MH_MAGIC_64) {
                        if (!is_write && is_apple_objc_trampolines_image(addr, size)) {
                            is_known_trampoline = true;
                            known_trampoline_count++;
                        } else {
                            hidden_macho_count++;
                        }
                    }
                }
                if (!is_known_trampoline) anon_rx_count++;
            }
        }
        if (addr + size <= addr) break;
        addr += size;
    }

    char out[256];
    snprintf(out, sizeof(out),
             "{\"rwx_regions\":%d,\"anon_rx_regions\":%d,\"hidden_macho_count\":%d,"
             "\"known_trampoline_regions\":%d,\"scanned\":%d,\"complete\":%s}",
             rwx_count, anon_rx_count, hidden_macho_count, known_trampoline_count,
             regions, complete ? "true" : "false");
    sb_append(&jb, out);
    return sb_finish(&jb);
}

static bool looks_like_arm64_trampoline(const void *raw_fn) {
#if defined(__arm64__)
    const uint32_t *insns = (const uint32_t *)ENV_STRIP_PTR(raw_fn);
    if (!insns) return false;
    uint32_t i0 = insns[0], i1 = insns[1];
    /* Classic Frida / Substrate / Dobby absolute trampoline:
     *   LDR X16, #8 (0x58000050) ; BR X16 (0xD61F0200)
     *   LDR X17, #8 (0x58000051) ; BR X17 (0xD61F0220)
     */
    if (i0 == 0x58000050u && i1 == 0xD61F0200u) return true;
    if (i0 == 0x58000051u && i1 == 0xD61F0220u) return true;
    /* Unconditional branch at first instruction: B <imm26> (0x14xxxxxx..0x17xxxxxx) */
    if ((i0 & 0xFC000000u) == 0x14000000u) {
        int32_t imm26 = (int32_t)(i0 & 0x03FFFFFFu);
        if (imm26 & 0x02000000) imm26 |= (int32_t)0xFC000000u;
        intptr_t target = (intptr_t)insns + ((intptr_t)imm26 << 2);
        Dl_info src_info, dst_info;
        if (dladdr((void *)insns, &src_info) && dladdr((void *)target, &dst_info)) {
            if (src_info.dli_fname && dst_info.dli_fname &&
                strcmp(src_info.dli_fname, dst_info.dli_fname) != 0 &&
                strncmp(dst_info.dli_fname, "/usr/lib/system/", 16) != 0) {
                return true;
            }
        }
    }
    /* Skip leading PACIBSP (0xD503237F) or BTI c (0xD503245F) and check next pair */
    if (i0 == 0xD503237Fu || i0 == 0xD503245Fu) {
        uint32_t j1 = insns[1], j2 = insns[2];
        if (j1 == 0x58000050u && j2 == 0xD61F0200u) return true;
        if (j1 == 0x58000051u && j2 == 0xD61F0220u) return true;
    }
#else
    (void)raw_fn;
#endif
    return false;
}

char *env_function_hooks_audit_json(void) {
    static const char *kSyms[] = {
        "open", "openat", "stat", "lstat", "access", "dlopen", "dlsym",
        "sysctl", "sysctlbyname", "ptrace", "fork", "getppid", "getfsstat",
        "getifaddrs", "objc_msgSend", "SecTrustEvaluateWithError", "CC_SHA256",
        "CFNetworkCopySystemProxySettings", NULL
    };

    strbuf_t jb, hits;
    sb_init(&jb);
    sb_init(&hits);
    sb_append(&hits, "[");
    bool first = true;
    int checked = 0, suspicious = 0;

    for (int i = 0; kSyms[i]; i++) {
        void *addr = dlsym(RTLD_DEFAULT, kSyms[i]);
        if (!addr) continue;
        checked++;
        void *stripped = ENV_STRIP_PTR(addr);
        Dl_info info;
        memset(&info, 0, sizeof(info));
        int ok = dladdr(stripped, &info);
        bool bad_img = (ok == 0 || !info.dli_fname ||
                        (strncmp(info.dli_fname, "/usr/lib/", 9) != 0 &&
                         strncmp(info.dli_fname, "/System/Library/", 16) != 0 &&
                         strncmp(info.dli_fname, "/System/Cryptexes/", 18) != 0));
        bool tramp = looks_like_arm64_trampoline(stripped);
        if (bad_img || tramp) {
            suspicious++;
            if (!first) sb_append(&hits, ",");
            first = false;
            sb_append(&hits, "{\"sym\":"); sb_append_json_str(&hits, kSyms[i]);
            sb_append(&hits, ",\"image\":"); sb_append_json_str(&hits, info.dli_fname ? info.dli_fname : "<anon>");
            sb_append(&hits, tramp ? ",\"trampoline\":true" : ",\"trampoline\":false");
            sb_append(&hits, bad_img ? ",\"bad_image\":true}" : ",\"bad_image\":false}");
        }
    }
    sb_append(&hits, "]");

    char head[128];
    snprintf(head, sizeof(head), "{\"checked\":%d,\"suspicious\":%d,\"hits\":", checked, suspicious);
    sb_append(&jb, head);
    sb_append(&jb, hits.buf);
    sb_append(&jb, "}");
    free(hits.buf);
    return sb_finish(&jb);
}

char *env_environ_scan_json(void) {
    static const char *kBadKeys[] = {
        "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH",
        "DYLD_FALLBACK_LIBRARY_PATH", "DYLD_PRINT_LIBRARIES",
        "JB_ROOT_PATH", "JBROOT", "ROOTHIDE", "_MSSafeMode", "_SafeMode",
        "THEOS", "PROCURSUS", "SSH_CLIENT", "SSH_CONNECTION",
        "_XCT_", "XCTestConfigurationFilePath", "XCTestSessionIdentifier",
        "USE_PORT", "MJPEG_SERVER_PORT",
        "SIMULATOR_DEVICE_NAME", "SIMULATOR_ROOT", "SIMULATOR_RUNTIME_VERSION",
        "SIMULATOR_UDID", "SIMULATOR_HOST_HOME",
        "OS_ACTIVITY_DT_MODE", "__XCODE_BUILT_PRODUCTS_DIR_PATHS",
        "http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY",
        "all_proxy", "ALL_PROXY", NULL
    };

    strbuf_t jb, found;
    sb_init(&jb);
    sb_init(&found);
    sb_append(&found, "[");
    bool first = true;
    int hit_count = 0;

    if (environ) {
        for (char **e = environ; *e; e++) {
            const char *entry = *e;
            bool match = false;
            for (int k = 0; kBadKeys[k]; k++) {
                size_t kl = strlen(kBadKeys[k]);
                if (strncmp(entry, kBadKeys[k], kl) == 0 && (entry[kl] == '=' || kBadKeys[k][kl - 1] == '_')) {
                    match = true; break;
                }
            }
            if (!match && (contains_ci(entry, "jbroot-") || contains_ci(entry, ".jbroot") ||
                           contains_ci(entry, "/var/jb") || contains_ci(entry, "/opt/procursus"))) {
                match = true;
            }
            if (!match && strncmp(entry, "PATH=", 5) == 0) {
                const char *pv = entry + 5;
                if (strstr(pv, "/var/jb") || strstr(pv, "/opt/procursus") || strstr(pv, "/usr/local/bin")) {
                    match = true;
                }
            }
            if (match) {
                hit_count++;
                if (hit_count <= 40) {
                    if (!first) sb_append(&found, ",");
                    first = false; sb_append_json_str(&found, entry);
                }
            }
        }
    }
    sb_append(&found, "]");

    char head[64];
    snprintf(head, sizeof(head), "{\"hit_count\":%d,\"entries\":", hit_count);
    sb_append(&jb, head);
    sb_append(&jb, found.buf);
    sb_append(&jb, "}");
    free(found.buf);
    return sb_finish(&jb);
}

char *env_fork_spawn_probe_json(void) {
    errno = 0;
    pid_t pid = fork();
    int fork_errno = (pid < 0) ? errno : 0;
    bool fork_ok = false;
    if (pid == 0) {
        _exit(0);
    } else if (pid > 0) {
        int st = 0;
        waitpid(pid, &st, 0);
        fork_ok = true;
    }

    int raw_fork_errno = 0;
    int64_t raw_pid = env_raw_fork_probe(&raw_fork_errno);
    bool raw_fork_ok = false;
    if (raw_pid > 0) {
        int st = 0;
        waitpid((pid_t)raw_pid, &st, 0);
        raw_fork_ok = true;
    }

    pid_t spid = -1;
    char *argv[] = { (char *)"/usr/bin/true", NULL };
    int spawn_ret = posix_spawn(&spid, "/usr/bin/true", NULL, NULL, argv, NULL);
    bool spawn_ok = false;
    if (spawn_ret == 0 && spid > 0) {
        int st = 0;
        waitpid(spid, &st, 0);
        spawn_ok = true;
    }

    char *out = (char *)malloc(512);
    if (!out) return NULL;
    snprintf(out, 512,
             "{\"fork_ok\":%s,\"fork_errno\":%d,"
             "\"raw_fork_ok\":%s,\"raw_fork_errno\":%d,"
             "\"spawn_ok\":%s,\"spawn_ret\":%d}",
             fork_ok ? "true" : "false", fork_errno,
             raw_fork_ok ? "true" : "false", raw_fork_errno,
             spawn_ok ? "true" : "false", spawn_ret);
    return out;
}

char *env_debugger_audit_json(void) {
    struct kinfo_proc kp_libc, kp_raw;
    memset(&kp_libc, 0, sizeof(kp_libc));
    memset(&kp_raw, 0, sizeof(kp_raw));
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid() };
    size_t sz1 = sizeof(kp_libc), sz2 = sizeof(kp_raw);
    int r1 = sysctl(mib, 4, &kp_libc, &sz1, NULL, 0);
    int raw_err = 0;
    int64_t r2 = env_raw_sysctl(mib, 4, &kp_raw, &sz2, NULL, 0, &raw_err);

    bool traced_libc = (r1 == 0) && ((kp_libc.kp_proc.p_flag & P_TRACED) != 0);
    bool traced_raw = (r2 == 0) && ((kp_raw.kp_proc.p_flag & P_TRACED) != 0);
    bool flag_mismatch = (r1 == 0 && r2 == 0 && traced_libc != traced_raw);

    pid_t ppid = getppid();
    int ppid_err = 0;
    int64_t raw_ppid = env_raw_getppid(&ppid_err);

    int tty0 = isatty(STDIN_FILENO);
    int tty1 = isatty(STDOUT_FILENO);
    int tty2 = isatty(STDERR_FILENO);

    char *out = (char *)malloc(512);
    if (!out) return NULL;
    snprintf(out, 512,
             "{\"ok\":%s,\"traced_libc\":%s,\"traced_raw\":%s,\"flag_mismatch\":%s,"
             "\"libc_p_flag\":%u,\"raw_p_flag\":%u,"
             "\"ppid\":%d,\"raw_ppid\":%lld,\"isatty\":%s}",
             (r1 == 0 || r2 == 0) ? "true" : "false",
             traced_libc ? "true" : "false",
             traced_raw ? "true" : "false",
             flag_mismatch ? "true" : "false",
             (unsigned)kp_libc.kp_proc.p_flag,
             (unsigned)kp_raw.kp_proc.p_flag,
             (int)ppid, (long long)raw_ppid,
             (tty0 || tty1 || tty2) ? "true" : "false");
    return out;
}

char *env_exception_ports_audit_json(void) {
    exception_mask_t mask = EXC_MASK_BAD_ACCESS | EXC_MASK_BAD_INSTRUCTION |
                            EXC_MASK_ARITHMETIC | EXC_MASK_SOFTWARE |
                            EXC_MASK_BREAKPOINT;
    exception_mask_t masks[EXC_TYPES_COUNT];
    mach_msg_type_number_t count = EXC_TYPES_COUNT;
    mach_port_t ports[EXC_TYPES_COUNT];
    exception_behavior_t behaviors[EXC_TYPES_COUNT];
    thread_state_flavor_t flavors[EXC_TYPES_COUNT];

    int valid_count = 0;
    exception_mask_t valid_masks = 0;
    kern_return_t kr = task_get_exception_ports(
        mach_task_self(), mask, masks, &count, ports, behaviors, flavors);
    if (kr == KERN_SUCCESS) {
        for (mach_msg_type_number_t i = 0; i < count; i++) {
            if (MACH_PORT_VALID(ports[i])) {
                valid_count++;
                valid_masks |= masks[i];
                mach_port_deallocate(mach_task_self(), ports[i]);
            }
        }
    }

    char *out = (char *)malloc(256);
    if (!out) return NULL;
    snprintf(out, 256,
             "{\"kr\":%d,\"valid_count\":%d,\"valid_masks\":%u,"
             "\"early_captured\":%s,\"early_valid_count\":%d,\"early_valid_masks\":%u}",
             (int)kr, valid_count, (unsigned)valid_masks,
             g_early_ports_captured ? "true" : "false",
             g_early_valid_port_count, (unsigned)g_early_valid_masks);
    return out;
}

char *env_hardware_breakpoints_audit_json(void) {
    thread_act_array_t threads = NULL;
    mach_msg_type_number_t thread_count = 0;
    int active_bvr = 0, active_wvr = 0, read_count = 0;
    kern_return_t kr = task_threads(mach_task_self(), &threads, &thread_count);
    if (kr == KERN_SUCCESS && threads) {
#if defined(__arm64__)
        for (mach_msg_type_number_t i = 0; i < thread_count; i++) {
            arm_debug_state64_t dbg;
            memset(&dbg, 0, sizeof(dbg));
            mach_msg_type_number_t cnt = ARM_DEBUG_STATE64_COUNT;
            if (thread_get_state(threads[i], ARM_DEBUG_STATE64, (thread_state_t)&dbg, &cnt) == KERN_SUCCESS) {
                read_count++;
                for (int r = 0; r < 16; r++) {
                    if (dbg.__bvr[r] != 0 || dbg.__bcr[r] != 0) active_bvr++;
                    if (dbg.__wvr[r] != 0 || dbg.__wcr[r] != 0) active_wvr++;
                }
            }
            mach_port_deallocate(mach_task_self(), threads[i]);
        }
#else
        for (mach_msg_type_number_t i = 0; i < thread_count; i++) {
            mach_port_deallocate(mach_task_self(), threads[i]);
        }
#endif
        vm_deallocate(mach_task_self(), (vm_address_t)threads, thread_count * sizeof(thread_act_t));
    }

    char *out = (char *)malloc(192);
    if (!out) return NULL;
    snprintf(out, 192,
             "{\"kr\":%d,\"thread_count\":%u,\"read_count\":%d,\"active_bvr\":%d,\"active_wvr\":%d}",
             (int)kr, (unsigned)thread_count, read_count, active_bvr, active_wvr);
    return out;
}

char *env_threads_stack_fds_audit_json(void) {
    static const char *kBadThreads[] = {
        "gum-js-loop", "gmain", "pool-frida", "gdbus", "linjector", "frida-gadget", "cycript", NULL
    };
    static const char *kBadFDs[] = {
        "frida", "linjector", "re.frida", "cycript", "substrate", "ellekit", "jbroot-", NULL
    };

    strbuf_t jb, bad_threads, bad_fds;
    sb_init(&jb);
    sb_init(&bad_threads); sb_append(&bad_threads, "[");
    sb_init(&bad_fds); sb_append(&bad_fds, "[");
    bool ft = true, ff = true;

    thread_act_array_t threads = NULL;
    mach_msg_type_number_t tcount = 0;
    if (task_threads(mach_task_self(), &threads, &tcount) == KERN_SUCCESS && threads) {
        for (mach_msg_type_number_t i = 0; i < tcount; i++) {
            pthread_t pt = pthread_from_mach_thread_np(threads[i]);
            if (pt) {
                char tname[128] = {0};
                if (pthread_getname_np(pt, tname, sizeof(tname)) == 0 && tname[0] != '\0') {
                    for (int k = 0; kBadThreads[k]; k++) {
                        if (contains_ci(tname, kBadThreads[k])) {
                            if (!ft) sb_append(&bad_threads, ",");
                            ft = false; sb_append_json_str(&bad_threads, tname);
                            break;
                        }
                    }
                }
            }
            mach_port_deallocate(mach_task_self(), threads[i]);
        }
        vm_deallocate(mach_task_self(), (vm_address_t)threads, tcount * sizeof(thread_act_t));
    }

    int bad_stack_frames = 0;
    void *frames[32];
    int nframes = backtrace(frames, 32);
    for (int i = 0; i < nframes; i++) {
        Dl_info info;
        if (dladdr(ENV_STRIP_PTR(frames[i]), &info) == 0 || !info.dli_fname) {
            bad_stack_frames++;
        } else {
            for (int k = 0; kSuspiciousImages[k]; k++) {
                if (contains_ci(info.dli_fname, kSuspiciousImages[k])) { bad_stack_frames++; break; }
            }
        }
    }

    for (int fd = 0; fd < 128; fd++) {
        if (fcntl(fd, F_GETFD) == -1) continue;
        char fpath[PATH_MAX] = {0};
        if (fcntl(fd, F_GETPATH, fpath) == 0 && fpath[0] != '\0') {
            for (int k = 0; kBadFDs[k]; k++) {
                if (contains_ci(fpath, kBadFDs[k])) {
                    if (!ff) sb_append(&bad_fds, ",");
                    ff = false; sb_append_json_str(&bad_fds, fpath);
                    break;
                }
            }
        }
    }

    sb_append(&bad_threads, "]");
    sb_append(&bad_fds, "]");

    char head[128];
    snprintf(head, sizeof(head), "{\"thread_count\":%u,\"bad_stack_frames\":%d,\"bad_threads\":",
             (unsigned)tcount, bad_stack_frames);
    sb_append(&jb, head);
    sb_append(&jb, bad_threads.buf);
    sb_append(&jb, ",\"bad_fds\":");
    sb_append(&jb, bad_fds.buf);
    sb_append(&jb, "}");
    free(bad_threads.buf); free(bad_fds.buf);
    return sb_finish(&jb);
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

char *env_timing_benchmark_json(void) {
    mach_timebase_info_data_t tb;
    mach_timebase_info(&tb);
    uint64_t samples[5];
    volatile uint64_t sink = 0;

    for (int r = 0; r < 5; r++) {
        uint64_t t0 = mach_absolute_time();
        uint64_t x = 0x9e3779b97f4a7c15ULL ^ (uint64_t)r;
        for (int i = 0; i < 4000; i++) {
            x ^= (x << 13);
            x ^= (x >> 7);
            x ^= (x << 17);
            x += 0x517cc1b727220a95ULL;
        }
        sink = x;
        uint64_t t1 = mach_absolute_time();
        samples[r] = (uint64_t)((__uint128_t)(t1 - t0) * tb.numer / (tb.denom ? tb.denom : 1));
    }
    (void)sink;
    qsort(samples, 5, sizeof(uint64_t), cmp_u64);
    uint64_t median_ns = samples[2];
    uint64_t max_ns = samples[4];
    uint64_t min_ns = samples[0];

    char *out = (char *)malloc(256);
    if (!out) return NULL;
    snprintf(out, 256,
             "{\"median_ns\":%llu,\"min_ns\":%llu,\"max_ns\":%llu,\"ratio_max_min\":%.2f}",
             (unsigned long long)median_ns,
             (unsigned long long)min_ns,
             (unsigned long long)max_ns,
             min_ns > 0 ? (double)max_ns / (double)min_ns : 0.0);
    return out;
}

char *env_csops_audit_json(void) {
    pid_t pid = getpid();
    uint32_t libc_status = 0, raw_status = 0;
    int libc_st_err = 0, raw_st_err = 0;
    int lr = env_libc_csops(pid, ENV_CS_OPS_STATUS, &libc_status, sizeof(libc_status), &libc_st_err);
    int64_t rr = env_raw_csops(pid, ENV_CS_OPS_STATUS, &raw_status, sizeof(raw_status), &raw_st_err);

    uint8_t cdhash[20] = {0};
    int cd_err = 0;
    int64_t cdr = env_raw_csops(pid, ENV_CS_OPS_CDHASH, cdhash, sizeof(cdhash), &cd_err);
    char cd_hex[41] = {0};
    if (cdr == 0) {
        static const char hx[] = "0123456789abcdef";
        for (int i = 0; i < 20; i++) {
            cd_hex[i * 2] = hx[(cdhash[i] >> 4) & 0xf];
            cd_hex[i * 2 + 1] = hx[cdhash[i] & 0xf];
        }
        cd_hex[40] = '\0';
    }

    size_t ent_cap = 65536;
    uint8_t *ent_buf = (uint8_t *)calloc(1, ent_cap);
    int ent_err = 0;
    int64_t entr = -1;
    const char *ent_xml = "";
    if (ent_buf) {
        entr = env_raw_csops(pid, ENV_CS_OPS_ENTITLEMENTS_BLOB, ent_buf, ent_cap - 1, &ent_err);
        if (entr == 0) {
            /* Skip 8-byte big-endian generic blob header (magic + length) */
            ent_xml = (const char *)(ent_buf + 8);
        }
    }

    strbuf_t jb;
    sb_init(&jb);
    bool mismatch = (lr == 0 && rr == 0 && libc_status != raw_status);
    char head[512];
    snprintf(head, sizeof(head),
             "{\"libc_ok\":%s,\"libc_status\":%u,\"raw_ok\":%s,\"raw_status\":%u,"
             "\"raw_err\":%d,\"mismatch\":%s,\"cdhash_ok\":%s,\"cdhash\":\"%s\","
             "\"ent_ok\":%s,\"ent_xml\":",
             lr == 0 ? "true" : "false", libc_status,
             rr == 0 ? "true" : "false", raw_status,
             raw_st_err, mismatch ? "true" : "false",
             cdr == 0 ? "true" : "false", cd_hex,
             entr == 0 ? "true" : "false");
    sb_append(&jb, head);
    sb_append_json_str(&jb, ent_xml);
    sb_append(&jb, "}");
    if (ent_buf) free(ent_buf);
    return sb_finish(&jb);
}

char *env_self_canary_json(void) {
    char fake_path[128];
    snprintf(fake_path, sizeof(fake_path), "/tmp/__never_exists_%d_%llu", getpid(), (unsigned long long)mach_absolute_time());

    errno = 0;
    int acc = access(fake_path, F_OK);
    int acc_err = (acc == 0) ? 0 : errno;
    int raw_err = 0;
    int64_t raw_acc = env_raw_access(fake_path, F_OK, &raw_err);

    /* Confirm self detection symbol resolves inside main app binary */
    Dl_info self_info;
    memset(&self_info, 0, sizeof(self_info));
    void *probe_fn = ENV_STRIP_PTR((void *)env_self_canary_json);
    dladdr(probe_fn, &self_info);
    const char *main_img = _dyld_get_image_name(0);
    bool self_in_main = (self_info.dli_fname && main_img && strcmp(self_info.dli_fname, main_img) == 0);
    bool tramp = looks_like_arm64_trampoline(probe_fn);

    bool canary_passed = (acc == -1 && raw_acc == -1 &&
                          (acc_err == ENOENT || acc_err == EPERM) &&
                          acc_err == raw_err && self_in_main && !tramp);

    char *out = (char *)malloc(512);
    if (!out) return NULL;
    snprintf(out, 512,
             "{\"passed\":%s,\"libc_acc\":%d,\"libc_errno\":%d,"
             "\"raw_acc\":%lld,\"raw_errno\":%d,"
             "\"self_in_main\":%s,\"self_trampoline\":%s}",
             canary_passed ? "true" : "false",
             acc, acc_err, (long long)raw_acc, raw_err,
             self_in_main ? "true" : "false", tramp ? "true" : "false");
    return out;
}
