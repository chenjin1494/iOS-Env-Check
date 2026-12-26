#include "NativeProbes.h"
#include "NativeJSONBuffer.h"

#include <CoreFoundation/CoreFoundation.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <TargetConditionals.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#if __has_include(<ptrauth.h>)
#include <ptrauth.h>
#define ENV_STRIP_PTR(p) ((void *)ptrauth_strip((void *)(p), ptrauth_key_asia))
#else
#define ENV_STRIP_PTR(p) ((void *)(p))
#endif

static int sysctl_str(const char *key, char *out, size_t cap) {
    size_t sz = cap - 1;
    out[0] = '\0';
    int r = sysctlbyname(key, out, &sz, NULL, 0);
    if (r == 0) out[sz < cap ? sz : cap - 1] = '\0';
    else out[0] = '\0';
    return r;
}

static int sysctl_u64(const char *key, uint64_t *out) {
    uint64_t v = 0;
    size_t sz = sizeof(v);
    int r = sysctlbyname(key, &v, &sz, NULL, 0);
    if (r == 0) {
        if (sz == sizeof(uint32_t)) v &= UINT32_MAX;
        *out = v;
    }
    return r;
}

static int sysctl_i32(const char *key, int32_t *out) {
    int32_t v = 0;
    size_t sz = sizeof(v);
    int r = sysctlbyname(key, &v, &sz, NULL, 0);
    if (r == 0) *out = v;
    return r;
}

char *env_hardware_sysctl_json(void) {
    char machine[128], model[128], osversion[64], osrelease[64], kernver[512];
    sysctl_str("hw.machine", machine, sizeof(machine));
    sysctl_str("hw.model", model, sizeof(model));
    sysctl_str("kern.osversion", osversion, sizeof(osversion));
    sysctl_str("kern.osrelease", osrelease, sizeof(osrelease));
    sysctl_str("kern.version", kernver, sizeof(kernver));

    struct utsname uts;
    memset(&uts, 0, sizeof(uts));
    uname(&uts);

    uint64_t memsize = 0, cacheline = 0, l1i = 0, l1d = 0, l2 = 0, pagesize = 0;
    int32_t ncpu = 0, phys_cpu = 0, log_cpu = 0, p_cores = -1, e_cores = -1;
    int32_t cputype = 0, cpusubtype = 0, hv_present = -1;
    int hv_r = sysctl_i32("kern.hv_vmm_present", &hv_present);

    sysctl_u64("hw.memsize", &memsize);
    sysctl_u64("hw.cachelinesize", &cacheline);
    sysctl_u64("hw.l1icachesize", &l1i);
    sysctl_u64("hw.l1dcachesize", &l1d);
    sysctl_u64("hw.l2cachesize", &l2);
    sysctl_u64("hw.pagesize", &pagesize);
    sysctl_i32("hw.ncpu", &ncpu);
    sysctl_i32("hw.physicalcpu", &phys_cpu);
    sysctl_i32("hw.logicalcpu", &log_cpu);
    sysctl_i32("hw.perflevel0.physicalcpu", &p_cores);
    sysctl_i32("hw.perflevel1.physicalcpu", &e_cores);
    sysctl_i32("hw.cputype", &cputype);
    sysctl_i32("hw.cpusubtype", &cpusubtype);

    static const char *kOptFeats[] = {
        "hw.optional.arm.FEAT_PAUTH", "hw.optional.arm.FEAT_BTI",
        "hw.optional.arm.FEAT_AES", "hw.optional.arm.FEAT_SHA1",
        "hw.optional.arm.FEAT_SHA256", "hw.optional.arm.FEAT_SHA3",
        "hw.optional.arm.FEAT_FP16", "hw.optional.arm.FEAT_BF16",
        "hw.optional.arm.FEAT_DotProd", "hw.optional.armv8_crc32",
        "hw.optional.neon", NULL
    };

    strbuf_t hb, feats;
    sb_init(&hb);
    sb_init(&feats);
    sb_append(&feats, "{");
    bool ff = true;
    for (int i = 0; kOptFeats[i]; i++) {
        int32_t val = 0;
        if (sysctl_i32(kOptFeats[i], &val) == 0) {
            if (!ff) sb_append(&feats, ",");
            ff = false;
            sb_append_json_str(&feats, kOptFeats[i]);
            char vbuf[16];
            snprintf(vbuf, sizeof(vbuf), ":%d", val);
            sb_append(&feats, vbuf);
        }
    }
    sb_append(&feats, "}");

    mach_timebase_info_data_t tb = {0};
    mach_timebase_info(&tb);
    double mach_freq_hz = (tb.numer > 0) ? (1e9 * (double)tb.denom / (double)tb.numer) : 0.0;

    sb_append(&hb, "{");
    sb_append(&hb, "\"hw_machine\":"); sb_append_json_str(&hb, machine);
    sb_append(&hb, ",\"hw_model\":"); sb_append_json_str(&hb, model);
    sb_append(&hb, ",\"uname_sysname\":"); sb_append_json_str(&hb, uts.sysname);
    sb_append(&hb, ",\"uname_machine\":"); sb_append_json_str(&hb, uts.machine);
    sb_append(&hb, ",\"uname_release\":"); sb_append_json_str(&hb, uts.release);
    sb_append(&hb, ",\"uname_version\":"); sb_append_json_str(&hb, uts.version);
    sb_append(&hb, ",\"osversion\":"); sb_append_json_str(&hb, osversion);
    sb_append(&hb, ",\"osrelease\":"); sb_append_json_str(&hb, osrelease);
    sb_append(&hb, ",\"kern_version\":"); sb_append_json_str(&hb, kernver);
    char nums[512];
    snprintf(nums, sizeof(nums),
             ",\"memsize\":%llu,\"cachelinesize\":%llu,\"l1icachesize\":%llu,"
             "\"l1dcachesize\":%llu,\"l2cachesize\":%llu,\"pagesize\":%llu,"
             "\"vm_page_size\":%lu,\"ncpu\":%d,\"physicalcpu\":%d,\"logicalcpu\":%d,"
             "\"p_cores\":%d,\"e_cores\":%d,\"cputype\":%d,\"cpusubtype\":%d,"
             "\"hv_vmm_key_ok\":%s,\"hv_vmm_present\":%d,"
             "\"tb_numer\":%u,\"tb_denom\":%u,\"mach_freq_hz\":%.2f,\"features\":",
             (unsigned long long)memsize, (unsigned long long)cacheline,
             (unsigned long long)l1i, (unsigned long long)l1d,
             (unsigned long long)l2, (unsigned long long)pagesize,
             (unsigned long)vm_page_size, ncpu, phys_cpu, log_cpu,
             p_cores, e_cores, cputype, cpusubtype,
             hv_r == 0 ? "true" : "false", hv_present,
             tb.numer, tb.denom, mach_freq_hz);
    sb_append(&hb, nums);
    sb_append(&hb, feats.buf);
    sb_append(&hb, "}");
    free(feats.buf);
    return sb_finish(&hb);
}

/* Only sample the public EL0 counter on device. Never install process-wide signal
 * handlers or issue a privileged MIDR read from a background scan. */
char *env_arm64_sysreg_probe_json(void) {
    uint64_t freq = 0;
#if defined(__arm64__) && !TARGET_OS_SIMULATOR
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(freq));
#endif
    char *out = NULL;
    if (asprintf(&out, "{\"cntfrq_ok\":%s,\"cntfrq\":%llu,\"midr_skipped\":true}",
                 freq ? "true" : "false", (unsigned long long)freq) < 0) return NULL;
    return out;
}

char *env_bootargs_probe_json(void) {
    char buf[1024] = {0};
    size_t sz = sizeof(buf) - 1;
    errno = 0;
    int r = sysctlbyname("kern.bootargs", buf, &sz, NULL, 0);
    int err = (r == 0) ? 0 : errno;
    if (r == 0) buf[sz < sizeof(buf) ? sz : sizeof(buf) - 1] = '\0';

    strbuf_t hb;
    sb_init(&hb);
    char head[128];
    snprintf(head, sizeof(head), "{\"ok\":%s,\"errno\":%d,\"value\":",
             r == 0 ? "true" : "false", err);
    sb_append(&hb, head);
    sb_append_json_str(&hb, buf);
    sb_append(&hb, "}");
    return sb_finish(&hb);
}

/* Dynamic IOKit types (private framework on iOS) */
typedef mach_port_t io_object_t;
typedef io_object_t io_registry_entry_t;
typedef io_object_t io_service_t;
typedef io_object_t io_iterator_t;

typedef CFMutableDictionaryRef (*IOServiceMatching_t)(const char *name);
typedef io_service_t (*IOServiceGetMatchingService_t)(mach_port_t mainPort, CFDictionaryRef matching);
typedef io_registry_entry_t (*IORegistryEntryFromPath_t)(mach_port_t mainPort, const char *path);
typedef CFTypeRef (*IORegistryEntryCreateCFProperty_t)(io_registry_entry_t entry, CFStringRef key, CFAllocatorRef alloc, uint32_t opts);
typedef kern_return_t (*IORegistryEntryCreateCFProperties_t)(io_registry_entry_t entry, CFMutableDictionaryRef *props, CFAllocatorRef alloc, uint32_t opts);
typedef kern_return_t (*IOObjectRelease_t)(io_object_t obj);

static void cf_val_to_cstr(CFTypeRef val, char *out, size_t cap) {
    out[0] = '\0';
    if (!val || cap == 0) return;
    CFTypeID tid = CFGetTypeID(val);
    if (tid == CFStringGetTypeID()) {
        if (!CFStringGetCString((CFStringRef)val, out, (CFIndex)cap, kCFStringEncodingUTF8)) out[0] = '\0';
    } else if (tid == CFDataGetTypeID()) {
        const UInt8 *bp = CFDataGetBytePtr((CFDataRef)val);
        CFIndex bl = CFDataGetLength((CFDataRef)val);
        size_t j = 0;
        for (CFIndex i = 0; i < bl && j + 1 < cap; i++) {
            UInt8 b = bp[i];
            if (b >= 0x20 && b < 0x7f) out[j++] = (char)b;
            else if (b == 0) out[j++] = ' ';
        }
        out[j] = '\0';
    } else if (tid == CFNumberGetTypeID()) {
        long long n = 0;
        CFNumberGetValue((CFNumberRef)val, kCFNumberLongLongType, &n);
        snprintf(out, cap, "%lld", n);
    }
}

char *env_iokit_probe_json(void) {
    strbuf_t hb, props_j, found_nodes;
    sb_init(&hb);
    void *h = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY);
    if (!h) {
        sb_append(&hb, "{\"ok\":false,\"reason\":\"dlopen_failed\"}");
        return sb_finish(&hb);
    }

    IOServiceMatching_t pMatching = (IOServiceMatching_t)dlsym(h, "IOServiceMatching");
    IOServiceGetMatchingService_t pGetSvc = (IOServiceGetMatchingService_t)dlsym(h, "IOServiceGetMatchingService");
    IORegistryEntryFromPath_t pFromPath = (IORegistryEntryFromPath_t)dlsym(h, "IORegistryEntryFromPath");
    IORegistryEntryCreateCFProperty_t pProp = (IORegistryEntryCreateCFProperty_t)dlsym(h, "IORegistryEntryCreateCFProperty");
    IOObjectRelease_t pRelease = (IOObjectRelease_t)dlsym(h, "IOObjectRelease");

    if (!pMatching || !pGetSvc || !pProp || !pRelease) {
        dlclose(h);
        sb_append(&hb, "{\"ok\":false,\"reason\":\"dlsym_failed\"}");
        return sb_finish(&hb);
    }

    sb_init(&props_j); sb_append(&props_j, "{");
    bool fp = true;
    int read_count = 0;

    static const char *kDTKeys[] = { "compatible", "model", "manufacturer", "platform-name", "boot-args", NULL };
    if (pFromPath) {
        io_registry_entry_t dt = pFromPath(0, "IODeviceTree:/");
        if (dt) {
            for (int i = 0; kDTKeys[i]; i++) {
                CFStringRef k = CFStringCreateWithCString(NULL, kDTKeys[i], kCFStringEncodingUTF8);
                CFTypeRef v = pProp(dt, k, kCFAllocatorDefault, 0);
                CFRelease(k);
                if (v) {
                    char tmp[512];
                    cf_val_to_cstr(v, tmp, sizeof(tmp));
                    CFRelease(v);
                    if (tmp[0]) {
                        if (!fp) sb_append(&props_j, ",");
                        fp = false; read_count++;
                        sb_append_json_str(&props_j, kDTKeys[i]); sb_append(&props_j, ":"); sb_append_json_str(&props_j, tmp);
                    }
                }
            }
            pRelease(dt);
        }
        io_registry_entry_t opts = pFromPath(0, "IODeviceTree:/options");
        if (opts) {
            CFTypeRef v = pProp(opts, CFSTR("boot-args"), kCFAllocatorDefault, 0);
            if (v) {
                char tmp[512];
                cf_val_to_cstr(v, tmp, sizeof(tmp));
                CFRelease(v);
                if (tmp[0]) {
                    if (!fp) sb_append(&props_j, ",");
                    fp = false; read_count++;
                    sb_append_json_str(&props_j, "nvram_boot_args"); sb_append(&props_j, ":"); sb_append_json_str(&props_j, tmp);
                }
            }
            pRelease(opts);
        }
    }

    io_service_t pe = pGetSvc(0, pMatching("IOPlatformExpertDevice"));
    if (pe) {
        for (int i = 0; kDTKeys[i]; i++) {
            CFStringRef k = CFStringCreateWithCString(NULL, kDTKeys[i], kCFStringEncodingUTF8);
            CFTypeRef v = pProp(pe, k, kCFAllocatorDefault, 0);
            CFRelease(k);
            if (v) {
                char tmp[512];
                cf_val_to_cstr(v, tmp, sizeof(tmp));
                CFRelease(v);
                if (tmp[0]) {
                    char keyname[64];
                    snprintf(keyname, sizeof(keyname), "pe_%s", kDTKeys[i]);
                    if (!fp) sb_append(&props_j, ",");
                    fp = false; read_count++;
                    sb_append_json_str(&props_j, keyname); sb_append(&props_j, ":"); sb_append_json_str(&props_j, tmp);
                }
            }
        }
        pRelease(pe);
    }
    sb_append(&props_j, "}");

    /* Probe Apple proprietary service presence */
    static const char *kServices[] = {
        "AppleARMPE", "AppleSEPManager", "AppleKeyStore", "ApplePMGR",
        "AppleSMC", "AppleSPU", "AppleMobileApNonce", "AppleNANDFTL", "ANS2", NULL
    };
    sb_init(&found_nodes); sb_append(&found_nodes, "[");
    bool fn = true;
    for (int i = 0; kServices[i]; i++) {
        io_service_t s = pGetSvc(0, pMatching(kServices[i]));
        if (s) {
            if (!fn) sb_append(&found_nodes, ",");
            fn = false; sb_append_json_str(&found_nodes, kServices[i]);
            pRelease(s);
        }
    }
    sb_append(&found_nodes, "]");

    char head[96];
    snprintf(head, sizeof(head), "{\"ok\":true,\"read_count\":%d,\"properties\":", read_count);
    sb_append(&hb, head);
    sb_append(&hb, props_j.buf);
    sb_append(&hb, ",\"apple_services\":");
    sb_append(&hb, found_nodes.buf);
    sb_append(&hb, "}");
    free(props_j.buf); free(found_nodes.buf);
    dlclose(h);
    return sb_finish(&hb);
}

typedef CFPropertyListRef (*MGCopyAnswer_t)(CFStringRef question);

char *env_mobilegestalt_probe_json(void) {
    strbuf_t hb, ans;
    sb_init(&hb);
    void *h = dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_LAZY);
    if (!h) {
        sb_append(&hb, "{\"ok\":false,\"reason\":\"dlopen_failed\"}");
        return sb_finish(&hb);
    }
    MGCopyAnswer_t mg = (MGCopyAnswer_t)dlsym(h, "MGCopyAnswer");
    if (!mg) {
        dlclose(h);
        sb_append(&hb, "{\"ok\":false,\"reason\":\"dlsym_failed\"}");
        return sb_finish(&hb);
    }

    static const char *kQuestions[] = {
        "ProductType", "HWModelStr", "BuildVersion", "ProductVersion",
        "HardwarePlatform", "DeviceClass", "CPUArchitecture",
        "HasBaseband", "ModelNumber", "RegionCode", "SigningFuse",
        NULL
    };

    sb_init(&ans); sb_append(&ans, "{");
    bool fa = true;
    int got_count = 0;
    for (int i = 0; kQuestions[i]; i++) {
        CFStringRef q = CFStringCreateWithCString(NULL, kQuestions[i], kCFStringEncodingUTF8);
        CFPropertyListRef v = mg(q);
        CFRelease(q);
        if (v) {
            char tmp[256] = {0};
            if (CFGetTypeID(v) == CFBooleanGetTypeID()) {
                strcpy(tmp, CFBooleanGetValue((CFBooleanRef)v) ? "true" : "false");
            } else {
                cf_val_to_cstr(v, tmp, sizeof(tmp));
            }
            CFRelease(v);
            if (tmp[0]) {
                if (!fa) sb_append(&ans, ",");
                fa = false; got_count++;
                sb_append_json_str(&ans, kQuestions[i]); sb_append(&ans, ":"); sb_append_json_str(&ans, tmp);
            }
        }
    }
    sb_append(&ans, "}");

    /* Also probe whether MobileGestalt.plist is abnormally readable */
    int plist_err = 0;
    int64_t plist_fd = env_raw_open("/private/var/mobile/Library/Caches/com.apple.MobileGestalt.plist",
                                    O_RDONLY, 0, &plist_err);
    bool plist_readable = false;
    if (plist_fd >= 0) { plist_readable = true; close((int)plist_fd); }

    char head[128];
    snprintf(head, sizeof(head),
             "{\"ok\":true,\"got_count\":%d,\"plist_readable\":%s,\"plist_errno\":%d,\"answers\":",
             got_count, plist_readable ? "true" : "false", plist_err);
    sb_append(&hb, head);
    sb_append(&hb, ans.buf);
    sb_append(&hb, "}");
    free(ans.buf);
    dlclose(h);
    return sb_finish(&hb);
}

char *env_mounts_audit_json(void) {
    strbuf_t hb, list;
    sb_init(&hb);
    sb_init(&list); sb_append(&list, "[");
    bool fl = true;
    int count = getfsstat(NULL, 0, MNT_NOWAIT);
    bool root_seen = false, root_ro = false, root_nosuid = false, root_snapshot = false;
    int anomalous_count = 0;

    int mount_error = count < 0 ? errno : 0;
    if (count > 0 && count <= INT_MAX / (int)sizeof(struct statfs)) {
        struct statfs *buf = (struct statfs *)calloc((size_t)count, sizeof(struct statfs));
        if (buf) {
            int got = getfsstat(buf, count * (int)sizeof(struct statfs), MNT_NOWAIT);
            if (got < 0) mount_error = errno;
            if (got > count) { mount_error = EOVERFLOW; got = count; }
            count = got;
            for (int i = 0; i < got; i++) {
                const char *mnt = buf[i].f_mntonname;
                const char *from = buf[i].f_mntfromname;
                const char *fstype = buf[i].f_fstypename;
                uint32_t flags = buf[i].f_flags;
                if (strcmp(mnt, "/") == 0) {
                    root_seen = true;
                    root_ro = (flags & MNT_RDONLY) != 0;
                    root_nosuid = (flags & MNT_NOSUID) != 0;
                    root_snapshot = (strstr(from, "com.apple.os.update-") != NULL);
                }
                bool anom = (strstr(mnt, "/var/jb") != NULL ||
                             strstr(mnt, "jbroot") != NULL ||
                             strstr(from, "jbroot") != NULL ||
                             strstr(from, "fakefs") != NULL ||
                             strstr(fstype, "bindfs") != NULL ||
                             strstr(fstype, "unionfs") != NULL ||
                             strstr(fstype, "overlay") != NULL ||
                             strstr(from, "ramdisk") != NULL);
                if (anom) anomalous_count++;
                if (i < 48) {
                    if (!fl) sb_append(&list, ",");
                    fl = false;
                    sb_append(&list, "{\"mnt\":"); sb_append_json_str(&list, mnt);
                    sb_append(&list, ",\"from\":"); sb_append_json_str(&list, from);
                    sb_append(&list, ",\"type\":"); sb_append_json_str(&list, fstype);
                    char fb[64];
                    snprintf(fb, sizeof(fb), ",\"flags\":%u,\"ro\":%s,\"anom\":%s}",
                             flags, (flags & MNT_RDONLY) ? "true" : "false", anom ? "true" : "false");
                    sb_append(&list, fb);
                }
            }
            free(buf);
        } else { mount_error = ENOMEM; }
    }
    sb_append(&list, "]");

    char head[256];
    snprintf(head, sizeof(head),
             "{\"errno\":%d,\"count\":%d,\"root_seen\":%s,\"root_ro\":%s,\"root_nosuid\":%s,"
             "\"root_snapshot\":%s,\"anomalous_count\":%d,\"mounts\":",
             mount_error, count, root_seen ? "true" : "false", root_ro ? "true" : "false",
             root_nosuid ? "true" : "false", root_snapshot ? "true" : "false",
             anomalous_count);
    sb_append(&hb, head);
    sb_append(&hb, list.buf);
    sb_append(&hb, "}");
    free(list.buf);
    return sb_finish(&hb);
}

char *env_symlinks_audit_json(void) {
    static const char *kShouldBeDir[] = {
        "/Applications", "/usr/libexec", "/usr/include", "/usr/share",
        "/Library/Ringtones", "/Library/Wallpaper", "/var/stash", NULL
    };
    static const char *kExpectedLinks[][2] = {
        { "/var", "private/var" },
        { "/etc", "private/etc" },
        { "/tmp", "private/var/tmp" },
        { NULL, NULL }
    };

    strbuf_t hb, hits;
    sb_init(&hb);
    sb_init(&hits); sb_append(&hits, "[");
    bool fh = true;
    int hit_count = 0;

    for (int i = 0; kShouldBeDir[i]; i++) {
        struct stat st;
        memset(&st, 0, sizeof(st));
        int err = 0;
        if (env_raw_lstat(kShouldBeDir[i], &st, &err) == 0 && S_ISLNK(st.st_mode)) {
            char target[PATH_MAX] = {0};
            ssize_t n = readlink(kShouldBeDir[i], target, sizeof(target) - 1);
            if (n > 0) target[n] = '\0';
            hit_count++;
            if (!fh) sb_append(&hits, ",");
            fh = false;
            sb_append(&hits, "{\"path\":"); sb_append_json_str(&hits, kShouldBeDir[i]);
            sb_append(&hits, ",\"kind\":\"unexpected_symlink\",\"target\":"); sb_append_json_str(&hits, target);
            sb_append(&hits, "}");
        }
    }
    for (int i = 0; kExpectedLinks[i][0]; i++) {
        struct stat st;
        memset(&st, 0, sizeof(st));
        int err = 0;
        if (env_raw_lstat(kExpectedLinks[i][0], &st, &err) == 0 && S_ISLNK(st.st_mode)) {
            char target[PATH_MAX] = {0};
            ssize_t n = readlink(kExpectedLinks[i][0], target, sizeof(target) - 1);
            if (n > 0) {
                target[n] = '\0';
                if (strcmp(target, kExpectedLinks[i][1]) != 0) {
                    hit_count++;
                    if (!fh) sb_append(&hits, ",");
                    fh = false;
                    sb_append(&hits, "{\"path\":"); sb_append_json_str(&hits, kExpectedLinks[i][0]);
                    sb_append(&hits, ",\"kind\":\"hijacked_symlink\",\"target\":"); sb_append_json_str(&hits, target);
                    sb_append(&hits, "}");
                }
            }
        }
    }
    sb_append(&hits, "]");

    char head[64];
    snprintf(head, sizeof(head), "{\"hit_count\":%d,\"hits\":", hit_count);
    sb_append(&hb, head);
    sb_append(&hb, hits.buf);
    sb_append(&hb, "}");
    free(hits.buf);
    return sb_finish(&hb);
}

char *env_sandbox_boundary_probe_json(void) {
    static const char *kProtected[] = {
        "/private/var/mobile/Library/AddressBook/AddressBook.sqlitedb",
        "/private/var/mobile/Library/SMS/sms.db",
        "/private/var/mobile/Library/CallHistoryDB/CallHistory.storedata",
        "/private/var/mobile/Library/Safari/Bookmarks.db",
        "/private/var/root",
        "/etc/ssh/sshd_config",
        NULL
    };
    strbuf_t hb, opened;
    sb_init(&hb);
    sb_init(&opened); sb_append(&opened, "[");
    bool fo = true;
    int opened_count = 0;

    for (int i = 0; kProtected[i]; i++) {
        int err = 0;
        int64_t fd = env_raw_open(kProtected[i], O_RDONLY, 0, &err);
        if (fd >= 0) {
            close((int)fd); /* open-only, never read content */
            opened_count++;
            if (!fo) sb_append(&opened, ",");
            fo = false; sb_append_json_str(&opened, kProtected[i]);
        }
    }
    /* Directory open check only */
    DIR *d = opendir("/private/var/mobile/Containers/Data/Application");
    if (d) {
        closedir(d);
        opened_count++;
        if (!fo) sb_append(&opened, ",");
        fo = false; sb_append_json_str(&opened, "/private/var/mobile/Containers/Data/Application");
    }
    sb_append(&opened, "]");

    char head[64];
    snprintf(head, sizeof(head), "{\"opened_count\":%d,\"opened\":", opened_count);
    sb_append(&hb, head);
    sb_append(&hb, opened.buf);
    sb_append(&hb, "}");
    free(opened.buf);
    return sb_finish(&hb);
}

char *env_hosts_read_json(void) {
    strbuf_t hb;
    sb_init(&hb);
    int fd = open("/etc/hosts", O_RDONLY);
    if (fd < 0) {
        char out[96];
        snprintf(out, sizeof(out), "{\"readable\":false,\"errno\":%d,\"content\":\"\"}", errno);
        sb_append(&hb, out);
        return sb_finish(&hb);
    }
    char buf[4096] = {0};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n < 0) { free(hb.buf); return NULL; }
    buf[n] = '\0';
    sb_append(&hb, "{\"readable\":true,\"errno\":0,\"content\":");
    sb_append_json_str(&hb, buf);
    sb_append(&hb, "}");
    return sb_finish(&hb);
}

typedef kern_return_t (*bootstrap_look_up_t)(mach_port_t bp, const char *service_name, mach_port_t *sp);

char *env_proc_list_and_mach_ipc_json(void) {
    int mib[3] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL };
    size_t sz = 0;
    int proc_count = 0;
    bool proc_enum_ok = false;
    int proc_errno = 0;

    strbuf_t hb, bad_procs, bad_ipc;
    sb_init(&hb);
    sb_init(&bad_procs); sb_append(&bad_procs, "[");
    sb_init(&bad_ipc); sb_append(&bad_ipc, "[");
    bool fp = true, fi = true;

    errno = 0;
    if (sysctl(mib, 3, NULL, &sz, NULL, 0) == 0 && sz > 0 && sz < 16 * 1024 * 1024) {
        struct kinfo_proc *list = (struct kinfo_proc *)malloc(sz);
        if (list) {
            if (sysctl(mib, 3, list, &sz, NULL, 0) == 0) {
                proc_enum_ok = true;
                proc_count = (int)(sz / sizeof(struct kinfo_proc));
                static const char *kBadProcs[] = {
                    "sshd", "frida", "cycript", "cydia", "sileo", "dropbear",
                    "bootstrapd", "jailbreakd", "trollstore", "debugserver", "testmanagerd", NULL
                };
                for (int i = 0; i < proc_count; i++) {
                    const char *comm = list[i].kp_proc.p_comm;
                    for (int k = 0; kBadProcs[k]; k++) {
                        if (strcasestr(comm, kBadProcs[k]) != NULL) {
                            if (!fp) sb_append(&bad_procs, ",");
                            fp = false; sb_append_json_str(&bad_procs, comm);
                            break;
                        }
                    }
                }
            } else {
                proc_errno = errno;
            }
            free(list);
        }
    } else {
        proc_errno = errno;
    }

    bootstrap_look_up_t pLookup = (bootstrap_look_up_t)dlsym(RTLD_DEFAULT, "bootstrap_look_up");
    if (pLookup) {
        static const char *kServices[] = {
            "cy:com.saurik.Cydia", "lh:com.saurik.substrate.loader",
            "com.saurik.substrate.loader", "org.coolstar.SileoStore",
            "com.opa334.TrollStore", "com.opa334.Dopamine",
            "com.ex.substitute.launcher", "ch.xxtou.hud", NULL
        };
        for (int i = 0; kServices[i]; i++) {
            mach_port_t sp = MACH_PORT_NULL;
            kern_return_t kr = pLookup(bootstrap_port, kServices[i], &sp);
            if (kr == KERN_SUCCESS && MACH_PORT_VALID(sp)) {
                mach_port_deallocate(mach_task_self(), sp);
                if (!fi) sb_append(&bad_ipc, ",");
                fi = false; sb_append_json_str(&bad_ipc, kServices[i]);
            }
        }
    }

    sb_append(&bad_procs, "]");
    sb_append(&bad_ipc, "]");

    char head[160];
    snprintf(head, sizeof(head),
             "{\"proc_enum_ok\":%s,\"proc_errno\":%d,\"proc_count\":%d,\"bad_procs\":",
             proc_enum_ok ? "true" : "false", proc_errno, proc_count);
    sb_append(&hb, head);
    sb_append(&hb, bad_procs.buf);
    sb_append(&hb, ",\"bad_ipc\":");
    sb_append(&hb, bad_ipc.buf);
    sb_append(&hb, "}");
    free(bad_procs.buf); free(bad_ipc.buf);
    return sb_finish(&hb);
}

char *env_clock_snapshot_json(void) {
    struct timeval bt = {0, 0};
    size_t sz = sizeof(bt);
    int mib[2] = { CTL_KERN, KERN_BOOTTIME };
    if (sysctl(mib, 2, &bt, &sz, NULL, 0) != 0) return NULL;

    struct timeval now = {0, 0};
    if (gettimeofday(&now, NULL) != 0) return NULL;

    /* On Darwin: CLOCK_UPTIME_RAW pauses in sleep; CLOCK_MONOTONIC_RAW ticks through sleep */
    uint64_t uptime_ns = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    uint64_t mono_ns = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
    double wall_s = (double)now.tv_sec + (double)now.tv_usec / 1e6;
    double boot_s = (double)bt.tv_sec + (double)bt.tv_usec / 1e6;

    char *out = (char *)malloc(256);
    if (!out) return NULL;
    snprintf(out, 256,
             "{\"wall_s\":%.6f,\"boottime_s\":%.6f,\"uptime_s\":%.6f,\"monotonic_s\":%.6f}",
             wall_s, boot_s, (double)uptime_ns / 1e9, (double)mono_ns / 1e9);
    return out;
}

char *env_objc_swizzle_and_classes_json(const char *bundle_path) {
    struct method_check { const char *cls; const char *sel; bool is_class; };
    static const struct method_check kChecks[] = {
        { "NSFileManager", "fileExistsAtPath:", false },
        { "NSFileManager", "contentsOfDirectoryAtPath:error:", false },
        { "UIApplication", "canOpenURL:", false },
        { "UIDevice", "systemVersion", false },
        { "UIDevice", "model", false },
        { "UIDevice", "identifierForVendor", false },
        { "CLLocation", "sourceInformation", false },
        { "CLLocation", "coordinate", false },
        { "LAContext", "evaluatePolicy:localizedReason:reply:", false },
        { "DCAppAttestService", "isSupported", false },
        { "NSBundle", "bundleIdentifier", false },
        { "NSBundle", "appStoreReceiptURL", false },
        { "NSProcessInfo", "isiOSAppOnMac", false },
        { "UIScreen", "isCaptured", false },
        { "CMMotionManager", "isAccelerometerAvailable", false },
        { NULL, NULL, false }
    };

    strbuf_t hb, swizzles, susp_classes;
    sb_init(&hb);
    sb_init(&swizzles); sb_append(&swizzles, "[");
    sb_init(&susp_classes); sb_append(&susp_classes, "[");
    bool fs = true, fc = true;

    for (int i = 0; kChecks[i].cls; i++) {
        Class cls = objc_getClass(kChecks[i].cls);
        if (!cls) continue;
        SEL sel = sel_registerName(kChecks[i].sel);
        Method m = kChecks[i].is_class ? class_getClassMethod(cls, sel) : class_getInstanceMethod(cls, sel);
        if (!m) continue;
        IMP imp = method_getImplementation(m);
        if (!imp) continue;
        void *imp_addr = ENV_STRIP_PTR((void *)imp);
        Dl_info info;
        memset(&info, 0, sizeof(info));
        int ok = dladdr(imp_addr, &info);
        bool external = (ok == 0 || !info.dli_fname ||
                         (strncmp(info.dli_fname, "/System/Library/", 16) != 0 &&
                          strncmp(info.dli_fname, "/usr/lib/", 9) != 0 &&
                          strncmp(info.dli_fname, "/System/Cryptexes/", 18) != 0 &&
                          !(bundle_path && strncmp(info.dli_fname, bundle_path, strlen(bundle_path)) == 0)));
        if (external) {
            if (!fs) sb_append(&swizzles, ",");
            fs = false;
            sb_append(&swizzles, "{\"class\":"); sb_append_json_str(&swizzles, kChecks[i].cls);
            sb_append(&swizzles, ",\"sel\":"); sb_append_json_str(&swizzles, kChecks[i].sel);
            sb_append(&swizzles, ",\"image\":"); sb_append_json_str(&swizzles, info.dli_fname ? info.dli_fname : "<anon>");
            sb_append(&swizzles, "}");
        }
    }

    unsigned int num_classes = 0;
    Class *classes = objc_copyClassList(&num_classes);
    if (classes != NULL) {
        static const char *kBadClassPrefixes[] = {
            "Frida", "Cycript", "FLEXManager", "FLEXExplorer",
            "SSLKillSwitch", "RevealServer", "LookinServer",
            "ShadowSettings", "LibertyPref", "ABypass", "A_Bypass",
            "FBWebDriverAgent", "XCTestCase", "XCTRunner", NULL
        };
        int hits = 0;
        for (unsigned int i = 0; i < num_classes && hits < 30; i++) {
            const char *cname = class_getName(classes[i]);
            if (!cname) continue;
            for (int k = 0; kBadClassPrefixes[k]; k++) {
                if (strncmp(cname, kBadClassPrefixes[k], strlen(kBadClassPrefixes[k])) == 0) {
                    if (!fc) sb_append(&susp_classes, ",");
                    fc = false; sb_append_json_str(&susp_classes, cname);
                    hits++;
                    break;
                }
            }
        }
        free(classes);
    } else { num_classes = 0; }

    sb_append(&swizzles, "]");
    sb_append(&susp_classes, "]");

    char head[64];
    snprintf(head, sizeof(head), "{\"class_count\":%u,\"swizzles\":", num_classes);
    sb_append(&hb, head);
    sb_append(&hb, swizzles.buf);
    sb_append(&hb, ",\"suspicious_classes\":");
    sb_append(&hb, susp_classes.buf);
    sb_append(&hb, "}");
    free(swizzles.buf); free(susp_classes.buf);
    return sb_finish(&hb);
}
