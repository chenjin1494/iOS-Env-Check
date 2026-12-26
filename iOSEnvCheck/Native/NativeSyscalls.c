#include "NativeProbes.h"

#include <TargetConditionals.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <dlfcn.h>

/* =========================================================================
 * Direct ARM64 XNU BSD syscall helpers (x16 = syscall num, C bit = error)
 * ========================================================================= */
#if defined(__arm64__) && !TARGET_OS_SIMULATOR

static inline int64_t xnu_svc6(int64_t num,
                               int64_t a0, int64_t a1, int64_t a2,
                               int64_t a3, int64_t a4, int64_t a5,
                               int *out_errno) {
    register int64_t x0 __asm__("x0") = a0;
    register int64_t x1 __asm__("x1") = a1;
    register int64_t x2 __asm__("x2") = a2;
    register int64_t x3 __asm__("x3") = a3;
    register int64_t x4 __asm__("x4") = a4;
    register int64_t x5 __asm__("x5") = a5;
    register int64_t x16 __asm__("x16") = num;
    uint64_t is_err = 0;

    __asm__ volatile(
        "svc #0x80\n"
        "cset %1, cs\n"
        : "+r"(x0), "=r"(is_err)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x16)
        : "memory", "cc"
    );

    if (is_err) {
        if (out_errno) *out_errno = (int)x0;
        return -1;
    }
    if (out_errno) *out_errno = 0;
    return x0;
}

int64_t env_raw_fork_probe(int *out_errno) {
    /*
     * XNU ARM64 SYS_fork (2) return contract:
     *   C=1 => error in x0
     *   C=0, x1 != 0 => child process! Exit immediately via SYS_exit(0)
     *   C=0, x1 == 0 => parent process, child pid in x0
     */
    register int64_t x0 __asm__("x0") = 0;
    register int64_t x1 __asm__("x1") = 0;
    register int64_t x16 __asm__("x16") = SYS_fork;
    uint64_t is_err = 0;

    __asm__ volatile(
        "svc #0x80\n"
        "b.cs 1f\n"
        "cbz x1, 2f\n"
        /* Child branch: exit immediately without touching stack */
        "mov x0, #0\n"
        "mov x16, #1\n"
        "svc #0x80\n"
        "1:\n"
        "mov %1, #1\n"
        "b 3f\n"
        "2:\n"
        "mov %1, #0\n"
        "3:\n"
        : "+r"(x0), "=r"(is_err), "+r"(x1)
        : "r"(x16)
        : "memory", "cc"
    );

    if (is_err) {
        if (out_errno) *out_errno = (int)x0;
        return -1;
    }
    if (out_errno) *out_errno = 0;
    return x0;
}

#else

static inline int64_t xnu_svc6(int64_t num,
                               int64_t a0, int64_t a1, int64_t a2,
                               int64_t a3, int64_t a4, int64_t a5,
                               int *out_errno) {
    (void)num; (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    if (out_errno) *out_errno = ENOSYS;
    return -1;
}

int64_t env_raw_fork_probe(int *out_errno) {
    if (out_errno) *out_errno = ENOSYS;
    return -1;
}

#endif

int64_t env_raw_access(const char *path, int mode, int *out_errno) {
    return xnu_svc6(SYS_access, (int64_t)(uintptr_t)path, mode, 0, 0, 0, 0, out_errno);
}

int64_t env_raw_open(const char *path, int flags, int mode, int *out_errno) {
    return xnu_svc6(SYS_open, (int64_t)(uintptr_t)path, flags, mode, 0, 0, 0, out_errno);
}

int64_t env_raw_openat(int dirfd, const char *path, int flags, int mode, int *out_errno) {
    return xnu_svc6(SYS_openat, dirfd, (int64_t)(uintptr_t)path, flags, mode, 0, 0, out_errno);
}

int64_t env_raw_stat(const char *path, void *stat_buf, int *out_errno) {
    return xnu_svc6(SYS_stat64, (int64_t)(uintptr_t)path, (int64_t)(uintptr_t)stat_buf, 0, 0, 0, 0, out_errno);
}

int64_t env_raw_lstat(const char *path, void *stat_buf, int *out_errno) {
    return xnu_svc6(SYS_lstat64, (int64_t)(uintptr_t)path, (int64_t)(uintptr_t)stat_buf, 0, 0, 0, 0, out_errno);
}

int64_t env_raw_getppid(int *out_errno) {
    return xnu_svc6(SYS_getppid, 0, 0, 0, 0, 0, 0, out_errno);
}

int64_t env_raw_sysctl(int *name, unsigned int namelen, void *oldp, size_t *oldlenp,
                       void *newp, size_t newlen, int *out_errno) {
    return xnu_svc6(SYS_sysctl,
                    (int64_t)(uintptr_t)name,
                    (int64_t)namelen,
                    (int64_t)(uintptr_t)oldp,
                    (int64_t)(uintptr_t)oldlenp,
                    (int64_t)(uintptr_t)newp,
                    (int64_t)newlen,
                    out_errno);
}

int64_t env_raw_csops(int pid, unsigned int ops, void *useraddr, size_t usersize, int *out_errno) {
    return xnu_svc6(SYS_csops, pid, ops, (int64_t)(uintptr_t)useraddr, (int64_t)usersize, 0, 0, out_errno);
}

typedef int (*csops_fn_t)(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);

int env_libc_csops(int pid, unsigned int ops, void *useraddr, size_t usersize, int *out_errno) {
    csops_fn_t fn = (csops_fn_t)dlsym(RTLD_DEFAULT, "csops");
    if (!fn) {
        if (out_errno) *out_errno = ENOSYS;
        return -1;
    }
    errno = 0;
    int r = fn((pid_t)pid, ops, useraddr, usersize);
    if (out_errno) *out_errno = (r == 0) ? 0 : errno;
    return r;
}

static void json_escape_copy(const char *src, char *dst, size_t cap) {
    size_t j = 0;
    if (!src || cap == 0) { if (cap > 0) dst[0] = '\0'; return; }
    for (size_t i = 0; src[i] != '\0' && j + 2 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            if (j + 3 >= cap) break;
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c >= 0x20 && c < 0x7f) {
            dst[j++] = (char)c;
        } else {
            dst[j++] = '?';
        }
    }
    dst[j] = '\0';
}

char *env_crosscheck_path_json(const char *path) {
    char esc[1024];
    json_escape_copy(path, esc, sizeof(esc));

    errno = 0;
    int libc_acc = access(path, F_OK);
    int libc_acc_err = (libc_acc == 0) ? 0 : errno;

    struct stat st_libc;
    memset(&st_libc, 0, sizeof(st_libc));
    errno = 0;
    int libc_stat = stat(path, &st_libc);
    int libc_stat_err = (libc_stat == 0) ? 0 : errno;

    struct stat lst_libc;
    memset(&lst_libc, 0, sizeof(lst_libc));
    errno = 0;
    int libc_lstat = lstat(path, &lst_libc);
    int libc_lstat_err = (libc_lstat == 0) ? 0 : errno;

    int raw_acc_err = 0, raw_stat_err = 0, raw_lstat_err = 0, raw_open_err = 0, raw_openat_err = 0;
    int64_t raw_acc = env_raw_access(path, F_OK, &raw_acc_err);

    struct stat st_raw;
    memset(&st_raw, 0, sizeof(st_raw));
    int64_t raw_stat = env_raw_stat(path, &st_raw, &raw_stat_err);

    struct stat lst_raw;
    memset(&lst_raw, 0, sizeof(lst_raw));
    int64_t raw_lstat = env_raw_lstat(path, &lst_raw, &raw_lstat_err);

    int64_t raw_fd = env_raw_open(path, O_RDONLY, 0, &raw_open_err);
    if (raw_fd >= 0) close((int)raw_fd);

    int64_t raw_at_fd = env_raw_openat(AT_FDCWD, path, O_RDONLY, 0, &raw_openat_err);
    if (raw_at_fd >= 0) close((int)raw_at_fd);

    bool svc_avail = (raw_acc_err != ENOSYS);
    bool mismatch = false;
    if (svc_avail) {
        if ((libc_acc == 0) != (raw_acc == 0)) mismatch = true;
        if (libc_acc_err != raw_acc_err) mismatch = true;
        if ((libc_stat == 0) != (raw_stat == 0)) mismatch = true;
        if ((libc_lstat == 0) != (raw_lstat == 0)) mismatch = true;
        if (libc_stat == 0 && raw_stat == 0 && st_libc.st_mode != st_raw.st_mode) mismatch = true;
        if (libc_lstat == 0 && raw_lstat == 0 && lst_libc.st_mode != lst_raw.st_mode) mismatch = true;
    }

    char *out = (char *)malloc(2048);
    if (!out) return NULL;
    snprintf(out, 2048,
             "{\"path\":\"%s\",\"svc_available\":%s,\"mismatch\":%s,"
             "\"libc_access\":%d,\"libc_access_errno\":%d,"
             "\"raw_access\":%lld,\"raw_access_errno\":%d,"
             "\"libc_stat\":%d,\"libc_stat_errno\":%d,\"libc_stat_mode\":%u,"
             "\"raw_stat\":%lld,\"raw_stat_errno\":%d,\"raw_stat_mode\":%u,"
             "\"libc_lstat\":%d,\"libc_lstat_errno\":%d,\"libc_lstat_islnk\":%s,"
             "\"raw_lstat\":%lld,\"raw_lstat_errno\":%d,\"raw_lstat_islnk\":%s,"
             "\"raw_open_ok\":%s,\"raw_open_errno\":%d,"
             "\"raw_openat_ok\":%s,\"raw_openat_errno\":%d}",
             esc, svc_avail ? "true" : "false", mismatch ? "true" : "false",
             libc_acc, libc_acc_err,
             (long long)raw_acc, raw_acc_err,
             libc_stat, libc_stat_err, (unsigned)st_libc.st_mode,
             (long long)raw_stat, raw_stat_err, (unsigned)st_raw.st_mode,
             libc_lstat, libc_lstat_err, S_ISLNK(lst_libc.st_mode) ? "true" : "false",
             (long long)raw_lstat, raw_lstat_err, S_ISLNK(lst_raw.st_mode) ? "true" : "false",
             raw_fd >= 0 ? "true" : "false", raw_open_err,
             raw_at_fd >= 0 ? "true" : "false", raw_openat_err);
    return out;
}

char *env_crosscheck_identity_syscalls_json(void) {
    pid_t libc_ppid = getppid();
    int raw_ppid_err = 0;
    int64_t raw_ppid = env_raw_getppid(&raw_ppid_err);

    char libc_mach[128] = {0};
    char raw_mach[128] = {0};
    int mib[2] = { CTL_HW, HW_MACHINE };
    size_t len1 = sizeof(libc_mach);
    size_t len2 = sizeof(raw_mach);
    int libc_sys_r = sysctl(mib, 2, libc_mach, &len1, NULL, 0);
    int raw_sys_err = 0;
    int64_t raw_sys_r = env_raw_sysctl(mib, 2, raw_mach, &len2, NULL, 0, &raw_sys_err);

    uint32_t libc_cs = 0, raw_cs = 0;
    int libc_cs_err = 0, raw_cs_err = 0;
    int libc_cs_r = env_libc_csops(getpid(), ENV_CS_OPS_STATUS, &libc_cs, sizeof(libc_cs), &libc_cs_err);
    int64_t raw_cs_r = env_raw_csops(getpid(), ENV_CS_OPS_STATUS, &raw_cs, sizeof(raw_cs), &raw_cs_err);

    bool svc_avail = (raw_ppid_err != ENOSYS);
    bool mismatch = false;
    if (svc_avail) {
        if (raw_ppid >= 0 && libc_ppid != (pid_t)raw_ppid) mismatch = true;
        if (libc_sys_r == 0 && raw_sys_r == 0 && strcmp(libc_mach, raw_mach) != 0) mismatch = true;
        if (libc_cs_r == 0 && raw_cs_r == 0 && libc_cs != raw_cs) mismatch = true;
    }

    char esc_l[256], esc_r[256];
    json_escape_copy(libc_mach, esc_l, sizeof(esc_l));
    json_escape_copy(raw_mach, esc_r, sizeof(esc_r));

    char *out = (char *)malloc(1024);
    if (!out) return NULL;
    snprintf(out, 1024,
             "{\"svc_available\":%s,\"mismatch\":%s,"
             "\"libc_ppid\":%d,\"raw_ppid\":%lld,\"raw_ppid_errno\":%d,"
             "\"libc_machine\":\"%s\",\"raw_machine\":\"%s\","
             "\"libc_cs_ok\":%s,\"libc_cs\":%u,"
             "\"raw_cs_ok\":%s,\"raw_cs\":%u,\"raw_cs_errno\":%d}",
             svc_avail ? "true" : "false", mismatch ? "true" : "false",
             (int)libc_ppid, (long long)raw_ppid, raw_ppid_err,
             esc_l, esc_r,
             libc_cs_r == 0 ? "true" : "false", libc_cs,
             raw_cs_r == 0 ? "true" : "false", raw_cs, raw_cs_err);
    return out;
}

void env_free(char *ptr) {
    if (ptr) free(ptr);
}
