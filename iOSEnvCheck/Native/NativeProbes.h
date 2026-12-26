#ifndef NATIVE_PROBES_H
#define NATIVE_PROBES_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Constants matching XNU cs_blobs.h / sys/codesign.h (absent in iOS SDK)
 * ========================================================================= */
#define ENV_CS_OPS_STATUS              0
#define ENV_CS_OPS_CDHASH              5
#define ENV_CS_OPS_ENTITLEMENTS_BLOB   7

#define ENV_CS_VALID                   0x00000001u
#define ENV_CS_ADHOC                   0x00000002u
#define ENV_CS_GET_TASK_ALLOW          0x00000004u
#define ENV_CS_INSTALLER               0x00000008u
#define ENV_CS_INVALID_ALLOWED         0x00000020u
#define ENV_CS_HARD                    0x00000100u
#define ENV_CS_KILL                    0x00000200u
#define ENV_CS_RESTRICT                0x00000800u
#define ENV_CS_PLATFORM_BINARY         0x04000000u
#define ENV_CS_DEBUGGED                0x10000000u

/* =========================================================================
 * NativeSyscalls.c — Direct ARM64 svc #0x80 BSD syscall wrappers
 * ========================================================================= */
int64_t env_raw_access(const char *path, int mode, int *out_errno);
int64_t env_raw_open(const char *path, int flags, int mode, int *out_errno);
int64_t env_raw_openat(int dirfd, const char *path, int flags, int mode, int *out_errno);
int64_t env_raw_stat(const char *path, void *stat_buf, int *out_errno);
int64_t env_raw_lstat(const char *path, void *stat_buf, int *out_errno);
int64_t env_raw_getppid(int *out_errno);
int64_t env_raw_sysctl(int *name, unsigned int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen, int *out_errno);
int64_t env_raw_csops(int pid, unsigned int ops, void *useraddr, size_t usersize, int *out_errno);
int64_t env_raw_fork_probe(int *out_errno);
int     env_libc_csops(int pid, unsigned int ops, void *useraddr, size_t usersize, int *out_errno);

/* Cross-checks returning JSON string (caller frees via env_free) */
char *env_crosscheck_path_json(const char *path);
char *env_crosscheck_identity_syscalls_json(void);

/* =========================================================================
 * NativeMachO.c — Mach-O, __TEXT integrity, LoadCmd, LC_CODE_SIGNATURE, GOT
 * ========================================================================= */
char *env_macho_audit_self_json(const char *exec_path);
char *env_macho_text_hashes_json(const char *exec_path);
char *env_got_audit_self_json(void);
char *env_file_sha256_hex(const char *path);

/* =========================================================================
 * NativeRuntime.c — dyld, vm_region, dladdr, hooks, debugger, ports, threads
 * ========================================================================= */
void  env_capture_early_exception_ports(void);
char *env_dyld_audit_json(const char *bundle_path);
char *env_vm_region_scan_json(void);
char *env_function_hooks_audit_json(void);
char *env_environ_scan_json(void);
char *env_fork_spawn_probe_json(void);
char *env_debugger_audit_json(void);
char *env_exception_ports_audit_json(void);
char *env_hardware_breakpoints_audit_json(void);
char *env_threads_stack_fds_audit_json(void);
char *env_timing_benchmark_json(void);
char *env_csops_audit_json(void);
char *env_self_canary_json(void);

/* =========================================================================
 * NativeHardware.c — sysctl, CNTFRQ, bootargs, IOKit, MG, mounts, IPC
 * ========================================================================= */
char *env_hardware_sysctl_json(void);
char *env_arm64_sysreg_probe_json(void);
char *env_bootargs_probe_json(void);
char *env_iokit_probe_json(void);
char *env_mobilegestalt_probe_json(void);
char *env_mounts_audit_json(void);
char *env_symlinks_audit_json(void);
char *env_sandbox_boundary_probe_json(void);
char *env_hosts_read_json(void);
char *env_proc_list_and_mach_ipc_json(void);
char *env_clock_snapshot_json(void);
char *env_objc_swizzle_and_classes_json(const char *bundle_path);

/* =========================================================================
 * NativeNetwork.c — TCP local port probes, smart getifaddrs, cancellable DNS-SD
 * ========================================================================= */
char *env_local_ports_probe_json(int timeout_ms);
char *env_interfaces_audit_json(void);
char *env_dns_probe_json(const char *hostname, bool (*cancelled)(void));

/* Memory helper for returned heap C strings */
void env_free(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* NATIVE_PROBES_H */
