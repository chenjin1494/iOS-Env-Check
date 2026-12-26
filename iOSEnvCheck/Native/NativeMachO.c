#include "NativeProbes.h"
#include "NativeJSONBuffer.h"

#include <CommonCrypto/CommonDigest.h>
#include <libkern/OSByteOrder.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#if __has_include(<ptrauth.h>)
#include <ptrauth.h>
#define ENV_STRIP_PTR(p) ((void *)ptrauth_strip((void *)(p), ptrauth_key_asia))
#else
#define ENV_STRIP_PTR(p) ((void *)(p))
#endif

/* SuperBlob / CodeDirectory magic values (big-endian on disk) */
#define ENV_CSMAGIC_REQUIREMENT        0xfade0c00u
#define ENV_CSMAGIC_CODEDIRECTORY      0xfade0c02u
#define ENV_CSMAGIC_EMBEDDED_SIGNATURE 0xfade0cc0u
#define ENV_CSMAGIC_EMBEDDED_ENT       0xfade7171u
#define ENV_CSMAGIC_EMBEDDED_DER_ENT   0xfade7172u
#define ENV_CSMAGIC_BLOBWRAPPER        0xfade0b01u

#define ENV_CSSLOT_CODEDIRECTORY       0u
#define ENV_CSSLOT_ENTITLEMENTS        5u
#define ENV_CSSLOT_DER_ENTITLEMENTS    7u
#define ENV_CSSLOT_SIGNATURESLOT       0x10000u

static void bytes_to_hex(const uint8_t *in, size_t n, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2] = hex[(in[i] >> 4) & 0xf];
        out[i * 2 + 1] = hex[in[i] & 0xf];
    }
    out[n * 2] = '\0';
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | ((uint32_t)p[3]);
}

static uint8_t *read_entire_file(const char *path, size_t *out_size) {
    *out_size = 0;
    if (!path) return NULL;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0 || st.st_size > 256LL * 1024 * 1024) {
        close(fd);
        return NULL;
    }
    size_t sz = (size_t)st.st_size;
    uint8_t *data = (uint8_t *)malloc(sz);
    if (!data) { close(fd); return NULL; }
    size_t done = 0;
    while (done < sz) {
        ssize_t n = read(fd, data + done, sz - done);
        if (n <= 0) break;
        done += (size_t)n;
    }
    close(fd);
    if (done != sz) { free(data); return NULL; }
    *out_size = sz;
    return data;
}

static const uint8_t *select_macho_slice(const uint8_t *file_data, size_t file_size,
                                         cpu_type_t target_cpu, cpu_subtype_t target_sub,
                                         size_t *out_slice_size) {
    if (file_size < sizeof(struct mach_header_64)) return NULL;
    uint32_t magic = *(const uint32_t *)file_data;
    if (magic == MH_MAGIC_64) {
        *out_slice_size = file_size;
        return file_data;
    }
    if (magic == FAT_CIGAM || magic == FAT_MAGIC) {
        bool swap = (magic == FAT_CIGAM);
        uint32_t nfat = swap ? OSSwapInt32(*(const uint32_t *)(file_data + 4))
                             : *(const uint32_t *)(file_data + 4);
        const struct fat_arch *archs = (const struct fat_arch *)(file_data + 8);
        const uint8_t *fallback = NULL;
        size_t fallback_sz = 0;
        for (uint32_t i = 0; i < nfat && (8 + (i + 1) * sizeof(struct fat_arch) <= file_size); i++) {
            cpu_type_t ct = (cpu_type_t)(swap ? OSSwapInt32(archs[i].cputype) : archs[i].cputype);
            cpu_subtype_t cs = (cpu_subtype_t)(swap ? OSSwapInt32(archs[i].cpusubtype) : archs[i].cpusubtype);
            uint32_t off = swap ? OSSwapInt32(archs[i].offset) : archs[i].offset;
            uint32_t sz = swap ? OSSwapInt32(archs[i].size) : archs[i].size;
            if ((size_t)off + sz <= file_size && ct == target_cpu) {
                if ((cs & ~CPU_SUBTYPE_MASK) == (target_sub & ~CPU_SUBTYPE_MASK)) {
                    *out_slice_size = sz;
                    return file_data + off;
                }
                fallback = file_data + off;
                fallback_sz = sz;
            }
        }
        if (fallback) {
            *out_slice_size = fallback_sz;
            return fallback;
        }
    }
    return NULL;
}

/* Count SignerInfo / PKCS7 SignedData rough marker occurrences in CMS wrapper.
 * Proper full ASN.1 walk checks SignedData -> signerInfos SET OF SignerInfo. */
static int count_cms_signers(const uint8_t *der, size_t len) {
    /* Minimal DER parser to locate SignedData.signerInfos SET element count */
    if (!der || len < 16) return 0;
    size_t pos = 0;
    if (der[pos] != 0x30) return 0;
    /* Helper lambda-style macro to read DER length */
    #define READ_LEN(buf, blen, idx, out_l) do { \
        if ((idx) >= (blen)) return -1; \
        uint8_t _b = (buf)[(idx)++]; \
        if ((_b & 0x80) == 0) { (out_l) = _b; } \
        else { \
            uint8_t _n = _b & 0x7f; \
            if (_n == 0 || _n > 4 || (idx) + _n > (blen)) return -1; \
            (out_l) = 0; \
            for (uint8_t _k = 0; _k < _n; _k++) (out_l) = ((out_l) << 8) | (buf)[(idx)++]; \
        } \
    } while (0)

    size_t outer_len = 0; pos = 1;
    READ_LEN(der, len, pos, outer_len);
    if (pos + outer_len > len) outer_len = len - pos;
    size_t outer_end = pos + outer_len;

    /* ContentType OID (1.2.840.113549.1.7.2 signedData) */
    if (pos >= outer_end || der[pos++] != 0x06) return -1;
    size_t oid_len = 0; READ_LEN(der, outer_end, pos, oid_len);
    pos += oid_len;
    if (pos >= outer_end || der[pos++] != 0xA0) return -1;
    size_t ctx_len = 0; READ_LEN(der, outer_end, pos, ctx_len);
    if (pos + ctx_len > outer_end) return -1;
    size_t sd_start = pos;
    if (sd_start >= outer_end || der[pos++] != 0x30) return -1;
    size_t sd_len = 0; READ_LEN(der, outer_end, pos, sd_len);
    size_t sd_end = (pos + sd_len <= outer_end) ? pos + sd_len : outer_end;

    /* Walk top-level children of SignedData; last SET (tag 0x31) is signerInfos */
    size_t last_set_start = 0, last_set_end = 0;
    while (pos < sd_end) {
        uint8_t tag = der[pos++];
        size_t clen = 0; READ_LEN(der, sd_end, pos, clen);
        if (pos + clen > sd_end) break;
        if (tag == 0x31) {
            last_set_start = pos;
            last_set_end = pos + clen;
        }
        pos += clen;
    }
    if (last_set_start == 0) return 0;
    int signers = 0;
    size_t p = last_set_start;
    while (p < last_set_end) {
        if (der[p++] != 0x30) break;
        size_t slen = 0; READ_LEN(der, last_set_end, p, slen);
        if (p + slen > last_set_end) break;
        signers++;
        p += slen;
    }
    #undef READ_LEN
    return signers;
}

static bool verify_codedirectory_pages(const uint8_t *slice, size_t slice_size,
                                       const uint8_t *cd, size_t cd_len,
                                       char *cdhash_hex, size_t cdhash_cap,
                                       char *team_id_out, size_t team_cap,
                                       char *ident_out, size_t ident_cap,
                                       uint32_t *cd_flags_out,
                                       int *page_mismatch_out,
                                       int *pages_checked_out, uint32_t *expected_pages) {
    *page_mismatch_out = 0;
    *pages_checked_out = 0;
    if (cd_len < 44) return false;

    uint32_t magic = read_be32(cd + 0);
    uint32_t length = read_be32(cd + 4);
    uint32_t version = read_be32(cd + 8);
    uint32_t flags = read_be32(cd + 12);
    uint32_t hash_offset = read_be32(cd + 16);
    uint32_t ident_offset = read_be32(cd + 20);
    uint32_t n_code_slots = read_be32(cd + 28);
    uint32_t code_limit = read_be32(cd + 32);
    uint8_t hash_size = cd[36];
    uint8_t hash_type = cd[37];
    uint8_t page_size_log2 = cd[39];
    uint32_t team_offset = (version >= 0x20200 && cd_len >= 52) ? read_be32(cd + 48) : 0;

    if (magic != ENV_CSMAGIC_CODEDIRECTORY || length > cd_len || length < 44) return false;
    *cd_flags_out = flags;

    /* CDHash = SHA-256 or SHA-1 of the CodeDirectory blob (first 20 bytes typical for SHA-256 truncated, report full SHA-256) */
    if (hash_type == 2) {
        uint8_t digest[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256(cd, (CC_LONG)length, digest);
        if (cdhash_cap >= 41) bytes_to_hex(digest, 20, cdhash_hex);
    } else if (hash_type == 1) {
        uint8_t digest[CC_SHA1_DIGEST_LENGTH];
        CC_SHA1(cd, (CC_LONG)length, digest);
        if (cdhash_cap >= 41) bytes_to_hex(digest, 20, cdhash_hex);
    }

    if (ident_offset > 0 && ident_offset < length) {
        if (!memchr(cd + ident_offset, 0, length - ident_offset)) return false;
        strncpy(ident_out, (const char *)(cd + ident_offset), ident_cap - 1);
        ident_out[ident_cap - 1] = '\0';
    }
    if (team_offset > 0 && team_offset < length) {
        if (!memchr(cd + team_offset, 0, length - team_offset)) return false;
        strncpy(team_id_out, (const char *)(cd + team_offset), team_cap - 1);
        team_id_out[team_cap - 1] = '\0';
    }

    if (hash_type == 2 && hash_size == CC_SHA256_DIGEST_LENGTH && page_size_log2 > 0 && page_size_log2 <= 20) {
        size_t page_size = (size_t)1u << page_size_log2;
        *expected_pages = (uint32_t)(((size_t)code_limit + page_size - 1) / page_size);
        if (*expected_pages && *expected_pages == n_code_slots && code_limit <= slice_size && (size_t)hash_offset + (size_t)n_code_slots * hash_size <= length) {
            for (uint32_t i = 0; i < n_code_slots; i++) {
                size_t start = (size_t)i * page_size;
                if (start >= code_limit) break;
                size_t chunk = (start + page_size <= code_limit) ? page_size : (code_limit - start);
                uint8_t calc[CC_SHA256_DIGEST_LENGTH];
                CC_SHA256(slice + start, (CC_LONG)chunk, calc);
                const uint8_t *expected = cd + hash_offset + (size_t)i * hash_size;
                if (memcmp(calc, expected, CC_SHA256_DIGEST_LENGTH) != 0) {
                    (*page_mismatch_out)++;
                }
                (*pages_checked_out)++;
            }
        }
    }
    return true;
}

char *env_file_sha256_hex(const char *path) {
    size_t sz = 0;
    uint8_t *data = read_entire_file(path, &sz);
    if (!data) return NULL;
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data, (CC_LONG)sz, digest);
    free(data);
    char *hex = (char *)malloc(CC_SHA256_DIGEST_LENGTH * 2 + 1);
    if (!hex) return NULL;
    bytes_to_hex(digest, CC_SHA256_DIGEST_LENGTH, hex);
    return hex;
}

char *env_macho_text_hashes_json(const char *exec_path) {
    strbuf_t sb;
    sb_init(&sb);

    const struct mach_header_64 *mem_hdr = (const struct mach_header_64 *)_dyld_get_image_header(0);
    intptr_t slide = _dyld_get_image_vmaddr_slide(0);
    if (!mem_hdr || mem_hdr->magic != MH_MAGIC_64) {
        sb_append(&sb, "{\"ok\":false,\"error\":\"no_main_header\"}");
        return sb_finish(&sb);
    }

    uint64_t text_mem_addr = 0, text_mem_size = 0;
    uint64_t text_file_off = 0, text_file_size = 0;
    uint32_t text_initprot = 0, text_maxprot = 0;
    bool has_restrict = false;
    uint32_t cryptid = 0;
    bool has_crypt = false;

    const uint8_t *p = (const uint8_t *)(mem_hdr + 1);
    for (uint32_t i = 0; i < mem_hdr->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)p;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strncmp(seg->segname, "__TEXT", 16) == 0) {
                text_initprot = seg->initprot;
                text_maxprot = seg->maxprot;
                const struct section_64 *sect = (const struct section_64 *)(seg + 1);
                for (uint32_t s = 0; s < seg->nsects; s++) {
                    if (strncmp(sect[s].sectname, "__text", 16) == 0) {
                        text_mem_addr = sect[s].addr + (uint64_t)slide;
                        text_mem_size = sect[s].size;
                        text_file_off = sect[s].offset;
                        text_file_size = sect[s].size;
                    }
                }
            } else if (strncmp(seg->segname, "__RESTRICT", 16) == 0) {
                const struct section_64 *sect = (const struct section_64 *)(seg + 1);
                for (uint32_t s = 0; s < seg->nsects; s++) {
                    if (strcmp(sect[s].sectname, "__restrict") == 0) has_restrict = true;
                }
            }
        } else if (lc->cmd == LC_ENCRYPTION_INFO_64) {
            const struct encryption_info_command_64 *ec = (const struct encryption_info_command_64 *)lc;
            has_crypt = true;
            cryptid = ec->cryptid;
        }
        p += lc->cmdsize;
    }

    char mem_hex[CC_SHA256_DIGEST_LENGTH * 2 + 1] = {0};
    char disk_hex[CC_SHA256_DIGEST_LENGTH * 2 + 1] = {0};
    bool text_writable = false, text_protection_ok = false;
    bool mem_disk_match = false;
    uint32_t first_diff_offset = 0;
    int diff_byte_count = 0;

    if (text_mem_addr != 0 && text_mem_size > 0) {
        uint8_t digest[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256((const void *)(uintptr_t)text_mem_addr, (CC_LONG)text_mem_size, digest);
        bytes_to_hex(digest, CC_SHA256_DIGEST_LENGTH, mem_hex);

        vm_address_t qaddr = (vm_address_t)text_mem_addr;
        vm_size_t qsize = 0;
        vm_region_basic_info_data_64_t binfo;
        mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t obj = MACH_PORT_NULL;
        if (vm_region_64(mach_task_self(), &qaddr, &qsize, VM_REGION_BASIC_INFO_64,
                         (vm_region_info_t)&binfo, &cnt, &obj) == KERN_SUCCESS) {
            text_protection_ok = qaddr <= text_mem_addr && (text_mem_addr - qaddr) < qsize;
            text_writable = (binfo.protection & VM_PROT_WRITE) != 0;
            if (MACH_PORT_VALID(obj)) mach_port_deallocate(mach_task_self(), obj);
        }
    }

    size_t file_size = 0;
    uint8_t *file_data = read_entire_file(exec_path, &file_size);
    bool disk_ok = false;
    uint32_t disk_cryptid = 0;
    if (file_data) {
        size_t slice_size = 0;
        const uint8_t *slice = select_macho_slice(file_data, file_size,
                                                  mem_hdr->cputype, mem_hdr->cpusubtype,
                                                  &slice_size);
        if (slice && slice_size >= sizeof(struct mach_header_64)) {
            const struct mach_header_64 *dh = (const struct mach_header_64 *)slice;
            const uint8_t *dp = slice + sizeof(struct mach_header_64);
            uint64_t d_off = 0, d_sz = 0;
            for (uint32_t i = 0; i < dh->ncmds && (size_t)(dp - slice) + 8 <= slice_size; i++) {
                const struct load_command *lc = (const struct load_command *)dp;
                if (lc->cmdsize < 8 || (size_t)(dp - slice) + lc->cmdsize > slice_size) { sb.failed = true; break; }
                if (lc->cmd == LC_SEGMENT_64) {
                    const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
                    if (lc->cmdsize < sizeof(*seg)) { sb.failed = true; break; }
                    if (seg->nsects > (lc->cmdsize - sizeof(*seg)) / sizeof(struct section_64)) { sb.failed = true; break; }
                    if (strncmp(seg->segname, "__TEXT", 16) == 0) {
                        const struct section_64 *sect = (const struct section_64 *)(seg + 1);
                        for (uint32_t s = 0; s < seg->nsects; s++) {
                            if (strncmp(sect[s].sectname, "__text", 16) == 0) {
                                d_off = sect[s].offset;
                                d_sz = sect[s].size;
                            }
                        }
                    }
                } else if (lc->cmd == LC_ENCRYPTION_INFO_64) {
                    const struct encryption_info_command_64 *ec = (const struct encryption_info_command_64 *)lc;
                    if (lc->cmdsize < sizeof(*ec)) { sb.failed = true; break; }
                    disk_cryptid = ec->cryptid;
                }
                dp += lc->cmdsize;
            }
            if (d_off > 0 && d_sz > 0 && d_off <= slice_size && d_sz <= slice_size - d_off) {
                disk_ok = true;
                uint8_t digest[CC_SHA256_DIGEST_LENGTH];
                CC_SHA256(slice + d_off, (CC_LONG)d_sz, digest);
                bytes_to_hex(digest, CC_SHA256_DIGEST_LENGTH, disk_hex);
                if (d_sz == text_mem_size && text_mem_addr != 0) {
                    const uint8_t *mptr = (const uint8_t *)(uintptr_t)text_mem_addr;
                    const uint8_t *dptr = slice + d_off;
                    if (memcmp(mptr, dptr, (size_t)d_sz) == 0) {
                        mem_disk_match = true;
                    } else {
                        bool first_set = false;
                        for (size_t k = 0; k < (size_t)d_sz; k++) {
                            if (mptr[k] != dptr[k]) {
                                if (!first_set) { first_diff_offset = (uint32_t)k; first_set = true; }
                                diff_byte_count++;
                                if (diff_byte_count >= 1024) break;
                            }
                        }
                    }
                }
            }
        }
        free(file_data);
    }

    char tmp[1024];
    snprintf(tmp, sizeof(tmp),
             "{\"ok\":true,\"disk_ok\":%s,\"text_size\":%llu,\"disk_text_off\":%llu,"
             "\"mem_sha256\":\"%s\",\"disk_sha256\":\"%s\",\"mem_disk_match\":%s,"
             "\"text_protection_ok\":%s,\"text_writable\":%s,\"text_initprot\":%u,\"text_maxprot\":%u,"
             "\"has_restrict\":%s,\"has_crypt\":%s,\"mem_cryptid\":%u,\"disk_cryptid\":%u,"
             "\"first_diff_offset\":%u,\"diff_byte_count\":%d}",
             disk_ok ? "true" : "false",
             (unsigned long long)text_mem_size,
             (unsigned long long)text_file_off,
             mem_hex, disk_hex,
             mem_disk_match ? "true" : "false",
             text_protection_ok ? "true" : "false", text_writable ? "true" : "false",
             text_initprot, text_maxprot,
             has_restrict ? "true" : "false",
             has_crypt ? "true" : "false",
             cryptid, disk_cryptid,
             first_diff_offset, diff_byte_count);
    sb_append(&sb, tmp);
    (void)text_file_size;
    return sb_finish(&sb);
}

char *env_macho_audit_self_json(const char *exec_path) {
    strbuf_t sb;
    sb_init(&sb);

    const struct mach_header_64 *mem_hdr = (const struct mach_header_64 *)_dyld_get_image_header(0);
    size_t file_size = 0;
    uint8_t *file_data = read_entire_file(exec_path, &file_size);
    if (!file_data || !mem_hdr) {
        if (file_data) free(file_data);
        sb_append(&sb, "{\"ok\":false}");
        return sb_finish(&sb);
    }

    size_t slice_size = 0;
    const uint8_t *slice = select_macho_slice(file_data, file_size,
                                              mem_hdr->cputype, mem_hdr->cpusubtype,
                                              &slice_size);
    if (!slice || slice_size < sizeof(struct mach_header_64)) {
        free(file_data);
        sb_append(&sb, "{\"ok\":false,\"error\":\"bad_slice\"}");
        return sb_finish(&sb);
    }

    const struct mach_header_64 *dh = (const struct mach_header_64 *)slice;
    const uint8_t *p = slice + sizeof(struct mach_header_64);
    const uint8_t *end = slice + slice_size;

    strbuf_t dylibs, rpaths;
    sb_init(&dylibs); sb_append(&dylibs, "[");
    sb_init(&rpaths); sb_append(&rpaths, "[");
    bool first_d = true, first_r = true;

    uint32_t cs_off = 0, cs_size = 0;
    bool saw_signature = false;
    bool has_restrict = false;
    uint32_t cryptid = 0;
    bool has_crypt = false;

    for (uint32_t i = 0; i < dh->ncmds; i++) {
        if (end - p < 8) { sb.failed = true; break; }
        const struct load_command *lc = (const struct load_command *)p;
        if (lc->cmdsize < 8 || lc->cmdsize > (size_t)(end - p)) { sb.failed = true; break; }

        if (lc->cmd == LC_LOAD_DYLIB || lc->cmd == LC_LOAD_WEAK_DYLIB ||
            lc->cmd == LC_REEXPORT_DYLIB || lc->cmd == LC_LOAD_UPWARD_DYLIB) {
            const struct dylib_command *dc = (const struct dylib_command *)lc;
            if (lc->cmdsize < sizeof(*dc)) { sb.failed = true; break; }
            if (dc->dylib.name.offset >= lc->cmdsize) { sb.failed = true; break; }
            {
                const char *name = (const char *)(p + dc->dylib.name.offset);
                if (!memchr(name, 0, lc->cmdsize - dc->dylib.name.offset)) { sb.failed = true; break; }
                if (!first_d) sb_append(&dylibs, ",");
                first_d = false;
                sb_append_json_str(&dylibs, name);
            }
        } else if (lc->cmd == LC_RPATH) {
            const struct rpath_command *rc = (const struct rpath_command *)lc;
            if (lc->cmdsize < sizeof(*rc)) { sb.failed = true; break; }
            if (rc->path.offset >= lc->cmdsize) { sb.failed = true; break; }
            {
                const char *name = (const char *)(p + rc->path.offset);
                if (!memchr(name, 0, lc->cmdsize - rc->path.offset)) { sb.failed = true; break; }
                if (!first_r) sb_append(&rpaths, ",");
                first_r = false;
                sb_append_json_str(&rpaths, name);
            }
        } else if (lc->cmd == LC_CODE_SIGNATURE) {
            const struct linkedit_data_command *ld = (const struct linkedit_data_command *)lc;
            if (lc->cmdsize < sizeof(*ld)) { sb.failed = true; break; }
            saw_signature = true;
            cs_off = ld->dataoff;
            cs_size = ld->datasize;
        } else if (lc->cmd == LC_ENCRYPTION_INFO_64) {
            const struct encryption_info_command_64 *ec = (const struct encryption_info_command_64 *)lc;
            if (lc->cmdsize < sizeof(*ec)) { sb.failed = true; break; }
            has_crypt = true;
            cryptid = ec->cryptid;
        } else if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (lc->cmdsize < sizeof(*seg)) { sb.failed = true; break; }
            if (strncmp(seg->segname, "__RESTRICT", 16) == 0) has_restrict = true;
        }
        p += lc->cmdsize;
    }
    sb_append(&dylibs, "]");
    sb_append(&rpaths, "]");

    bool has_cs = saw_signature;
    bool superblob_ok = false;
    char cdhash_hex[64] = {0};
    char team_id[128] = {0};
    char ident[256] = {0};
    uint32_t cd_flags = 0;
    int page_mismatch = 0;
    int pages_checked = 0;
    uint32_t expected_pages = 0;
    bool directory_ok = false;
    int cms_signers = 0;
    bool has_cms = false;
    bool has_der_ent = false;
    char *ent_xml = NULL;

    if (cs_off > 0 && cs_size > 12 && (size_t)cs_off + cs_size <= slice_size) {
        has_cs = true;
        const uint8_t *cs = slice + cs_off;
        uint32_t smagic = read_be32(cs);
        uint32_t slen = read_be32(cs + 4);
        uint32_t scount = read_be32(cs + 8);
        if (smagic == ENV_CSMAGIC_EMBEDDED_SIGNATURE && slen <= cs_size && 12 + (size_t)scount * 8 <= slen) {
            superblob_ok = true;
            for (uint32_t i = 0; i < scount; i++) {
                uint32_t slot_type = read_be32(cs + 12 + i * 8);
                uint32_t slot_off = read_be32(cs + 16 + i * 8);
                if ((size_t)slot_off + 8 > slen) { superblob_ok = false; break; }
                const uint8_t *blob = cs + slot_off;
                uint32_t bmagic = read_be32(blob);
                uint32_t blen = read_be32(blob + 4);
                if (blen < 8 || (size_t)slot_off + blen > slen) { superblob_ok = false; break; }

                if (slot_type == ENV_CSSLOT_CODEDIRECTORY && bmagic == ENV_CSMAGIC_CODEDIRECTORY) {
                    directory_ok = verify_codedirectory_pages(slice, slice_size, blob, blen,
                                               cdhash_hex, sizeof(cdhash_hex),
                                               team_id, sizeof(team_id),
                                               ident, sizeof(ident),
                                               &cd_flags, &page_mismatch, &pages_checked, &expected_pages);
                } else if (slot_type == ENV_CSSLOT_ENTITLEMENTS && bmagic == ENV_CSMAGIC_EMBEDDED_ENT && blen > 8) {
                    size_t xlen = blen - 8;
                    ent_xml = (char *)malloc(xlen + 1);
                    if (ent_xml) {
                        memcpy(ent_xml, blob + 8, xlen);
                        ent_xml[xlen] = '\0';
                    }
                } else if (slot_type == ENV_CSSLOT_DER_ENTITLEMENTS && bmagic == ENV_CSMAGIC_EMBEDDED_DER_ENT) {
                    has_der_ent = true;
                } else if (slot_type == ENV_CSSLOT_SIGNATURESLOT && bmagic == ENV_CSMAGIC_BLOBWRAPPER && blen > 8) {
                    has_cms = true;
                    cms_signers = count_cms_signers(blob + 8, blen - 8);
                }
            }
        }
    }

    sb_append(&sb, "{\"ok\":true,\"cputype\":");
    char *num = NULL;
    int written = asprintf(&num, "%d,\"cpusubtype\":%d,\"file_size\":%zu,\"slice_size\":%zu,"
             "\"has_crypt\":%s,\"cryptid\":%u,\"has_restrict\":%s,"
             "\"has_cs\":%s,\"superblob_ok\":%s,\"cd_flags\":%u,"
             "\"directory_ok\":%s,\"expected_pages\":%u,\"pages_checked\":%d,\"page_mismatch\":%d,"
             "\"has_cms\":%s,\"cms_signers\":%d,\"has_der_entitlements\":%s,",
             (int)dh->cputype, (int)dh->cpusubtype, file_size, slice_size,
             has_crypt ? "true" : "false", cryptid, has_restrict ? "true" : "false",
             has_cs ? "true" : "false", superblob_ok ? "true" : "false", cd_flags,
             directory_ok ? "true" : "false", expected_pages, pages_checked, page_mismatch,
             has_cms ? "true" : "false", cms_signers, has_der_ent ? "true" : "false");
    if (written < 0 || !num) sb.failed = true;
    else { sb_append_raw(&sb, num, (size_t)written); free(num); }
    sb_append(&sb, "\"cdhash\":"); sb_append_json_str(&sb, cdhash_hex);
    sb_append(&sb, ",\"team_id\":"); sb_append_json_str(&sb, team_id);
    sb_append(&sb, ",\"identifier\":"); sb_append_json_str(&sb, ident);
    sb_append(&sb, ",\"entitlements_xml\":"); sb_append_json_str(&sb, ent_xml ? ent_xml : "");
    sb_append(&sb, ",\"load_dylibs\":"); sb_append(&sb, dylibs.buf);
    sb_append(&sb, ",\"rpaths\":"); sb_append(&sb, rpaths.buf);
    sb_append(&sb, "}");

    if (dylibs.failed || rpaths.failed) sb.failed = true;
    free(dylibs.buf);
    free(rpaths.buf);
    if (ent_xml) free(ent_xml);
    free(file_data);
    return sb_finish(&sb);
}

static bool is_allowed_got_target(const char *fname) {
    if (!fname) return false;
    if (strncmp(fname, "/usr/lib/", 9) == 0) return true;
    if (strncmp(fname, "/System/Library/", 16) == 0) return true;
    if (strncmp(fname, "/System/Cryptexes/", 18) == 0) return true;
    if (strncmp(fname, "/private/preboot/Cryptexes/", 27) == 0) return true;
    const char *self_name = _dyld_get_image_name(0);
    if (self_name && strcmp(fname, self_name) == 0) return true;
    if (strstr(fname, ".app/") != NULL) return true;
    return false;
}

char *env_got_audit_self_json(void) {
    strbuf_t sb, bad;
    sb_init(&sb);
    sb_init(&bad);
    sb_append(&bad, "[");
    bool first = true;
    int total_slots = 0, suspicious = 0;

    const struct mach_header_64 *hdr = (const struct mach_header_64 *)_dyld_get_image_header(0);
    intptr_t slide = _dyld_get_image_vmaddr_slide(0);
    if (!hdr || hdr->magic != MH_MAGIC_64) {
        free(bad.buf);
        sb_append(&sb, "{\"ok\":false}");
        return sb_finish(&sb);
    }

    const uint8_t *p = (const uint8_t *)(hdr + 1);
    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)p;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            const struct section_64 *sect = (const struct section_64 *)(seg + 1);
            for (uint32_t s = 0; s < seg->nsects; s++) {
                uint32_t stype = sect[s].flags & SECTION_TYPE;
                bool is_got = (stype == S_NON_LAZY_SYMBOL_POINTERS ||
                               stype == S_LAZY_SYMBOL_POINTERS ||
                               strcmp(sect[s].sectname, "__got") == 0 ||
                               strcmp(sect[s].sectname, "__la_symbol_ptr") == 0);
                if (!is_got || sect[s].size < sizeof(void *)) continue;
                void **slots = (void **)(uintptr_t)(sect[s].addr + (uint64_t)slide);
                size_t n = (size_t)sect[s].size / sizeof(void *);
                for (size_t k = 0; k < n; k++) {
                    void *raw_ptr = slots[k];
                    if (!raw_ptr) continue;
                    void *target = ENV_STRIP_PTR(raw_ptr);
                    uintptr_t tval = (uintptr_t)target;
                    /* Skip unslid/chained metadata values */
                    if (tval < 0x100000000ULL) continue;
                    total_slots++;
                    Dl_info info;
                    memset(&info, 0, sizeof(info));
                    if (dladdr(target, &info) == 0 || !is_allowed_got_target(info.dli_fname)) {
                        suspicious++;
                        if (suspicious <= 32) {
                            if (!first) sb_append(&bad, ",");
                            first = false;
                            char item[256];
                            snprintf(item, sizeof(item), "{\"sect\":\"%s\",\"addr\":\"0x%lx\",\"image\":",
                                     sect[s].sectname, (unsigned long)tval);
                            sb_append(&bad, item);
                            sb_append_json_str(&bad, info.dli_fname ? info.dli_fname : "<anon>");
                            sb_append(&bad, "}");
                        }
                    }
                }
            }
        }
        p += lc->cmdsize;
    }
    sb_append(&bad, "]");

    char head[128];
    snprintf(head, sizeof(head), "{\"ok\":true,\"total_slots\":%d,\"suspicious\":%d,\"entries\":",
             total_slots, suspicious);
    sb_append(&sb, head);
    sb_append(&sb, bad.buf);
    sb_append(&sb, "}");
    if (bad.failed) sb.failed = true;
    free(bad.buf);
    return sb_finish(&sb);
}
