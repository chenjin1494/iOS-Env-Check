#ifndef ENV_NATIVE_JSON_BUFFER_H
#define ENV_NATIVE_JSON_BUFFER_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Every failed append invalidates the entire result. This also propagates a
// nested buffer's failure when its contents are appended to a parent.
typedef struct {
    char *buf;
    size_t len;
    size_t cap;
    bool failed;
} strbuf_t;

static inline void sb_init(strbuf_t *sb) {
    *sb = (strbuf_t){0};
    sb->cap = 512;
    sb->buf = (char *)malloc(sb->cap);
    if (sb->buf) sb->buf[0] = '\0';
    else sb->failed = true;
}

static inline void sb_invalidate(strbuf_t *sb) {
    free(sb->buf);
    sb->buf = NULL;
    sb->failed = true;
}

static inline void sb_append_raw(strbuf_t *sb, const char *text, size_t count) {
    if (sb->failed) return;
    if (!text || count >= SIZE_MAX - sb->len) { sb_invalidate(sb); return; }
    size_t needed = sb->len + count + 1;
    if (needed > sb->cap) {
        size_t capacity = sb->cap;
        while (capacity < needed) {
            if (capacity > SIZE_MAX / 2) { sb_invalidate(sb); return; }
            capacity *= 2;
        }
        char *next = (char *)realloc(sb->buf, capacity);
        if (!next) { sb_invalidate(sb); return; }
        sb->buf = next;
        sb->cap = capacity;
    }
    memcpy(sb->buf + sb->len, text, count);
    sb->len += count;
    sb->buf[sb->len] = '\0';
}

static inline void sb_append(strbuf_t *sb, const char *text) {
    sb_append_raw(sb, text, text ? strlen(text) : 0);
}

static inline void sb_append_json_str(strbuf_t *sb, const char *text) {
    sb_append_raw(sb, "\"", 1);
    if (text) {
        for (const unsigned char *p = (const unsigned char *)text; *p && !sb->failed; ++p) {
            if (*p == '"' || *p == '\\') {
                char escaped[] = {'\\', (char)*p};
                sb_append_raw(sb, escaped, 2);
            } else if (*p < 0x20) {
                char escaped[7];
                snprintf(escaped, sizeof(escaped), "\\u%04x", (unsigned)*p);
                sb_append_raw(sb, escaped, 6);
            } else {
                sb_append_raw(sb, (const char *)p, 1);
            }
        }
    }
    sb_append_raw(sb, "\"", 1);
}

static inline char *sb_finish(strbuf_t *sb) {
    if (sb->failed) sb_invalidate(sb);
    char *out = sb->buf;
    sb->buf = NULL;
    return out;
}

#endif
