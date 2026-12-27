/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "compat.h"
#include "rules.h"
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/sha.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

char last_error[320];
char data_root[PATH_CAP] = "/data/payload-compat";
char browse_root[PATH_CAP] = "";
static const Edit edits[] = {{0x1e1, 0x13600000, 0x14420000}, {0x1f8, 0xff340000, 0xff320000},
                             {0x209, 0x028c9e80, 0x028d9ea0}, {0x21a, 0x00d9c064, 0x00da4064},
                             {0x22b, 0x0314b510, 0x0315b510}, {0x23b, 0x02098228, 0x020a8878}};

int fail(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(last_error, sizeof last_error, fmt, ap);
    va_end(ap);
    return -1;
}
int json_add(Json *j, const char *fmt, ...) {
    va_list ap, cp;
    va_start(ap, fmt);
    va_copy(cp, ap);
    int n = vsnprintf(NULL, 0, fmt, cp);
    va_end(cp);
    if (n < 0 || (size_t)n > 4 * 1024 * 1024 || j->n + (size_t)n + 1 > 4 * 1024 * 1024) {
        va_end(ap);
        return fail("Response too large");
    }
    size_t need = j->n + (size_t)n + 1;
    if (need > j->cap) {
        size_t cap = need * 2;
        char *p = realloc(j->p, cap);
        if (!p) {
            va_end(ap);
            return fail("Out of memory");
        }
        j->p = p;
        j->cap = cap;
    }
    vsnprintf(j->p + j->n, j->cap - j->n, fmt, ap);
    va_end(ap);
    j->n += (size_t)n;
    return 0;
}
int json_string(Json *j, const char *s) {
    if (json_add(j, "\""))
        return -1;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '"' || *p == '\\') {
            if (json_add(j, "\\%c", *p))
                return -1;
        } else if (*p < 32) {
            if (json_add(j, "\\u%04x", *p))
                return -1;
        } else if (json_add(j, "%c", *p))
            return -1;
    }
    return json_add(j, "\"");
}
void json_free(Json *j) {
    free(j->p);
    memset(j, 0, sizeof *j);
}
void digest(const void *p, size_t n, char out[65]) {
    unsigned char sha[32];
    SHA256(p, n, sha);
    for (size_t i = 0; i < 32; i++)
        snprintf(out + i * 2, 3, "%02x", sha[i]);
    out[64] = 0;
}
int read_blob(const char *path, unsigned char **out, size_t *n) {
    *out = NULL;
    *n = 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return fail("Cannot open file: %s", strerror(errno));
    struct stat a, b;
    if (fstat(fd, &a) || !S_ISREG(a.st_mode) || a.st_size < 0 ||
        (uint64_t)a.st_size > MAX_PAYLOAD) {
        close(fd);
        return fail("Select a regular file of at most 64 MiB");
    }
    size_t size = (size_t)a.st_size, at = 0;
    unsigned char *p = malloc(size ? size : 1);
    if (!p) {
        close(fd);
        return fail("Out of memory");
    }
    while (at < size) {
        ssize_t got = read(fd, p + at, size - at);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0) {
            free(p);
            close(fd);
            return fail("File changed or could not be read");
        }
        at += (size_t)got;
    }
    if (fstat(fd, &b) || a.st_ino != b.st_ino || a.st_dev != b.st_dev || a.st_size != b.st_size ||
        a.st_mtime != b.st_mtime) {
        free(p);
        close(fd);
        return fail("File changed while reading");
    }
    close(fd);
    *out = p;
    *n = size;
    return 0;
}
static int under(const char *p, const char *root) {
    size_t n = strlen(root);
    return !strncmp(p, root, n) && (p[n] == 0 || p[n] == '/');
}
int canonical(const char *path, char out[PATH_CAP]) {
    char resolved[PATH_MAX];
    struct stat st;
    if (!path || path[0] != '/' || strlen(path) >= PATH_CAP)
        return fail("Select an absolute path shorter than 1024 bytes");
    for (const unsigned char *p = (const unsigned char *)path; *p; p++)
        if (*p < 32 || *p == 127)
            return fail("Control characters are not supported in paths");
    if (lstat(path, &st) || S_ISLNK(st.st_mode) || !realpath(path, resolved))
        return fail("Path is missing or is a symbolic link");
    if (strlen(resolved) >= PATH_CAP)
        return fail("Path is too long");
    if (browse_root[0] ? !under(resolved, browse_root)
                       : (!under(resolved, "/data") && !under(resolved, "/mnt")))
        return fail("Select a path under /data or /mnt");
    strcpy(out, resolved);
    return 0;
}
typedef struct {
    Elf64_Ehdr h;
    Elf64_Phdr ph[128];
    size_t count;
} Image;
static int span(size_t n, uint64_t at, uint64_t size) { return at <= n && size <= n - at; }
static int image(const unsigned char *p, size_t n, Image *im) {
    if (n < sizeof im->h)
        return -1;
    memcpy(&im->h, p, sizeof im->h);
    Elf64_Ehdr *h = &im->h;
    if (memcmp(h->e_ident, "\177ELF\2\1\1", 7) || h->e_machine != EM_X86_64 ||
        (h->e_type != ET_EXEC && h->e_type != ET_DYN) || h->e_version != EV_CURRENT ||
        h->e_ehsize != sizeof *h || h->e_phentsize != sizeof(Elf64_Phdr) || !h->e_phnum ||
        h->e_phnum > 128 || !span(n, h->e_phoff, (uint64_t)h->e_phnum * sizeof(Elf64_Phdr)))
        return -1;
    if (h->e_shnum && (h->e_shentsize != sizeof(Elf64_Shdr) || h->e_shnum > 4096 ||
                       !span(n, h->e_shoff, (uint64_t)h->e_shnum * sizeof(Elf64_Shdr))))
        return -1;
    im->count = h->e_phnum;
    int executable = 0;
    for (size_t i = 0; i < im->count; i++) {
        memcpy(&im->ph[i], p + h->e_phoff + i * sizeof(Elf64_Phdr), sizeof(Elf64_Phdr));
        Elf64_Phdr *s = &im->ph[i];
        if (!span(n, s->p_offset, s->p_filesz) || s->p_filesz > s->p_memsz ||
            s->p_vaddr > UINT64_MAX - s->p_memsz)
            return -1;
        if (s->p_type == PT_LOAD && (s->p_flags & PF_X) && s->p_filesz)
            executable = 1;
    }
    return executable ? 0 : -1;
}
static int mapped(const Image *im, uint64_t va, int executable) {
    for (size_t i = 0; i < im->count; i++) {
        const Elf64_Phdr *p = &im->ph[i];
        if (p->p_type == PT_LOAD && (p->p_flags & (executable ? PF_X : PF_R)) && va >= p->p_vaddr &&
            va - p->p_vaddr < p->p_memsz)
            return 1;
    }
    return 0;
}
static int match(const unsigned char *p, const unsigned char *gold, const Rule *r, const Image *im,
                 uint64_t va) {
    size_t at = 0;
    for (size_t i = 0; i < r->nrefs; i++) {
        const Ref *ref = &r->refs[i];
        if (ref->at < at || ref->at + 4 > r->size || ref->end > r->size ||
            memcmp(p + at, gold + at, ref->at - at))
            return 0;
        int32_t disp;
        memcpy(&disp, p + ref->at, 4);
        if (va > UINT64_MAX - ref->end)
            return 0;
        uint64_t end = va + ref->end, target;
        if (disp < 0) {
            uint64_t d = (uint64_t)(-(int64_t)disp);
            if (d > end)
                return 0;
            target = end - d;
        } else {
            if (end > UINT64_MAX - (uint32_t)disp)
                return 0;
            target = end + (uint32_t)disp;
        }
        if (!mapped(im, target, (int)ref->executable))
            return 0;
        at = ref->at + 4;
    }
    return !memcmp(p + at, gold + at, r->size - at);
}
int scan_data(const unsigned char *p, size_t n, Scan *s) {
    memset(s, 0, sizeof *s);
    s->size = n;
    s->status = "unsupported";
    s->reason = "No verified SDK runtime matched. This build needs review or a source rebuild.";
    s->rule = "";
    digest(p, n, s->sha);
    Image im;
    if (n > MAX_PAYLOAD || image(p, n, &im)) {
        s->status = "invalid";
        s->reason = "Not a supported, well-formed x86-64 ELF executable.";
        return 0;
    }
    for (size_t i = 64; i + sizeof(Elf64_Ehdr) <= n; i++)
        if (p[i] == 0x7f && !memcmp(p + i, "\177ELF\2\1", 6)) {
            Image inner;
            if (!image(p + i, n - i, &inner))
                s->embedded++;
        }
    size_t matches = 0;
    int patched = 0;
    const Target *target = target_current();
    s->target_fw = target ? target->firmware : 0;
    for (size_t k = 0; k < im.count; k++) {
        Elf64_Phdr *seg = &im.ph[k];
        if (seg->p_type != PT_LOAD || !(seg->p_flags & PF_X))
            continue;
        for (size_t r = 0; r < RULE_COUNT; r++) {
            const Rule *rule = &rules[r];
            if (seg->p_filesz < rule->size)
                continue;
            for (size_t rel = 0; rel <= seg->p_filesz - rule->size; rel++) {
                size_t off = (size_t)seg->p_offset + rel;
                if (memcmp(p + off, rule->before, 16))
                    continue;
                int before =
                    rule->nedits && match(p + off, rule->before, rule, &im, seg->p_vaddr + rel);
                int after;
                uint32_t runtime_fw = 0;
                if (rule->nedits) {
                    unsigned char pattern[sizeof rule_0_after];
                    if (rule->size != sizeof pattern)
                        continue;
                    memcpy(&runtime_fw, p + off + edits[0].at, 4);
                    if (target_for(runtime_fw)) {
                        memcpy(pattern, rule->after, sizeof pattern);
                        memcpy(pattern + edits[0].at, &runtime_fw, 4);
                        after = match(p + off, pattern, rule, &im, seg->p_vaddr + rel);
                    } else
                        after = 0;
                } else
                    after = match(p + off, rule->after, rule, &im, seg->p_vaddr + rel);
                if (before || after) {
                    matches++;
                    s->offset = off;
                    s->rule_index = r;
                    s->rule = rule->name;
                    s->runtime_fw = after ? runtime_fw : 0;
                    patched = after;
                }
            }
        }
    }
    if (s->embedded) {
        s->status = "review";
        s->reason = "Embedded ELF components found. Every component needs a verified rule before "
                    "conversion.";
        return 0;
    }
    if (matches > 1) {
        s->status = "review";
        s->reason = "More than one SDK runtime matched. No changes will be made.";
        return 0;
    }
    if (matches == 1) {
        if (!target) {
            s->status = "unsupported_firmware";
            s->reason = "SDK startup recognised, but this console firmware is not an allowed "
                        "conversion target. No conversion or replacement is available.";
        } else if (patched && s->runtime_fw && s->runtime_fw != target->firmware) {
            s->status = "review";
            s->reason = "This converted copy targets a different firmware. Restore its original "
                        "backup, then scan and convert the original on this console.";
        } else if (patched) {
            s->status = "compatible";
            s->reason = "SDK startup recognised for this console firmware. Application-specific "
                        "compatibility still depends on the payload.";
        } else {
            s->status = "convertible";
            s->reason = "Verified SDK startup match. The copy will target this console's firmware "
                        "automatically, replacing the old 13.60 case.";
            s->changed_bytes = 11;
        }
    }
    return 0;
}
int load_scan(const char *path, char resolved[PATH_CAP], unsigned char **p, size_t *n, Scan *s) {
    if (canonical(path, resolved) || read_blob(resolved, p, n))
        return -1;
    return scan_data(*p, *n, s);
}
int apply_rule(unsigned char *p, size_t n, const Scan *s) {
    if (strcmp(s->status, "convertible") || s->rule_index >= RULE_COUNT)
        return fail("This file cannot be converted");
    const Rule *r = &rules[s->rule_index];
    const Target *target = target_current();
    if (!target || s->target_fw != target->firmware)
        return fail("No supported automatic firmware target");
    if (r->nedits != sizeof edits / sizeof edits[0] || s->offset > n || r->size > n - s->offset)
        return fail("Invalid conversion rule");
    for (size_t i = 0; i < r->nedits; i++) {
        uint32_t old;
        memcpy(&old, p + s->offset + edits[i].at, 4);
        if (old != edits[i].before)
            return fail("Expected SDK bytes changed");
    }
    for (size_t i = 0; i < r->nedits; i++) {
        uint32_t value = i ? edits[i].after : target->firmware;
        memcpy(p + s->offset + edits[i].at, &value, 4);
    }
    Scan after;
    scan_data(p, n, &after);
    if (strcmp(after.status, "compatible") || after.offset != s->offset ||
        after.runtime_fw != target->firmware)
        return fail("Converted runtime failed verification");
    return 0;
}
void scan_json(Json *j, const char *path, const Scan *s) {
    json_add(j, "{\"ok\":true,\"path\":");
    json_string(j, path);
    json_add(j, ",\"status\":");
    json_string(j, s->status);
    json_add(j, ",\"reason\":");
    json_string(j, s->reason);
    json_add(j, ",\"rule\":");
    json_string(j, s->rule);
    json_add(j, ",\"target\":");
    const Target *target = target_for(s->target_fw);
    if (target)
        json_string(j, target->name);
    else
        json_add(j, "null");
    json_add(j, ",\"runtime_target\":");
    const Target *runtime = target_for(s->runtime_fw);
    if (runtime)
        json_string(j, runtime->name);
    else
        json_add(j, "null");
    json_add(j,
             ",\"sha256\":\"%s\",\"size\":%zu,\"runtime_offset\":%zu,\"embedded\":%zu,\"changed_"
             "bytes\":%zu}",
             s->sha, s->size, s->offset, s->embedded, s->changed_bytes);
}
