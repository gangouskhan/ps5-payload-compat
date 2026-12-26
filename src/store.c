/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "compat.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static unsigned serial;
static int format_path(char out[PATH_CAP], const char *a, const char *b) {
    int n = snprintf(out, PATH_CAP, "%s/%s", a, b);
    return n < 0 || n >= PATH_CAP ? fail("Path is too long") : 0;
}
static int directory(const char *p) {
    struct stat s;
    if (lstat(p, &s)) {
        if (errno != ENOENT || mkdir(p, 0700))
            return fail("Cannot create tool storage: %s", strerror(errno));
        return 0;
    }
    return S_ISDIR(s.st_mode) && !S_ISLNK(s.st_mode)
               ? 0
               : fail("Tool storage is not a regular directory");
}
static int valid_id(const char *id) {
    if (!id || strlen(id) != 64)
        return 0;
    for (size_t i = 0; i < 64; i++)
        if (!strchr("0123456789abcdef", id[i]))
            return 0;
    return 1;
}
static int job_dir(const char *id, char out[PATH_CAP]) {
    char jobs[PATH_CAP];
    if (!valid_id(id))
        return fail("Invalid backup ID");
    return format_path(jobs, data_root, "jobs") || format_path(out, jobs, id) ? -1 : 0;
}
int job_path(const char *id, const char *file, char out[PATH_CAP]) {
    char dir[PATH_CAP];
    if (strcmp(file, "original.elf") && strcmp(file, "converted-fw1442.elf") &&
        strcmp(file, "record.bin"))
        return fail("Invalid backup file");
    return job_dir(id, dir) || format_path(out, dir, file) ? -1 : 0;
}
int store_init(void) {
    if (data_root[0] != '/' || strlen(data_root) > PATH_CAP - 160)
        return fail("Tool storage needs a shorter absolute path");
    char jobs[PATH_CAP];
    if (directory(data_root) || format_path(jobs, data_root, "jobs") || directory(jobs))
        return -1;
    return 0;
}
static int write_new(const char *path, const void *data, size_t n, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode);
    if (fd < 0)
        return fail("Cannot create file: %s", strerror(errno));
    size_t at = 0;
    int bad = 0;
    while (at < n) {
        ssize_t w = write(fd, (const unsigned char *)data + at, n - at);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0) {
            bad = 1;
            break;
        }
        at += (size_t)w;
    }
    if (!bad && fchmod(fd, mode))
        bad = 1;
    if (!bad && fsync(fd))
        bad = 1;
    int saved = errno;
    if (close(fd) && !bad) {
        bad = 1;
        saved = errno;
    }
    if (bad) {
        unlink(path);
        return fail("Write failed: %s", strerror(saved));
    }
    return 0;
}
static int file_hash(const char *path, const char *expected) {
    unsigned char *p;
    size_t n;
    if (read_blob(path, &p, &n))
        return -1;
    char sha[65];
    digest(p, n, sha);
    free(p);
    return strcmp(sha, expected) ? fail("File checksum verification failed") : 0;
}
int store_record(const char *id, Record *r) {
    char dir[PATH_CAP], path[PATH_CAP];
    struct stat st;
    if (job_dir(id, dir) || lstat(dir, &st) || !S_ISDIR(st.st_mode) || S_ISLNK(st.st_mode) ||
        job_path(id, "record.bin", path))
        return fail("Backup record not found");
    unsigned char *p;
    size_t n;
    if (read_blob(path, &p, &n))
        return -1;
    if (n != sizeof *r) {
        free(p);
        return fail("Invalid backup record");
    }
    memcpy(r, p, n);
    free(p);
    if (memcmp(r->magic, "PC1442\0", 8) || r->version != 1 ||
        !memchr(r->source, 0, sizeof r->source) || !memchr(r->rule, 0, sizeof r->rule) ||
        r->sha[64] || r->outsha[64] || !valid_id(r->sha) || !valid_id(r->outsha) ||
        r->size > MAX_PAYLOAD || r->mode > 0777)
        return fail("Invalid backup metadata");
    /* IDs bind the original content and selected source path. */
    Json key = {0};
    json_add(&key, "%s\n%s", r->source, r->sha);
    char expected[65];
    digest(key.p, key.n, expected);
    json_free(&key);
    return strcmp(id, expected) ? fail("Backup identity does not match") : 0;
}
int store_convert(const char *path, const char *expected, char id[65]) {
    char source[PATH_CAP];
    unsigned char *p = NULL;
    size_t n;
    Scan s;
    if (load_scan(path, source, &p, &n, &s))
        return -1;
    if (!expected || strcmp(expected, s.sha)) {
        free(p);
        return fail("The selected file changed. Scan it again.");
    }
    if (strcmp(s.status, "convertible")) {
        free(p);
        return fail("The selected runtime is not convertible");
    }
    Json key = {0};
    json_add(&key, "%s\n%s", source, s.sha);
    digest(key.p, key.n, id);
    json_free(&key);
    char final[PATH_CAP];
    if (job_dir(id, final)) {
        free(p);
        return -1;
    }
    struct stat st;
    if (!lstat(final, &st)) {
        Record existing;
        free(p);
        if (store_record(id, &existing))
            return -1;
        char original[PATH_CAP], converted[PATH_CAP];
        if (job_path(id, "original.elf", original) ||
            job_path(id, "converted-fw1442.elf", converted) || file_hash(original, existing.sha) ||
            file_hash(converted, existing.outsha))
            return -1;
        return 0;
    }
    if (errno != ENOENT) {
        free(p);
        return fail("Cannot inspect backup destination");
    }
    char jobs[PATH_CAP], temp[PATH_CAP], leaf[96], backup[PATH_CAP], output[PATH_CAP],
        meta[PATH_CAP];
    if (format_path(jobs, data_root, "jobs")) {
        free(p);
        return -1;
    }
    snprintf(leaf, sizeof leaf, ".pending-%ld-%u", (long)getpid(), ++serial);
    if (format_path(temp, jobs, leaf) || mkdir(temp, 0700)) {
        free(p);
        return fail("Cannot create backup transaction: %s", strerror(errno));
    }
    format_path(backup, temp, "original.elf");
    format_path(output, temp, "converted-fw1442.elf");
    format_path(meta, temp, "record.bin");
    int result = -1;
    Record r;
    memset(&r, 0, sizeof r);
    memcpy(r.magic, "PC1442\0", 8);
    r.version = 1;
    r.size = n;
    if (lstat(source, &st) || !S_ISREG(st.st_mode)) {
        fail("Source is no longer a regular file");
        goto done;
    }
    r.mode = (uint32_t)(st.st_mode & 0777);
    strcpy(r.source, source);
    strcpy(r.sha, s.sha);
    snprintf(r.rule, sizeof r.rule, "%s", s.rule);
    if (write_new(backup, p, n, 0600) || file_hash(backup, s.sha))
        goto done;
    if (apply_rule(p, n, &s))
        goto done;
    digest(p, n, r.outsha);
    if (write_new(output, p, n, 0700) || file_hash(output, r.outsha) ||
        write_new(meta, &r, sizeof r, 0600))
        goto done;
    if (rename(temp, final)) {
        fail("Cannot publish converted copy: %s", strerror(errno));
        goto done;
    }
    result = 0;
done:
    free(p);
    if (result) {
        unlink(meta);
        unlink(output);
        unlink(backup);
        rmdir(temp);
    }
    return result;
}
static int current_hash(const char *path, char sha[65]) {
    unsigned char *p;
    size_t n;
    if (read_blob(path, &p, &n))
        return -1;
    digest(p, n, sha);
    free(p);
    return 0;
}
int store_action(const char *id, int restore) {
    Record r;
    if (store_record(id, &r))
        return -1;
    size_t rootlen = strlen(data_root);
    if (!strncmp(r.source, data_root, rootlen) && (r.source[rootlen] == '/' || !r.source[rootlen]))
        return fail("Files inside backup storage cannot be replaced");
    char original[PATH_CAP], converted[PATH_CAP];
    if (job_path(id, "original.elf", original) || job_path(id, "converted-fw1442.elf", converted) ||
        file_hash(original, r.sha) || file_hash(converted, r.outsha))
        return -1;
    char source[PATH_CAP], current[65];
    if (canonical(r.source, source) || strcmp(source, r.source) || current_hash(source, current))
        return fail("Original path is missing, changed, or inaccessible");
    const char *wanted = restore ? r.sha : r.outsha, *before = restore ? r.outsha : r.sha;
    if (!strcmp(current, wanted))
        return 0;
    if (strcmp(current, before))
        return fail("Selected file was changed by another program. Refusing to replace it.");
    struct stat prior, now;
    if (lstat(source, &prior) || !S_ISREG(prior.st_mode))
        return fail("Selected file is no longer regular");
    unsigned char *p;
    size_t n;
    if (read_blob(restore ? original : converted, &p, &n))
        return -1;
    char temp[PATH_CAP];
    int written =
        snprintf(temp, sizeof temp, "%s.compat-%ld-%u.tmp", source, (long)getpid(), ++serial);
    if (written < 0 || written >= PATH_CAP) {
        free(p);
        return fail("Original path is too long for atomic replacement");
    }
    int rc = write_new(temp, p, n, (mode_t)r.mode);
    free(p);
    if (rc)
        return -1;
    if (file_hash(temp, wanted) || current_hash(source, current) || strcmp(current, before) ||
        lstat(source, &now) || prior.st_ino != now.st_ino || prior.st_dev != now.st_dev) {
        unlink(temp);
        return fail("Selected file changed before replacement");
    }
    if (rename(temp, source)) {
        unlink(temp);
        return fail("Atomic replacement failed: %s", strerror(errno));
    }
    return file_hash(source, wanted);
}
int store_job_json(Json *j, const char *id) {
    Record r;
    if (store_record(id, &r))
        return -1;
    char output[PATH_CAP], backup[PATH_CAP], current[65];
    job_path(id, "converted-fw1442.elf", output);
    job_path(id, "original.elf", backup);
    const char *state = "missing";
    if (!current_hash(r.source, current))
        state = !strcmp(current, r.sha)      ? "original"
                : !strcmp(current, r.outsha) ? "converted"
                                             : "changed";
    json_add(j, "{\"id\":\"%s\",\"source\":", id);
    json_string(j, r.source);
    json_add(j, ",\"backup\":");
    json_string(j, backup);
    json_add(j, ",\"output\":");
    json_string(j, output);
    json_add(j,
             ",\"original_sha256\":\"%s\",\"converted_sha256\":\"%s\",\"size\":%llu,\"source_"
             "state\":\"%s\",\"rule\":",
             r.sha, r.outsha, (unsigned long long)r.size, state);
    json_string(j, r.rule);
    return json_add(j, ",\"target\":\"14.42 only\",\"tested\":false}");
}
int store_jobs_json(Json *j) {
    char dir[PATH_CAP];
    if (format_path(dir, data_root, "jobs"))
        return -1;
    DIR *d = opendir(dir);
    if (!d)
        return fail("Cannot read backups");
    json_add(j, "[");
    struct dirent *e;
    size_t count = 0;
    while ((e = readdir(d)) && count < 1000) {
        if (!valid_id(e->d_name))
            continue;
        Json one = {0};
        if (!store_job_json(&one, e->d_name)) {
            if (count++)
                json_add(j, ",");
            json_add(j, "%s", one.p);
        }
        json_free(&one);
    }
    closedir(d);
    return json_add(j, "]");
}
static int elf_name(const char *s) {
    size_t n = strlen(s);
    return n > 4 && !strcasecmp(s + n - 4, ".elf");
}
int file_list_json(Json *j, const char *path) {
    char resolved[PATH_CAP];
    if (canonical(path, resolved))
        return -1;
    DIR *d = opendir(resolved);
    if (!d)
        return fail("Cannot open folder: %s", strerror(errno));
    json_add(j, "{\"path\":");
    json_string(j, resolved);
    json_add(j, ",\"entries\":[");
    struct dirent *e;
    size_t count = 0;
    while ((e = readdir(d)) && count < 1000) {
        if (e->d_name[0] == '.')
            continue;
        char full[PATH_CAP];
        struct stat s;
        if (format_path(full, resolved, e->d_name) || lstat(full, &s) || S_ISLNK(s.st_mode))
            continue;
        if (!S_ISDIR(s.st_mode) && !(S_ISREG(s.st_mode) && elf_name(e->d_name)))
            continue;
        if (count++)
            json_add(j, ",");
        json_add(j, "{\"name\":");
        json_string(j, e->d_name);
        json_add(j, ",\"path\":");
        json_string(j, full);
        json_add(j, ",\"type\":\"%s\",\"size\":%llu}", S_ISDIR(s.st_mode) ? "directory" : "elf",
                 (unsigned long long)s.st_size);
    }
    closedir(d);
    return json_add(j, "]}");
}
static void payload_walk(Json *j, const char *base, int depth, size_t *count) {
    if (depth > 3 || *count >= 1000)
        return;
    DIR *d = opendir(base);
    if (!d)
        return;
    struct dirent *e;
    while ((e = readdir(d)) && *count < 1000) {
        if (e->d_name[0] == '.')
            continue;
        char full[PATH_CAP];
        struct stat s;
        if (format_path(full, base, e->d_name) || lstat(full, &s) || S_ISLNK(s.st_mode))
            continue;
        if (S_ISDIR(s.st_mode))
            payload_walk(j, full, depth + 1, count);
        else if (S_ISREG(s.st_mode) && elf_name(e->d_name)) {
            if ((*count)++)
                json_add(j, ",");
            json_add(j, "{\"name\":");
            json_string(j, e->d_name);
            json_add(j, ",\"path\":");
            json_string(j, full);
            json_add(j, "}");
        }
    }
    closedir(d);
}
int payload_list_json(Json *j) {
    size_t count = 0;
    json_add(j, "[");
    if (!browse_root[0]) {
        payload_walk(j, "/data/pldmgr/payloads/local", 0, &count);
        payload_walk(j, "/data/pldmgr/payloads/repo", 0, &count);
    } else
        payload_walk(j, browse_root, 0, &count);
    return json_add(j, "]");
}
