#ifndef PAYLOAD_COMPAT_H
#define PAYLOAD_COMPAT_H
#include <stddef.h>
#include <stdint.h>

#define MAX_PAYLOAD (64u * 1024u * 1024u)
#define PATH_CAP 1024
#define VERSION "0.2.0"

typedef struct {
    uint32_t firmware;
    const char *name, *filename;
} Target;

typedef struct {
    uint32_t at, end, executable;
} Ref;
typedef struct {
    const char *name;
    size_t size;
    const unsigned char *before, *after;
    const Ref *refs;
    size_t nrefs, nedits;
} Rule;
typedef struct {
    uint32_t at, before, after;
} Edit;
typedef struct {
    const char *status, *reason, *rule;
    char sha[65];
    size_t size, offset, rule_index, embedded, changed_bytes;
    uint32_t target_fw, runtime_fw;
} Scan;
typedef struct {
    char *p;
    size_t n, cap;
} Json;
typedef struct {
    char magic[8];
    uint32_t version, mode;
    uint64_t size;
    char source[PATH_CAP], sha[65], outsha[65], rule[128];
    uint32_t target_fw;
} Record;

extern char last_error[320];
extern char data_root[PATH_CAP], browse_root[PATH_CAP];
int fail(const char *fmt, ...);
int json_add(Json *j, const char *fmt, ...);
int json_string(Json *j, const char *s);
void json_free(Json *j);
void digest(const void *p, size_t n, char out[65]);
int read_blob(const char *path, unsigned char **out, size_t *n);
int canonical(const char *path, char out[PATH_CAP]);
int scan_data(const unsigned char *p, size_t n, Scan *out);
int load_scan(const char *path, char canonical_path[PATH_CAP], unsigned char **p, size_t *n,
              Scan *s);
int apply_rule(unsigned char *p, size_t n, const Scan *s);
void scan_json(Json *j, const char *path, const Scan *s);
int store_init(void);
int store_convert(const char *path, const char *expected, char id[65]);
int store_record(const char *id, Record *r);
int store_action(const char *id, int restore);
int store_job_json(Json *j, const char *id);
int store_jobs_json(Json *j);
int job_path(const char *id, const char *file, char out[PATH_CAP]);
int job_output_path(const char *id, const Record *r, char out[PATH_CAP]);
int file_list_json(Json *j, const char *path);
int payload_list_json(Json *j);
int web_run(unsigned short port, int open_browser);
void platform_init(void);
int platform_browser(unsigned short port);
const char *platform_firmware(void);
uint32_t platform_fw_version(void);
#ifndef PLATFORM_PS5
int platform_test_firmware(const char *name);
#endif
const Target *target_for(uint32_t firmware);
const Target *target_current(void);
int target_filename_valid(const char *name);
void target_status_json(Json *j);

#endif
