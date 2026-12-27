/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "compat.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    const char *scan = NULL, *convert = NULL, *expect = NULL, *action = NULL;
    int restore = 0;
    unsigned short port = 8094;
#if defined(PLATFORM_PS5) && !defined(COMPAT_NO_AUTO_BROWSER)
    int browser = 1;
#else
    int browser = 0;
#endif
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--no-browser"))
            browser = 0;
        else if (!strcmp(argv[i], "--serve")) {
        } else if (i + 1 < argc && !strcmp(argv[i], "--port")) {
            char *end;
            long n = strtol(argv[++i], &end, 10);
            if (*end || n < 1024 || n > 65535)
                return 2;
            port = (unsigned short)n;
        } else if (i + 1 < argc && !strcmp(argv[i], "--data-root")) {
            if (strlen(argv[++i]) >= sizeof data_root)
                return 2;
            strcpy(data_root, argv[i]);
        } else if (i + 1 < argc && !strcmp(argv[i], "--browse-root")) {
            if (strlen(argv[++i]) >= sizeof browse_root)
                return 2;
            strcpy(browse_root, argv[i]);
        }
#ifndef PLATFORM_PS5
        else if (i + 1 < argc && !strcmp(argv[i], "--test-firmware")) {
            if (platform_test_firmware(argv[++i])) {
                fprintf(stderr, "%s\n", last_error);
                return 2;
            }
        }
#endif
        else if (i + 1 < argc && !strcmp(argv[i], "--scan"))
            scan = argv[++i];
        else if (i + 1 < argc && !strcmp(argv[i], "--convert"))
            convert = argv[++i];
        else if (i + 1 < argc && !strcmp(argv[i], "--expect"))
            expect = argv[++i];
        else if (i + 1 < argc && !strcmp(argv[i], "--replace")) {
            action = argv[++i];
            restore = 0;
        } else if (i + 1 < argc && !strcmp(argv[i], "--restore")) {
            action = argv[++i];
            restore = 1;
        } else {
            fprintf(stderr, "Unknown or incomplete argument: %s\n", argv[i]);
            return 2;
        }
    }
    platform_init();
    int rc = 0;
    Json j = {0};
    if (scan) {
        char resolved[PATH_CAP];
        unsigned char *p = NULL;
        size_t n;
        Scan s;
        rc = load_scan(scan, resolved, &p, &n, &s);
        if (!rc)
            scan_json(&j, resolved, &s);
        free(p);
    } else if (store_init())
        rc = -1;
    else if (convert) {
        char id[65];
        rc = store_convert(convert, expect, id);
        if (!rc)
            rc = store_job_json(&j, id);
    } else if (action) {
        rc = store_action(action, restore);
        if (!rc)
            rc = store_job_json(&j, action);
    } else
        rc = web_run(port, browser);
    if (rc)
        fprintf(stderr, "%s\n", last_error);
    else if (j.p)
        puts(j.p);
    json_free(&j);
    return rc ? 1 : 0;
}
