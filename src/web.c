/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "assets.h"
#include "compat.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static char token[65];
static volatile sig_atomic_t stopping;
static unsigned short server_port;
static int browser_result = -1;
typedef struct {
    char method[12], target[4096], host[256], origin[320], token[96];
    char body[8193];
} Request;
static void stop_server(int sig) {
    (void)sig;
    stopping = 1;
}
static int send_all(int fd, const void *p, size_t n) {
    size_t at = 0;
    while (at < n) {
        ssize_t w = send(fd, (const char *)p + at, n - at, 0);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return -1;
        at += (size_t)w;
    }
    return 0;
}
static void response(int fd, int code, const char *type, const void *p, size_t n,
                     const char *attachment) {
    char h[1500];
    int size =
        snprintf(h, sizeof h,
                 "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: "
                 "close\r\nCache-Control: no-store\r\nX-Content-Type-Options: "
                 "nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src "
                 "'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; "
                 "frame-ancestors 'none'; base-uri 'none'; form-action 'self'\r\n%s\r\n",
                 code,
                 code == 200   ? "OK"
                 : code == 403 ? "Forbidden"
                 : code == 404 ? "Not Found"
                               : "Error",
                 type, n, attachment ? attachment : "");
    if (size > 0 && (size_t)size < sizeof h && !send_all(fd, h, (size_t)size))
        send_all(fd, p, n);
}
static void error_response(int fd, int code, const char *message) {
    Json j = {0};
    json_add(&j, "{\"ok\":false,\"error\":");
    json_string(&j, message);
    json_add(&j, "}");
    response(fd, code, "application/json; charset=utf-8", j.p, j.n, NULL);
    json_free(&j);
}
static int copy_value(char *out, size_t cap, const char *value) {
    size_t n = strlen(value);
    if (n >= cap)
        return -1;
    memcpy(out, value, n + 1);
    return 0;
}
static int parse_request(int fd, Request *r) {
    char buffer[16385];
    size_t have = 0, header = 0, body = 0;
    memset(r, 0, sizeof *r);
    while (have < 8192) {
        ssize_t n = recv(fd, buffer + have, 8192 - have, 0);
        if (n <= 0)
            return -1;
        have += (size_t)n;
        buffer[have] = 0;
        char *end = strstr(buffer, "\r\n\r\n");
        if (end) {
            header = (size_t)(end - buffer) + 4;
            break;
        }
    }
    if (!header || memchr(buffer, 0, have))
        return -1;
    buffer[header - 2] = 0;
    char *save = NULL, *line = strtok_r(buffer, "\r\n", &save);
    char version[16], extra;
    if (!line || sscanf(line, "%11s %4095s %15s %c", r->method, r->target, version, &extra) != 3 ||
        strcmp(version, "HTTP/1.1") || r->target[0] != '/')
        return -1;
    int length_seen = 0, host_seen = 0, token_seen = 0, origin_seen = 0;
    while ((line = strtok_r(NULL, "\r\n", &save))) {
        if (line[0] == ' ' || line[0] == '\t')
            return -1;
        char *colon = strchr(line, ':');
        if (!colon)
            return -1;
        *colon++ = 0;
        while (*colon == ' ' || *colon == '\t')
            colon++;
        if (!strcasecmp(line, "Host")) {
            if (host_seen++ || copy_value(r->host, sizeof r->host, colon))
                return -1;
        } else if (!strcasecmp(line, "Origin")) {
            if (origin_seen++ || copy_value(r->origin, sizeof r->origin, colon))
                return -1;
        } else if (!strcasecmp(line, "X-Compat-Token")) {
            if (token_seen++ || copy_value(r->token, sizeof r->token, colon))
                return -1;
        } else if (!strcasecmp(line, "Transfer-Encoding"))
            return -1;
        else if (!strcasecmp(line, "Content-Length")) {
            if (length_seen++ || !*colon)
                return -1;
            size_t value = 0;
            for (const char *c = colon; *c; c++) {
                if (!isdigit((unsigned char)*c) || value > 8192)
                    return -1;
                value = value * 10 + (size_t)(*c - '0');
                if (value > 8192)
                    return -1;
            }
            body = value;
        }
    }
    if (!host_seen || header + body > sizeof buffer - 1)
        return -1;
    /* Header tokenisation never touches bytes following the header. */
    size_t available = have - header;
    if (available > body)
        available = body;
    memcpy(r->body, buffer + header, available);
    while (available < body) {
        ssize_t n = recv(fd, r->body + available, body - available, 0);
        if (n <= 0)
            return -1;
        available += (size_t)n;
    }
    r->body[body] = 0;
    if (memchr(r->body, 0, body))
        return -1;
    return 0;
}
static int allowed_host(const char *s) {
    char h[256];
    if (copy_value(h, sizeof h, s))
        return 0;
    char *port = strrchr(h, ':');
    if (!port)
        return 0;
    *port++ = 0;
    char expected[12];
    snprintf(expected, sizeof expected, "%u", server_port);
    if (strcmp(port, expected))
        return 0;
    struct in_addr address;
    return !strcmp(h, "localhost") || inet_pton(AF_INET, h, &address) == 1;
}
static int decode(const char *s, size_t n, char *out, size_t cap) {
    size_t at = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '%') {
            if (i + 2 >= n || !isxdigit((unsigned char)s[i + 1]) ||
                !isxdigit((unsigned char)s[i + 2]))
                return -1;
            char hex[3] = {s[i + 1], s[i + 2], 0};
            c = (unsigned char)strtoul(hex, NULL, 16);
            i += 2;
        } else if (c == '+')
            c = ' ';
        if (!c || at + 1 >= cap)
            return -1;
        out[at++] = (char)c;
    }
    out[at] = 0;
    return 0;
}
static int field(const char *body, const char *name, char *out, size_t cap) {
    out[0] = 0;
    int found = 0;
    size_t want = strlen(name);
    while (*body) {
        const char *end = strchr(body, '&');
        size_t len = end ? (size_t)(end - body) : strlen(body);
        const char *eq = memchr(body, '=', len);
        if (eq && (size_t)(eq - body) == want && !memcmp(body, name, want)) {
            if (found++ || decode(eq + 1, len - (size_t)(eq + 1 - body), out, cap))
                return -1;
        }
        if (!end)
            break;
        body = end + 1;
    }
    return found ? 0 : -1;
}
static void serve_html(int fd) {
    const char *needle = "{{TOKEN}}";
    const unsigned char *at = (const unsigned char *)strstr((const char *)asset_index_html, needle);
    if (!at) {
        error_response(fd, 500, "Embedded interface missing");
        return;
    }
    Json j = {0};
    json_add(&j, "%.*s%s%s", (int)(at - asset_index_html), asset_index_html, token,
             at + strlen(needle));
    response(fd, 200, "text/html; charset=utf-8", j.p, j.n, NULL);
    json_free(&j);
}
static void download(int fd, const char *query) {
    char id[80], file[32], path[PATH_CAP];
    Record r;
    if (field(query, "id", id, sizeof id) || field(query, "file", file, sizeof file) ||
        store_record(id, &r)) {
        error_response(fd, 404, "Backup not found");
        return;
    }
    if (!strcmp(file, "report")) {
        Json j = {0};
        if (store_job_json(&j, id))
            error_response(fd, 400, last_error);
        else
            response(fd, 200, "application/json", j.p, j.n,
                     "Content-Disposition: attachment; filename=conversion-report.json\r\n");
        json_free(&j);
        return;
    }
    const char *name = !strcmp(file, "original")    ? "original.elf"
                       : !strcmp(file, "converted") ? target_for(r.target_fw)->filename
                                                    : NULL;
    if (!name || job_path(id, name, path)) {
        error_response(fd, 404, "File not found");
        return;
    }
    unsigned char *p;
    size_t n;
    char sha[65];
    if (read_blob(path, &p, &n)) {
        error_response(fd, 400, last_error);
        return;
    }
    digest(p, n, sha);
    if (strcmp(sha, !strcmp(file, "original") ? r.sha : r.outsha)) {
        free(p);
        error_response(fd, 409, "Backup checksum changed");
        return;
    }
    char disposition[180];
    snprintf(disposition, sizeof disposition,
             "Content-Disposition: attachment; filename=payload-%.*s-%s\r\n", 8, id, name);
    response(fd, 200, "application/octet-stream", p, n, disposition);
    free(p);
}
static void route(int fd, Request *r) {
    if (!allowed_host(r->host)) {
        error_response(fd, 403, "Use the console IP address or localhost");
        return;
    }
    char *query = strchr(r->target, '?');
    if (query)
        *query++ = 0;
    else
        query = "";
    if (!strcmp(r->method, "GET")) {
        if (!strcmp(r->target, "/")) {
            serve_html(fd);
            return;
        }
        if (!strcmp(r->target, "/app.js")) {
            response(fd, 200, "text/javascript; charset=utf-8", asset_app_js, asset_app_js_len,
                     NULL);
            return;
        }
        if (!strcmp(r->target, "/style.css")) {
            response(fd, 200, "text/css; charset=utf-8", asset_style_css, asset_style_css_len,
                     NULL);
            return;
        }
        if (!strcmp(r->target, "/download")) {
            download(fd, query);
            return;
        }
        Json j = {0};
        int rc = 0;
        if (!strcmp(r->target, "/api/status")) {
            json_add(&j,
                     "{\"ok\":true,\"app\":\"payload-compat\",\"version\":\"%s\",",
                     VERSION);
            target_status_json(&j);
            json_add(&j, ",\"firmware\":");
            json_string(&j, platform_firmware());
            json_add(&j, ",\"storage\":");
            json_string(&j, data_root);
            json_add(&j, ",\"browse_root\":");
            json_string(&j, browse_root[0] ? browse_root : "/data");
            json_add(&j, ",\"browser_launch_rc\":%d}", browser_result);
        } else if (!strcmp(r->target, "/api/payloads"))
            rc = payload_list_json(&j);
        else if (!strcmp(r->target, "/api/jobs"))
            rc = store_jobs_json(&j);
        else if (!strcmp(r->target, "/api/list")) {
            char path[PATH_CAP];
            if (field(query, "path", path, sizeof path))
                rc = fail("Folder path is required");
            else
                rc = file_list_json(&j, path);
        } else {
            error_response(fd, 404, "Not found");
            return;
        }
        if (rc)
            error_response(fd, 400, last_error);
        else
            response(fd, 200, "application/json; charset=utf-8", j.p, j.n, NULL);
        json_free(&j);
        return;
    }
    if (strcmp(r->method, "POST")) {
        error_response(fd, 405, "Method not supported");
        return;
    }
    char origin[320];
    snprintf(origin, sizeof origin, "http://%s", r->host);
    if (strcmp(r->token, token) || (r->origin[0] && strcmp(r->origin, origin))) {
        error_response(fd, 403, "Refresh this page before making changes");
        return;
    }
    Json j = {0};
    int rc = -1;
    if (!strcmp(r->target, "/api/scan")) {
        char path[PATH_CAP], resolved[PATH_CAP];
        unsigned char *p = NULL;
        size_t n;
        Scan s;
        if (field(r->body, "path", path, sizeof path))
            rc = fail("Select a payload");
        else if (!(rc = load_scan(path, resolved, &p, &n, &s)))
            scan_json(&j, resolved, &s);
        free(p);
    } else if (!strcmp(r->target, "/api/convert")) {
        char path[PATH_CAP], sha[80], id[65];
        if (field(r->body, "path", path, sizeof path) || field(r->body, "sha256", sha, sizeof sha))
            rc = fail("Scan the selected file first");
        else if (!(rc = store_convert(path, sha, id)))
            rc = store_job_json(&j, id);
    } else if (!strcmp(r->target, "/api/replace") || !strcmp(r->target, "/api/restore")) {
        char id[80];
        if (field(r->body, "id", id, sizeof id))
            rc = fail("Select a backup");
        else if (!(rc = store_action(id, !strcmp(r->target, "/api/restore"))))
            rc = store_job_json(&j, id);
    } else {
        error_response(fd, 404, "Not found");
        return;
    }
    if (rc)
        error_response(fd, 409, last_error);
    else
        response(fd, 200, "application/json; charset=utf-8", j.p, j.n, NULL);
    json_free(&j);
}
static int existing_server(unsigned short port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return 0;
    struct timeval timeout = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
#ifdef PLATFORM_PS5
    sa.sin_len = sizeof sa;
#endif
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa)) {
        close(fd);
        return 0;
    }
    char request[180];
    int count = snprintf(
        request, sizeof request,
        "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n", port);
    if (count <= 0 || send_all(fd, request, (size_t)count)) {
        close(fd);
        return 0;
    }
    char data[4096];
    size_t n = 0;
    while (n < sizeof data - 1) {
        ssize_t got = recv(fd, data + n, sizeof data - 1 - n, 0);
        if (got <= 0)
            break;
        n += (size_t)got;
    }
    close(fd);
    data[n] = 0;
    if (!strstr(data, "\"app\":\"payload-compat\""))
        return 0;
    return strstr(data, "\"version\":\"" VERSION "\"") ? 1 : -1;
}
int web_run(unsigned short port, int open_browser) {
    unsigned char random[32];
    arc4random_buf(random, sizeof random);
    for (size_t i = 0; i < sizeof random; i++)
        snprintf(token + i * 2, 3, "%02x", random[i]);
    server_port = port;
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0)
        return fail("Cannot create server socket");
    int one = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
#ifdef PLATFORM_PS5
    sa.sin_len = sizeof sa;
#endif
    if (bind(listener, (struct sockaddr *)&sa, sizeof sa) || listen(listener, 8)) {
        int e = errno;
        close(listener);
        if (e == EADDRINUSE) {
            int existing = existing_server(port);
            if (existing == 1) {
                if (open_browser)
                    platform_browser(port);
                puts("Opened existing Payload Compatibility server");
                return 0;
            }
            if (existing < 0)
                return fail("A different Payload Compatibility version is still running. "
                            "Restart the console, then launch this version.");
        }
        return fail("Cannot listen on port %u: %s", port, strerror(e));
    }
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, stop_server);
    signal(SIGINT, stop_server);
    printf("Payload Compatibility %s ready on port %u\n", VERSION, port);
    fflush(stdout);
    if (open_browser)
        browser_result = platform_browser(port);
    while (!stopping) {
        fd_set set;
        FD_ZERO(&set);
        FD_SET(listener, &set);
        struct timeval tick = {1, 0};
        int ready = select(listener + 1, &set, NULL, NULL, &tick);
        if (ready < 0 && errno == EINTR)
            continue;
        if (ready <= 0)
            continue;
        int fd = accept(listener, NULL, NULL);
        if (fd < 0)
            continue;
        struct timeval timeout = {5, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout);
        Request request;
        if (parse_request(fd, &request))
            error_response(fd, 400, "Malformed HTTP request");
        else
            route(fd, &request);
        close(fd);
    }
    close(listener);
    return 0;
}
