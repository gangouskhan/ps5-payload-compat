/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "compat.h"
#include <stdio.h>
static uint32_t firmware_version;
#ifdef PLATFORM_PS5
#include <ps5/kernel.h>
#include <unistd.h>
extern int sceUserServiceInitialize(void *);
extern int sceSystemServiceLaunchWebBrowser(const char *, void *);
static char firmware[32];
void platform_init(void) {
    pid_t pid = getpid();
    kernel_set_proc_rootdir(pid, kernel_get_root_vnode());
    kernel_set_ucred_uid(pid, 0);
    kernel_set_ucred_ruid(pid, 0);
    kernel_set_ucred_svuid(pid, 0);
    unsigned fw = firmware_version = kernel_get_fw_version() & 0xffff0000u;
    snprintf(firmware, sizeof firmware, "%x.%02x", fw >> 24, (fw >> 16) & 255);
}
int platform_browser(unsigned short port) {
    char url[96];
    snprintf(url, sizeof url, "http://127.0.0.1:%u/", port);
    sceUserServiceInitialize(NULL);
    int rc = sceSystemServiceLaunchWebBrowser(url, NULL);
    printf("Browser launch: 0x%x; %s\n", rc, url);
    return rc;
}
const char *platform_firmware(void) { return firmware; }
#else
#include <string.h>
static char firmware[48] = "Host test (no firmware selected)";
void platform_init(void) {}
int platform_test_firmware(const char *name) {
    /* Host-only simulation. This option is not compiled into the PS5 app. */
    if (strlen(name) != 5 || name[2] != '.' || name[0] < '0' || name[0] > '9' ||
        name[1] < '0' || name[1] > '9' || name[3] < '0' || name[3] > '9' ||
        name[4] < '0' || name[4] > '9')
        return fail("Test firmware must have the form 14.42");
    firmware_version = ((uint32_t)(name[0] - '0') << 28) |
                       ((uint32_t)(name[1] - '0') << 24) |
                       ((uint32_t)(name[3] - '0') << 20) |
                       ((uint32_t)(name[4] - '0') << 16);
    snprintf(firmware, sizeof firmware, "%s (host simulation)", name);
    return 0;
}
int platform_browser(unsigned short port) {
    (void)port;
    return 0;
}
const char *platform_firmware(void) { return firmware; }
#endif
uint32_t platform_fw_version(void) { return firmware_version; }
