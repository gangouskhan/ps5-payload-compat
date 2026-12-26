/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "compat.h"
#include <stdio.h>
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
    unsigned fw = kernel_get_fw_version();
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
void platform_init(void) {}
int platform_browser(unsigned short port) {
    (void)port;
    return 0;
}
const char *platform_firmware(void) { return "Host test"; }
#endif
