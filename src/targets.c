/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "compat.h"
#include <string.h>

/* Explicit SDK dfcd88c allowlist; never infer support from a 14.xx prefix. */
static const Target targets[] = {
    {0x14000000, "14.00", "converted-fw1400.elf"},
    {0x14100000, "14.10", "converted-fw1410.elf"},
    {0x14200000, "14.20", "converted-fw1420.elf"},
    {0x14220000, "14.22", "converted-fw1422.elf"},
    {0x14230000, "14.23", "converted-fw1423.elf"},
    {0x14400000, "14.40", "converted-fw1440.elf"},
    {0x14420000, "14.42", "converted-fw1442.elf"},
};

const Target *target_for(uint32_t firmware) {
    for (size_t i = 0; i < sizeof targets / sizeof targets[0]; i++)
        if (targets[i].firmware == firmware)
            return &targets[i];
    return NULL;
}
const Target *target_current(void) { return target_for(platform_fw_version()); }
int target_filename_valid(const char *name) {
    for (size_t i = 0; i < sizeof targets / sizeof targets[0]; i++)
        if (!strcmp(name, targets[i].filename))
            return 1;
    return 0;
}
void target_status_json(Json *j) {
    const Target *target = target_current();
    json_add(j, "\"target\":");
    if (target)
        json_string(j, target->name);
    else
        json_add(j, "null");
    json_add(j, ",\"target_mode\":\"automatic\",\"supported_firmwares\":[");
    for (size_t i = 0; i < sizeof targets / sizeof targets[0]; i++) {
        if (i)
            json_add(j, ",");
        json_string(j, targets[i].name);
    }
    json_add(j, "]");
}
