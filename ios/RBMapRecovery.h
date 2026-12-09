#ifndef RASPBERRY_IOS_MAP_RECOVERY_H
#define RASPBERRY_IOS_MAP_RECOVERY_H

#include <stdint.h>

typedef struct {
    uintptr_t base;
    uint64_t text_rva;
    uint64_t text_size;
    uint64_t data_rva;
    uint64_t data_size;
} rb_ios_map_recovery_image;

/*
 * Install non-fatal corrupt Square .mworldpack recovery hooks into
 * __DATA,__const vtable slots of the UUID-locked LINEPlay_Store image.
 * caches_dir is the app's Library/Caches path. Returns 0 on success, -1 if
 * any guard fails (leaving stock behavior untouched).
 */
int rb_ios_map_recovery_install(const rb_ios_map_recovery_image *img, const char *caches_dir);

#endif
