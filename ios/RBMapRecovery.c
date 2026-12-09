/*
 * iOS glue for immediate Square .mworldpack recovery on WORLD_ENTER_MAPFILE_ERROR
 * (string 9117). RVAs are pinned to the UUID-locked LINEPlay_Store image.
 * Each vtable slot must hold its stock value before anything is written; failure
 * is non-fatal and leaves stock behavior unchanged.
 */

#include "RBMapRecovery.h"

#include "map_recovery.h"

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

enum {
    MR_SLOT_LOAD_WORLD = 0,
    MR_SLOT_WORLD_MSGPROC,
    MR_SLOT_N
};

static const struct {
    uintptr_t slot_rva;
    uintptr_t expect_rva;
} k_slot[MR_SLOT_N] = {
    {0x2021850u, 0x176EEA0u}, /* MpManager::LoadWorld(const std::string &, CCLayer *) */
    {0x1F69CA0u, 0x0E56338u}, /* NaWorldManager::MsgProc SbListener thunk (-0x18) */
};

#define MR_IOS_OFF_MP_BASE_PATH       0xA8u
#define MR_IOS_OFF_WM_LISTENER_ADJ    0x18u
#define MR_IOS_OFF_WM_MAP_VERSION     0x1B0u
#define MR_IOS_OFF_SBMESSAGE_ID       0x08u
#define MR_IOS_OFF_SBMESSAGE_ERR_CODE 0x34u
#define MR_IOS_MSG_WORLD_NET_ERR      12228
#define MR_IOS_ERR_WORLD_MAPFILE      12328

typedef uint8_t (*rb_ios_load_world_fn)(void *self, const void *name_stdstr, void *layer);
typedef int (*rb_ios_world_msgproc_fn)(void *sb_listener, void *msg);

static rb_ios_load_world_fn g_orig_load_world;
static rb_ios_world_msgproc_fn g_orig_world_msgproc;
static char g_caches_dir[1024];
static int g_installed;

/* iOS LINEPlay_Store uses Apple libc++ 24-byte SSO std::string (long flag in byte 23 bit 7). */
static const char *libcxx_stdstr_cstr(const void *s) {
    const uint8_t *raw;
    const char *ptr;
    if (!s) {
        return NULL;
    }
    raw = (const uint8_t *)s;
    if ((raw[23] & 0x80u) != 0u) {
        memcpy(&ptr, raw, sizeof ptr);
        return ptr;
    }
    return (const char *)raw;
}

static uint8_t hook_ios_load_world(void *self, const void *name_stdstr, void *layer) {
    uint8_t ok = g_orig_load_world ? g_orig_load_world(self, name_stdstr, layer) : 0u;
    if (!ok && self && name_stdstr) {
        const char *base_path = libcxx_stdstr_cstr((const char *)self + MR_IOS_OFF_MP_BASE_PATH);
        const char *name = libcxx_stdstr_cstr(name_stdstr);
        char writable[1024];
        if (base_path && name && rb_map_writable_from_world_base(base_path, writable, sizeof writable)) {
            (void)rb_map_recover_world_pack(writable, name);
        }
    }
    return ok;
}

static int hook_ios_world_msgproc(void *sb_listener, void *msg) {
    if (sb_listener && msg && g_caches_dir[0] != '\0') {
        int32_t msg_id = 0;
        memcpy(&msg_id, (const char *)msg + MR_IOS_OFF_SBMESSAGE_ID, sizeof msg_id);
        if (msg_id == MR_IOS_MSG_WORLD_NET_ERR) {
            int32_t err_code = 0;
            memcpy(&err_code, (const char *)msg + MR_IOS_OFF_SBMESSAGE_ERR_CODE, sizeof err_code);
            if (err_code == MR_IOS_ERR_WORLD_MAPFILE) {
                const char *wm = (const char *)sb_listener - MR_IOS_OFF_WM_LISTENER_ADJ;
                const char *map_ver = libcxx_stdstr_cstr(wm + MR_IOS_OFF_WM_MAP_VERSION);
                if (map_ver) {
                    (void)rb_map_recover_world_pack(g_caches_dir, map_ver);
                }
            }
        }
    }
    return g_orig_world_msgproc ? g_orig_world_msgproc(sb_listener, msg) : 0;
}

static bool inside(uint64_t lo, uint64_t size, uint64_t rva, uint64_t n) {
    return rva >= lo && n <= size && rva - lo <= size - n;
}

int rb_ios_map_recovery_install(const rb_ios_map_recovery_image *img, const char *caches_dir) {
    void **slot[MR_SLOT_N];
    void *orig[MR_SLOT_N];
    size_t dir_len;
    int i;

    if (!img || img->base == 0 || !caches_dir || caches_dir[0] == '\0') {
        return -1;
    }
    if (__atomic_load_n(&g_installed, __ATOMIC_ACQUIRE)) {
        return 0;
    }
    dir_len = strlen(caches_dir);
    if (dir_len >= sizeof g_caches_dir) {
        return -1;
    }

    for (i = 0; i < MR_SLOT_N; i++) {
        if (!inside(img->data_rva, img->data_size, k_slot[i].slot_rva, sizeof(void *)) ||
            (k_slot[i].slot_rva % sizeof(void *)) != 0 ||
            !inside(img->text_rva, img->text_size, k_slot[i].expect_rva, 4u)) {
            return -1;
        }
        slot[i] = (void **)(img->base + k_slot[i].slot_rva);
        orig[i] = (void *)(img->base + k_slot[i].expect_rva);
        if (__atomic_load_n(slot[i], __ATOMIC_ACQUIRE) != orig[i]) {
            return -1;
        }
    }

    memcpy(g_caches_dir, caches_dir, dir_len + 1u);
    g_orig_load_world = (rb_ios_load_world_fn)orig[MR_SLOT_LOAD_WORLD];
    g_orig_world_msgproc = (rb_ios_world_msgproc_fn)orig[MR_SLOT_WORLD_MSGPROC];

    __atomic_store_n(slot[MR_SLOT_LOAD_WORLD], (void *)hook_ios_load_world, __ATOMIC_RELEASE);
    __atomic_store_n(slot[MR_SLOT_WORLD_MSGPROC], (void *)hook_ios_world_msgproc, __ATOMIC_RELEASE);
    __atomic_store_n(&g_installed, 1, __ATOMIC_RELEASE);
    return 0;
}
