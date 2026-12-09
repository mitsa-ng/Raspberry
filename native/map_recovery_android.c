#define _GNU_SOURCE

#include "map_recovery.h"

#include <android/log.h>
#include <dlfcn.h>
#include <stdint.h>
#include <string.h>

struct rb_game_image;

uintptr_t rb_game_base(const struct rb_game_image *g);
int rb_validate_relro_slot(const struct rb_game_image *g, uintptr_t slot_va, void *expect_val);
int rb_patch_relro_slot(const struct rb_game_image *g, uintptr_t slot_va, void *expect_val, void *new_val);

#if defined(__aarch64__)
#define MR_VA_VTABLE_LOAD_WORLD       0x3b68288u
#define MR_VA_EXPECT_LOAD_WORLD       0x2ba39ecu
#define MR_VA_VTABLE_WORLD_MSGPROC    0x38c5900u
#define MR_VA_EXPECT_WORLD_MSGPROC    0x190089cu
#define MR_SYM_WORLD_MSGPROC          "_ZThn24_N14NaWorldManager7MsgProcEP9SbMessage"
#define MR_OFF_MP_BASE_PATH           0x88u
#define MR_OFF_WM_LISTENER_ADJ        0x18u
#define MR_OFF_WM_MAP_VERSION         0x148u
#define MR_OFF_SBMESSAGE_ID           0x08u
#define MR_OFF_SBMESSAGE_ERR_CODE     0x34u
#elif defined(__arm__)
#define MR_VA_VTABLE_LOAD_WORLD       0x22123f8u
#define MR_VA_EXPECT_LOAD_WORLD       (0x19edca8u | 1u)
#define MR_VA_VTABLE_WORLD_MSGPROC    0x20ad4f4u
#define MR_VA_EXPECT_WORLD_MSGPROC    (0x10cc80au | 1u)
#define MR_SYM_WORLD_MSGPROC          "_ZThn20_N14NaWorldManager7MsgProcEP9SbMessage"
#define MR_OFF_MP_BASE_PATH           0x58u
#define MR_OFF_WM_LISTENER_ADJ        0x14u
#define MR_OFF_WM_MAP_VERSION         0xd4u
#define MR_OFF_SBMESSAGE_ID           0x04u
#define MR_OFF_SBMESSAGE_ERR_CODE     0x30u
#else
#error raspberry: arm64-v8a or armeabi-v7a only
#endif

#define MR_SYM_LOAD_WORLD             "_ZN9MpManager9LoadWorldERKSsPN7cocos2d7CCLayerE"
#define MR_MSG_WORLD_NET_ERR          12228
#define MR_ERR_WORLD_MAPFILE          12328

typedef uint8_t (*load_world_fn)(void *self, const void *name_stdstr, void *layer);
typedef int (*world_msgproc_fn)(void *sb_listener, void *msg);

static load_world_fn g_orig_load_world;
static world_msgproc_fn g_orig_world_msgproc;
static char g_files_dir[512];
static int g_installed;

/* Android libgame.so uses GNU libstdc++ COW std::string: word 0 is the NUL-terminated char*. */
static const char *gnu_stdstr_cstr(const void *s) {
    const char *p;
    if (!s) {
        return NULL;
    }
    p = *(const char *const *)s;
    return p;
}

static void recover_and_log(const char *writable_dir, const char *raw_name) {
    char stem[65];
    int rc;
    if (!writable_dir || writable_dir[0] == '\0' || !raw_name) {
        return;
    }
    if (!rb_map_normalize_stem(raw_name, stem, sizeof stem)) {
        return;
    }
    rc = rb_map_recover_world_pack(writable_dir, stem);
    if (rc >= 0) {
        __android_log_print(ANDROID_LOG_INFO, "raspberry", "map-recovery pack=%s rc=%d", stem, rc);
    }
}

static uint8_t hook_load_world(void *self, const void *name_stdstr, void *layer) {
    uint8_t ok = g_orig_load_world ? g_orig_load_world(self, name_stdstr, layer) : 0u;
    if (!ok && self && name_stdstr) {
        const char *base_path = gnu_stdstr_cstr((const char *)self + MR_OFF_MP_BASE_PATH);
        const char *name = gnu_stdstr_cstr(name_stdstr);
        char writable[512];
        if (base_path && rb_map_writable_from_world_base(base_path, writable, sizeof writable)) {
            recover_and_log(writable, name);
        }
    }
    return ok;
}

static int hook_world_msgproc(void *sb_listener, void *msg) {
    if (sb_listener && msg && g_files_dir[0] != '\0') {
        int32_t msg_id = *(const int32_t *)((const char *)msg + MR_OFF_SBMESSAGE_ID);
        if (msg_id == MR_MSG_WORLD_NET_ERR) {
            int32_t err_code = *(const int32_t *)((const char *)msg + MR_OFF_SBMESSAGE_ERR_CODE);
            if (err_code == MR_ERR_WORLD_MAPFILE) {
                const char *wm = (const char *)sb_listener - MR_OFF_WM_LISTENER_ADJ;
                const char *map_ver = gnu_stdstr_cstr(wm + MR_OFF_WM_MAP_VERSION);
                recover_and_log(g_files_dir, map_ver);
            }
        }
    }
    return g_orig_world_msgproc ? g_orig_world_msgproc(sb_listener, msg) : 0;
}

int rb_map_recovery_install(const struct rb_game_image *g, const char *files_dir) {
    void *libgame;
    uintptr_t base;
    uintptr_t expect_load;
    uintptr_t expect_msgproc;
    void *sym_load;
    void *sym_msgproc;
    size_t dir_len;

    if (!g || !files_dir || files_dir[0] == '\0') {
        return -1;
    }
    if (__atomic_load_n(&g_installed, __ATOMIC_ACQUIRE)) {
        return 0;
    }
    dir_len = strlen(files_dir);
    if (dir_len >= sizeof g_files_dir) {
        return -1;
    }

    base = rb_game_base(g);
    if (MR_VA_EXPECT_LOAD_WORLD > UINTPTR_MAX - base ||
        MR_VA_EXPECT_WORLD_MSGPROC > UINTPTR_MAX - base) {
        return -1;
    }
    expect_load = base + MR_VA_EXPECT_LOAD_WORLD;
    expect_msgproc = base + MR_VA_EXPECT_WORLD_MSGPROC;

    libgame = dlopen("libgame.so", RTLD_NOW | RTLD_NOLOAD);
    if (!libgame) {
        return -1;
    }
    sym_load = dlsym(libgame, MR_SYM_LOAD_WORLD);
    sym_msgproc = dlsym(libgame, MR_SYM_WORLD_MSGPROC);
    if (!sym_load || (uintptr_t)sym_load != expect_load ||
        !sym_msgproc || (uintptr_t)sym_msgproc != expect_msgproc) {
        __android_log_print(ANDROID_LOG_WARN, "raspberry", "map-recovery dlsym mismatch");
        return -1;
    }
    if (rb_validate_relro_slot(g, MR_VA_VTABLE_LOAD_WORLD, (void *)expect_load) != 0 ||
        rb_validate_relro_slot(g, MR_VA_VTABLE_WORLD_MSGPROC, (void *)expect_msgproc) != 0) {
        __android_log_print(ANDROID_LOG_WARN, "raspberry", "map-recovery slot mismatch");
        return -1;
    }

    memcpy(g_files_dir, files_dir, dir_len + 1u);
    g_orig_load_world = (load_world_fn)sym_load;
    g_orig_world_msgproc = (world_msgproc_fn)sym_msgproc;

    if (rb_patch_relro_slot(g, MR_VA_VTABLE_LOAD_WORLD, (void *)expect_load, (void *)hook_load_world) != 0) {
        __android_log_print(ANDROID_LOG_WARN, "raspberry", "map-recovery patch load failed");
        return -1;
    }
    if (rb_patch_relro_slot(g, MR_VA_VTABLE_WORLD_MSGPROC, (void *)expect_msgproc, (void *)hook_world_msgproc) != 0) {
        (void)rb_patch_relro_slot(g, MR_VA_VTABLE_LOAD_WORLD, (void *)hook_load_world, (void *)expect_load);
        __android_log_print(ANDROID_LOG_WARN, "raspberry", "map-recovery patch msgproc failed");
        return -1;
    }

    __atomic_store_n(&g_installed, 1, __ATOMIC_RELEASE);
    __android_log_print(ANDROID_LOG_INFO, "raspberry", "map-recovery ok");
    return 0;
}
