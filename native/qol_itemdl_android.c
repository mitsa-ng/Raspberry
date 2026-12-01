#define _GNU_SOURCE

/*
 * Android glue for the optional "item-download" QoL patch (arm64 only): Settings → Manage Storage
 * (NaSettingCleanLayer) shows a "download all item resources" button (Java, dev.raspberry.ItemDownload).
 * NaSettingCleanLayer's vtable (_ZTV19NaSettingCleanLayer 0x38e37d8, entries at +16): [1] D1, [2] D0, [6] init.
 * init() shows the button after the stock init; the destructors hide it. Every slot and stock function is pinned
 * to the locked libgame.so and cross-checked against its exported name.
 */

#include <android/log.h>
#include <dlfcn.h>
#include <stdbool.h>
#include <stdint.h>

struct rb_game_image;

uintptr_t rb_game_base(const struct rb_game_image *g);
int rb_validate_relro_slot(const struct rb_game_image *g, uintptr_t slot_va, void *expect_val);
int rb_patch_relro_slot(const struct rb_game_image *g, uintptr_t slot_va, void *expect_val, void *new_val);

/* jni.c: calls dev.raspberry.Raspberry.itemDownloadPage(long layer, boolean shown). */
void rb_jni_item_download_page(void *layer, int shown);

static void idl_log(const char *stage) {
    __android_log_print(ANDROID_LOG_WARN, "raspberry", "qol item-download %s", stage);
}

#if defined(__aarch64__)

enum { SLOT_D1 = 0, SLOT_D0, SLOT_INIT, SLOT_N };

static void (*g_stock_d1)(void *);
static void (*g_stock_d0)(void *);
static bool (*g_stock_init)(void *);

static void hook_d1(void *self) {
    rb_jni_item_download_page(self, 0);
    g_stock_d1(self);
}

static void hook_d0(void *self) {
    rb_jni_item_download_page(self, 0);
    g_stock_d0(self);
}

static bool hook_init(void *self) {
    bool ok = g_stock_init(self);
    if (ok) {
        rb_jni_item_download_page(self, 1);
    }
    return ok;
}

static const struct {
    uintptr_t slot_va;
    uintptr_t expect_va;
    const char *sym;
    void *hook;
} k_slot[SLOT_N] = {
    {0x38e37f0, 0x1961018, "_ZN19NaSettingCleanLayerD1Ev", (void *)hook_d1},
    {0x38e37f8, 0x196110c, "_ZN19NaSettingCleanLayerD0Ev", (void *)hook_d0},
    {0x38e3818, 0x192de68, "_ZN19NaSettingCleanLayer4initEv", (void *)hook_init},
};

static int g_installed;

int rb_qol_item_download_install(const struct rb_game_image *g) {
    void *orig[SLOT_N];
    void *libgame;
    uintptr_t base;
    int i;

    if (!g) {
        return -1;
    }
    if (__atomic_load_n(&g_installed, __ATOMIC_ACQUIRE)) {
        return 0;
    }
    base = rb_game_base(g);
    libgame = dlopen("libgame.so", RTLD_NOW | RTLD_NOLOAD);
    if (!libgame) {
        idl_log("dlopen");
        return -1;
    }
    for (i = 0; i < SLOT_N; i++) {
        void *p = dlsym(libgame, k_slot[i].sym);
        if (k_slot[i].expect_va > UINTPTR_MAX - base || !p || (uintptr_t)p != base + k_slot[i].expect_va ||
            rb_validate_relro_slot(g, k_slot[i].slot_va, p) != 0) {
            __android_log_print(ANDROID_LOG_WARN, "raspberry", "qol item-download slot idx=%d", i);
            return -1;
        }
        orig[i] = p;
    }
    g_stock_d1 = (void (*)(void *))orig[SLOT_D1];
    g_stock_d0 = (void (*)(void *))orig[SLOT_D0];
    g_stock_init = (bool (*)(void *))orig[SLOT_INIT];
    for (i = 0; i < SLOT_N; i++) {
        if (rb_patch_relro_slot(g, k_slot[i].slot_va, orig[i], k_slot[i].hook) != 0) {
            while (--i >= 0) {
                (void)rb_patch_relro_slot(g, k_slot[i].slot_va, k_slot[i].hook, orig[i]);
            }
            idl_log("patch");
            return -1;
        }
    }
    __atomic_store_n(&g_installed, 1, __ATOMIC_RELEASE);
    __android_log_print(ANDROID_LOG_INFO, "raspberry", "qol item-download ok");
    return 0;
}

#else

int rb_qol_item_download_install(const struct rb_game_image *g) {
    (void)g;
    idl_log("unsupported-abi");
    return -1;
}

#endif
