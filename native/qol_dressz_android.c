#define _GNU_SOURCE

/*
 * Android glue for the optional "animal-outfit-layers" QoL patch (arm64 only; see dress_z.h).
 * patches/libgame-arm64.tbl turns AvItem::AttatchSprite's call AvSprite::AddChild(node, sprite, z, -1)
 * (0x29b83fc) into a call to a thunk in the unused SbItemTable::InitializeForTool (0x2affb48). The thunk
 * loads the .bss slot 0x3e8a618; when the slot is empty it goes to the stock AddChild, otherwise to
 * hook_addchild with the avatar (d10), the SbDressItem ([x29+0xa8]) and the part copy (x21).
 */

#include "dress_z.h"

#include <android/log.h>
#include <dlfcn.h>
#include <stdint.h>
#include <string.h>

struct rb_game_image;

uintptr_t rb_game_base(const struct rb_game_image *g);

static void dz_log(const char *stage) {
    __android_log_print(ANDROID_LOG_WARN, "raspberry", "qol animal-outfit-layers %s", stage);
}

#if defined(__aarch64__)

#define VA_ADDCHILD 0x29b2e7cu
#define VA_CALL 0x29b83fcu
#define VA_THUNK 0x2affb48u
#define VA_SLOT 0x3e8a618u

/* AvSprite::AddChild(cocos2d::CCSprite*, unsigned char, int). */
typedef void (*addchild_fn)(void *node, void *sprite, uint8_t z, int32_t tag);

static addchild_fn g_stock;

/* Field offsets in the locked libgame: SbActor body type (2 = animal, SbActor::IsHuman), SbItem id,
 * sNodeParts body node and file name (std::string, COW: the object is the char pointer). */
#define AV_BODY 0x1b8
#define ITEM_ID 0x10
#define PART_BONE 0x8
#define PART_NAME 0x20

static void hook_addchild(void *node, void *sprite, uint32_t z, int32_t tag, const uint8_t *avatar,
                          const uint8_t *item, const uint8_t *part) {
    uint8_t out = (uint8_t)z;
    if (avatar && item && part) {
        uint32_t id;
        const char *name;
        memcpy(&id, item + ITEM_ID, sizeof id);
        memcpy(&name, part + PART_NAME, sizeof name);
        out = rb_dress_z(out, avatar[AV_BODY] == 2, id, part[PART_BONE], name ? rb_dress_back(name, strlen(name)) : 0);
    }
    g_stock(node, sprite, out, tag);
}

/* Thunk words written by the table; checked so a missing or different table never routes here. */
static const uint32_t k_thunk[8] = {
    0xf0009c50u, /* adrp x16, 0x3e8a000 */
    0xf9430e10u, /* ldr  x16, [x16, #0x618] */
    0xb5000050u, /* cbnz x16, +8 */
    0x17facccau, /* b    AvSprite::AddChild */
    0x9e660144u, /* fmov x4, d10 */
    0xf94057a5u, /* ldr  x5, [x29, #0xa8] */
    0xaa1503e6u, /* mov  x6, x21 */
    0xd61f0200u, /* br   x16 */
};
#define CALL_WORD 0x94051dd3u /* bl 0x2affb48 at 0x29b83fc */

static int g_installed;

int rb_qol_dressz_install(const struct rb_game_image *g) {
    void *libgame, *p;
    uintptr_t base;
    uint32_t call;
    if (!g) {
        return -1;
    }
    if (__atomic_load_n(&g_installed, __ATOMIC_ACQUIRE)) {
        return 0;
    }
    base = rb_game_base(g);
    libgame = dlopen("libgame.so", RTLD_NOW | RTLD_NOLOAD);
    if (!libgame) {
        dz_log("dlopen");
        return -1;
    }
    p = dlsym(libgame, "_ZN8AvSprite8AddChildEPN7cocos2d8CCSpriteEhi");
    if (!p || (uintptr_t)p != base + VA_ADDCHILD) {
        dz_log("addchild");
        return -1;
    }
    memcpy(&call, (const void *)(base + VA_CALL), sizeof call);
    if (call != CALL_WORD || memcmp((const void *)(base + VA_THUNK), k_thunk, sizeof k_thunk) != 0) {
        dz_log("table");
        return -1;
    }
    g_stock = (addchild_fn)p;
    __atomic_store_n((void **)(base + VA_SLOT), (void *)hook_addchild, __ATOMIC_RELEASE);
    __atomic_store_n(&g_installed, 1, __ATOMIC_RELEASE);
    __android_log_print(ANDROID_LOG_INFO, "raspberry", "qol animal-outfit-layers ok");
    return 0;
}

#else

int rb_qol_dressz_install(const struct rb_game_image *g) {
    (void)g;
    dz_log("unsupported-abi");
    return -1;
}

#endif
