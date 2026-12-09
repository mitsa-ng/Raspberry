#define _GNU_SOURCE

/*
 * Android glue for the optional "shop-scrollbar" QoL patch (arm64 only).
 * Every stock function and slot is pinned to the locked libgame.so and
 * cross-checked against its exported name. Any mismatch leaves the game
 * stock; compatibility patches never depend on this file.
 */

#include "qol_scrollbar.h"

#include <android/log.h>
#include <dlfcn.h>
#include <stdint.h>
#include <string.h>

struct rb_game_image;

uintptr_t rb_game_base(const struct rb_game_image *g);
int rb_validate_relro_slot(const struct rb_game_image *g, uintptr_t slot_va, void *expect_val);
int rb_patch_relro_slot(const struct rb_game_image *g, uintptr_t slot_va, void *expect_val, void *new_val);

static void qsb_log(const char *stage) {
    __android_log_print(ANDROID_LOG_WARN, "raspberry", "qol shop-scrollbar %s", stage);
}

#if defined(__aarch64__)

enum {
    FN_BAR_CREATE = 0,
    FN_BAR_SET_CALLBACK,
    FN_BAR_SET_GAP,
    FN_BAR_SET_PAGE_COUNT,
    FN_BAR_SET_PAGE,
    FN_TABLE_SET_PAGE,
    FN_TABLE_SHOW_BUILTIN_BAR,
    FN_MIN_OFFSET,
    FN_PAGER_SET_PAGE,
    FN_PAGER_PAGE_COUNT,
    FN_PAGER_VTABLE,
    FN_PAGER_SHOW_BUILTIN_BAR,
    FN_CIRCLESKIN_VTABLE,
    FN_N
};

static const struct {
    uintptr_t va;
    const char *sym;
} k_fn[FN_N] = {
    {0x20f9d28, "_ZN15NaPageScrollBar6CreateENS_23eScrollBarDirectionTypeENS_14eScrollBarTypeEf"},
    {0x20f8638, "_ZN15NaPageScrollBar15SetCallFunctionEPN7cocos2d6CCNodeEMNS0_8CCObjectEFvS2_E"},
    {0x20f8630, "_ZN15NaPageScrollBar24SetScrollBarTouchAreaGapEf"},
    {0x20f98b0, "_ZN15NaPageScrollBar7SetPageEii"},
    {0x20f91fc, "_ZN15NaPageScrollBar7SetPageEib"},
    {0x2b8b00c, "_ZN4arts10CTableView7SetPageEib"},
    {0x2b89850, "_ZN4arts10CTableView19SetVisibleScrollBarEb"},
    {0x2804910, "_ZN7cocos2d9extension12CCScrollView18minContainerOffsetEv"},
    {0x2b4b5b8, "_ZN4arts11CPageViewDx7setPageEib"},
    {0x2b4b08c, "_ZN4arts11CPageViewDx15getMaxPageCountEv"},
    {0x3b5d878, "_ZTVN4arts11CPageViewDxE"},
    {0x2b52464, "_ZN4arts12CTableViewDx19setVisibleScrollBarEb"},
    {0x3b14340, "_ZTV21NaCircleSkinShopLayer"},
};

enum {
    SLOT_INTERIOR = 0,
    SLOT_FASHION,
    SLOT_FACE,
    SLOT_MINIPET,
    SLOT_REMODELING,
    SLOT_MODELHOUSE,
    SLOT_DYEBASE,
    SLOT_ROOMEDIT,
    SLOT_GARDENEDIT,
    SLOT_CREATE,
    SLOT_CIRCLESKIN,
    SLOT_TOUCH,
    SLOT_N
};
_Static_assert(SLOT_CIRCLESKIN == RB_QSB_CIRCLESKIN && SLOT_TOUCH == RB_QSB_SHOP_N, "slot order");

/* .data.rel.ro vtable slots, in RB_QSB_* order then the touch slot: each shop's
 * table-delegate scrollViewDidScroll (a this-adjusting thunk; the Dye base and
 * avatar-creation CCTableViewDelegateDx slots hold the shared default); for the
 * Circle Skin Shop, whose grid has no delegate, arts::CPageViewDx's own
 * CCScrollViewDelegate (+0x230) thunk, shared by every pager; and
 * NaPageScrollBar's CCTouchDelegate (+0x130) ccTouchBegan thunk. */
static const struct {
    uintptr_t slot_va;
    uintptr_t expect_va;
    const char *sym;
    void *hook;
} k_slot[SLOT_N] = {
    {0x3916278, 0x19beee4,
     "_ZThn776_N19NaInteriorShopLayer19scrollViewDidScrollEPN7cocos2d9extension12CCScrollViewE",
     (void *)rb_qsb_hook_interior},
    {0x38929e0, 0x1692fe4,
     "_ZThn776_N18NaFashionShopLayer19scrollViewDidScrollEPN7cocos2d9extension12CCScrollViewE",
     (void *)rb_qsb_hook_fashion},
    {0x3935378, 0x1a5128c,
     "_ZThn776_N10NaFaceShop19scrollViewDidScrollEPN7cocos2d9extension12CCScrollViewE",
     (void *)rb_qsb_hook_face},
    {0x393bd80, 0x1c41a4c,
     "_ZThn776_N18NaMinipetShopLayer19scrollViewDidScrollEPN7cocos2d9extension12CCScrollViewE",
     (void *)rb_qsb_hook_minipet},
    {0x39ccbe8, 0x1ed74ac,
     "_ZThn784_N21NaRemodelingShopLayer19scrollViewDidScrollEPN7cocos2d9extension12CCScrollViewE",
     (void *)rb_qsb_hook_remodeling},
    {0x392d6a0, 0x1a50fd8,
     "_ZThn760_N22NaInteriorSetShopLayer19scrollViewDidScrollEPN7cocos2d9extension12CCScrollViewE",
     (void *)rb_qsb_hook_modelhouse},
    {0x39f1e18, 0x1692764,
     "_ZN4arts21CCTableViewDelegateDx19scrollViewDidScrollEPN7cocos2d9extension12CCScrollViewE",
     (void *)rb_qsb_hook_dyebase},
    {0x3a36040, 0x20953c4,
     "_ZThn376_N17NaMyRoomEditLayer19scrollViewDidScrollEPN7cocos2d9extension12CCScrollViewE",
     (void *)rb_qsb_hook_roomedit},
    {0x39d5b18, 0x1f7f15c,
     "_ZThn376_N21NaGardenSkinEditLayer19scrollViewDidScrollEPN7cocos2d9extension12CCScrollViewE",
     (void *)rb_qsb_hook_gardenedit},
    {0x38a7160, 0x1692764,
     "_ZN4arts21CCTableViewDelegateDx19scrollViewDidScrollEPN7cocos2d9extension12CCScrollViewE",
     (void *)rb_qsb_hook_create},
    {0x3b5dec8, 0x2b55b34,
     "_ZThn560_N4arts12CTableViewDx19scrollViewDidScrollEPN7cocos2d9extension12CCScrollViewE",
     (void *)rb_qsb_hook_circleskin},
    {0x3a3aaf8, 0x20f962c,
     "_ZThn304_N15NaPageScrollBar12ccTouchBeganEPN7cocos2d7CCTouchEPNS0_7CCEventE",
     (void *)rb_qsb_hook_touch_began},
};

static const rb_qsb_layout k_layout = {
    .tv_paging = 0x2f0,
    .tv_cur_page = 0x304,
    .tv_page_w = 0x314,
    .tv_dir = 0x370,
    .sb_target = 0x300,
    .sb_page = 0x348,
    .sb_count = 0x34c,
    .sb_drag = 0x350,
    .sb_rect = 0x358,
    .pv_dir = 0x188,
    .pv_cur_page = 0x380,
    .sb_touch_sub = 0x130,
    .shop = {
        {0x308, 0x340, RB_QSB_BELOW},  /* NaInteriorShopLayer */
        {0x308, 0x348, RB_QSB_BELOW},  /* NaFashionShopLayer */
        {0x308, 0x338, RB_QSB_INSIDE}, /* NaFaceShop */
        {0x308, 0x340, RB_QSB_BELOW},  /* NaMinipetShopLayer */
        {0x310, 0x368, RB_QSB_BELOW},  /* NaRemodelingShopLayer */
        {0x2f8, 0x318, RB_QSB_ABOVE},  /* NaInteriorSetShopLayer (Model House) */
        {0x2f8, 0, RB_QSB_BELOW},      /* NaDyeBaseItemShopLayer, arts::CPageViewDx */
        {0x178, 0x218, RB_QSB_INSIDE}, /* NaMyRoomEditLayer (Room Edit) */
        {0x178, 0x198, RB_QSB_INSIDE}, /* NaGardenSkinEditLayer (Garden Edit) */
        {0x308, 0, RB_QSB_INSIDE},     /* NaCreateLayer (avatar creation), arts::CPageViewDx */
        {0x230, 0, RB_QSB_INSIDE},     /* NaCircleSkinShopLayer, arts::CPageViewDx (parent-checked) */
    },
};

static int g_installed;

static int resolve(void *libgame, uintptr_t base, uintptr_t va, const char *sym, void **out) {
    void *p = dlsym(libgame, sym);
    if (va > UINTPTR_MAX - base || !p || (uintptr_t)p != base + va) {
        return -1;
    }
    *out = p;
    return 0;
}

int rb_qol_shop_scrollbar_install(const struct rb_game_image *g) {
    void *fn[FN_N];
    void *orig[SLOT_N];
    rb_qsb_stock stock;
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
        qsb_log("dlopen");
        return -1;
    }
    for (i = 0; i < FN_N; i++) {
        if (resolve(libgame, base, k_fn[i].va, k_fn[i].sym, &fn[i]) != 0) {
            __android_log_print(ANDROID_LOG_WARN, "raspberry", "qol shop-scrollbar fn idx=%d", i);
            return -1;
        }
    }
    for (i = 0; i < SLOT_N; i++) {
        if (resolve(libgame, base, k_slot[i].expect_va, k_slot[i].sym, &orig[i]) != 0 ||
            rb_validate_relro_slot(g, k_slot[i].slot_va, orig[i]) != 0) {
            __android_log_print(ANDROID_LOG_WARN, "raspberry", "qol shop-scrollbar slot idx=%d", i);
            return -1;
        }
    }

    memset(&stock, 0, sizeof stock);
    stock.bar_create = (void *(*)(int, int, float))fn[FN_BAR_CREATE];
    stock.bar_set_callback = (void (*)(void *, void *, rb_qsb_bar_cb, intptr_t))fn[FN_BAR_SET_CALLBACK];
    stock.bar_set_gap = (void (*)(void *, float))fn[FN_BAR_SET_GAP];
    stock.bar_set_page_count = (void (*)(void *, int, int))fn[FN_BAR_SET_PAGE_COUNT];
    stock.bar_set_page = (void (*)(void *, int, bool))fn[FN_BAR_SET_PAGE];
    stock.table_set_page = (void (*)(void *, int, bool))fn[FN_TABLE_SET_PAGE];
    stock.table_show_builtin_bar = (void (*)(void *, bool))fn[FN_TABLE_SHOW_BUILTIN_BAR];
    stock.min_offset = (rb_qsb_point_ret(*)(void *))fn[FN_MIN_OFFSET];
    stock.pager_set_page = (void (*)(void *, int, bool))fn[FN_PAGER_SET_PAGE];
    stock.pager_page_count = (int (*)(void *))fn[FN_PAGER_PAGE_COUNT];
    stock.pager_vtable = (const char *)fn[FN_PAGER_VTABLE] + 16; /* address point */
    stock.pager_show_builtin_bar = (void (*)(void *, bool))fn[FN_PAGER_SHOW_BUILTIN_BAR];
    stock.shop_parent_vt[RB_QSB_CIRCLESKIN] = (const char *)fn[FN_CIRCLESKIN_VTABLE] + 16;
    for (i = 0; i < RB_QSB_SHOP_N; i++) {
        stock.shop_scroll[i] = (void (*)(void *, void *))orig[i];
    }
    stock.touch_began = (bool (*)(void *, void *, void *))orig[SLOT_TOUCH];
    rb_qsb_configure(&k_layout, &stock);

    for (i = 0; i < SLOT_N; i++) {
        if (rb_patch_relro_slot(g, k_slot[i].slot_va, orig[i], k_slot[i].hook) != 0) {
            while (--i >= 0) {
                (void)rb_patch_relro_slot(g, k_slot[i].slot_va, k_slot[i].hook, orig[i]);
            }
            qsb_log("patch");
            return -1;
        }
    }
    __atomic_store_n(&g_installed, 1, __ATOMIC_RELEASE);
    __android_log_print(ANDROID_LOG_INFO, "raspberry", "qol shop-scrollbar ok");
    return 0;
}

#else

int rb_qol_shop_scrollbar_install(const struct rb_game_image *g) {
    (void)g;
    qsb_log("unsupported-abi");
    return -1;
}

#endif
