/*
 * iOS glue for the optional "shop-scrollbar" QoL patch. RVAs are pinned to the
 * UUID-locked LINEPlay_Store (the runtime refuses any other main image). Each
 * slot must hold its stock value before anything is written.
 */

#include "RBQoLShopScrollBar.h"

#include "qol_scrollbar.h"

#include <stdbool.h>
#include <string.h>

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
    FN_PAGER_SHOW_BUILTIN_BAR,
    FN_N
};

/* Same functions as native/qol_android.c, in the same order. */
static const uintptr_t k_fn_rva[FN_N] = {
    0xC0A858,  /* NaPageScrollBar::Create */
    0xC0BC1C,  /* NaPageScrollBar::SetCallFunction */
    0xC0BC14,  /* NaPageScrollBar::SetScrollBarTouchAreaGap */
    0xC0B738,  /* NaPageScrollBar::SetPage(int,int) */
    0xC0B1D4,  /* NaPageScrollBar::SetPage(int,bool) */
    0x1944164, /* arts::CTableView::SetPage(int,bool) */
    0x1944B8C, /* arts::CTableView::SetVisibleScrollBar(bool) */
    0x1556534, /* cocos2d::extension::CCScrollView::minContainerOffset */
    0x1969404, /* arts::CPageViewDx::setPage(int,bool) */
    0x196960C, /* arts::CPageViewDx::getMaxPageCount */
    0x196DA58, /* arts::CTableViewDx::setVisibleScrollBar(bool) */
};

/* arts::CPageViewDx primary vtable address point (__DATA,__const). */
static const uintptr_t k_pager_vtable_rva = 0x2037D20;
/* NaCircleSkinShopLayer primary vtable address point (__DATA,__const). */
static const uintptr_t k_circleskin_vtable_rva = 0x1F3C518;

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

/* __DATA,__const vtable slots: each shop's table-delegate scrollViewDidScroll
 * (a shared empty function on iOS; Minipet +0x310, Remodeling +0x318, Model
 * House +0x300, Dye base CCTableViewDelegateDx +0x300, Room Edit +0x178,
 * Garden Edit +0x178 (a real thunk), avatar creation CCTableViewDelegateDx
 * +0x310), for the Circle Skin Shop arts::CPageViewDx's own
 * CCScrollViewDelegate (+0x218) thunk shared by every pager, and
 * NaPageScrollBar's CCTouchDelegate (+0x130) ccTouchBegan thunk. Order matches
 * RB_QSB_*. */
static const struct {
    uintptr_t slot_rva;
    uintptr_t expect_rva;
} k_slot[SLOT_N] = {
    {0x1E57FA0, 0x6C58},
    {0x1F848F0, 0x6C58},
    {0x1E5EA70, 0x6C58},
    {0x1F504E0, 0x6C58},
    {0x1F4FC20, 0x6C58},
    {0x1EE9A40, 0x6C58},
    {0x1E32770, 0x6C58},
    {0x1D5EEB8, 0x6C58},
    {0x1F53AC0, 0xDCB120},
    {0x1ED5E28, 0x6C58},
    {0x2038360, 0x196FE2C},
    {0x1F14028, 0xC0B46C},
};

static void *const k_hook[SLOT_N] = {
    (void *)rb_qsb_hook_interior,
    (void *)rb_qsb_hook_fashion,
    (void *)rb_qsb_hook_face,
    (void *)rb_qsb_hook_minipet,
    (void *)rb_qsb_hook_remodeling,
    (void *)rb_qsb_hook_modelhouse,
    (void *)rb_qsb_hook_dyebase,
    (void *)rb_qsb_hook_roomedit,
    (void *)rb_qsb_hook_gardenedit,
    (void *)rb_qsb_hook_create,
    (void *)rb_qsb_hook_circleskin,
    (void *)rb_qsb_hook_touch_began,
};

/* iOS layouts differ from Android: the table tail is 24 bytes shorter, the
 * bar 8 bytes longer, and the shop delegate sits at +0x310. */
static const rb_qsb_layout k_layout = {
    .tv_paging = 0x2D8,
    .tv_cur_page = 0x2EC,
    .tv_page_w = 0x2FC,
    .tv_dir = 0x358,
    .sb_target = 0x308,
    .sb_page = 0x350,
    .sb_count = 0x354,
    .sb_drag = 0x358,
    .sb_rect = 0x360,
    .pv_dir = 0x188,
    .pv_cur_page = 0x368,
    .sb_touch_sub = 0x130,
    .shop = {
        {0x310, 0x348, RB_QSB_BELOW},  /* Interior */
        {0x310, 0x350, RB_QSB_BELOW},  /* Fashion */
        {0x310, 0x340, RB_QSB_INSIDE}, /* Face */
        {0x310, 0x348, RB_QSB_BELOW},  /* Minipet */
        {0x318, 0x3D0, RB_QSB_BELOW},  /* Remodeling */
        {0x300, 0x320, RB_QSB_ABOVE},  /* Model House (interior set) */
        {0x300, 0, RB_QSB_BELOW},      /* Dye base items, arts::CPageViewDx */
        {0x178, 0x208, RB_QSB_INSIDE}, /* Room Edit (NaMyRoomEditLayer) */
        {0x178, 0x198, RB_QSB_INSIDE}, /* Garden Edit (NaGardenSkinEditLayer) */
        {0x310, 0, RB_QSB_INSIDE},     /* avatar creation (NaCreateLayer), arts::CPageViewDx */
        {0x218, 0, RB_QSB_INSIDE},     /* Circle Skin Shop, arts::CPageViewDx (parent-checked) */
    },
};

static int g_installed;

static bool inside(uint64_t lo, uint64_t size, uint64_t rva, uint64_t n) {
    return rva >= lo && n <= size && rva - lo <= size - n;
}

int rb_ios_qol_shop_scrollbar_install(const rb_ios_qol_image *img) {
    void *fn[FN_N];
    void *orig[SLOT_N];
    void **slot[SLOT_N];
    rb_qsb_stock stock;
    int i;

    if (!img || img->base == 0) {
        return -1;
    }
    if (__atomic_load_n(&g_installed, __ATOMIC_ACQUIRE)) {
        return 0;
    }
    for (i = 0; i < FN_N; i++) {
        if (!inside(img->text_rva, img->text_size, k_fn_rva[i], 4)) {
            return -1;
        }
        fn[i] = (void *)(img->base + k_fn_rva[i]);
    }
    if (!inside(img->data_rva, img->data_size, k_pager_vtable_rva, sizeof(void *)) ||
        !inside(img->data_rva, img->data_size, k_circleskin_vtable_rva, sizeof(void *))) {
        return -1;
    }
    for (i = 0; i < SLOT_N; i++) {
        if (!inside(img->data_rva, img->data_size, k_slot[i].slot_rva, sizeof(void *)) ||
            (k_slot[i].slot_rva % sizeof(void *)) != 0 ||
            !inside(img->text_rva, img->text_size, k_slot[i].expect_rva, 4)) {
            return -1;
        }
        slot[i] = (void **)(img->base + k_slot[i].slot_rva);
        orig[i] = (void *)(img->base + k_slot[i].expect_rva);
        if (__atomic_load_n(slot[i], __ATOMIC_ACQUIRE) != orig[i]) {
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
    stock.pager_vtable = (const void *)(img->base + k_pager_vtable_rva);
    stock.pager_show_builtin_bar = (void (*)(void *, bool))fn[FN_PAGER_SHOW_BUILTIN_BAR];
    stock.shop_parent_vt[RB_QSB_CIRCLESKIN] = (const void *)(img->base + k_circleskin_vtable_rva);
    for (i = 0; i < RB_QSB_SHOP_N; i++) {
        stock.shop_scroll[i] = (void (*)(void *, void *))orig[i];
    }
    stock.touch_began = (bool (*)(void *, void *, void *))orig[SLOT_TOUCH];
    rb_qsb_configure(&k_layout, &stock);

    /* Runs from the image constructor, before the game creates any shop. */
    for (i = 0; i < SLOT_N; i++) {
        __atomic_store_n(slot[i], k_hook[i], __ATOMIC_RELEASE);
    }
    __atomic_store_n(&g_installed, 1, __ATOMIC_RELEASE);
    return 0;
}
