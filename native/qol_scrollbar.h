#ifndef RASPBERRY_QOL_SCROLLBAR_H
#define RASPBERRY_QOL_SCROLLBAR_H

/*
 * Optional QoL patch "shop-scrollbar": put the Closet's draggable page bar
 * (the game's own NaPageScrollBar, "CURRENT / LAST") under the item grids of
 * the Interior, Fashion, Face, Minipet, Remodeling, Model House (interior set)
 * and Dye base-item shops, My Room's Room Edit and the Garden Edit item lists,
 * avatar creation's option picker and the Circle Skin Shop.
 * Platform-neutral core; the Android and iOS glue fill the layout and stock
 * pointers, publish them with rb_qsb_configure, then point the game's slots at
 * the rb_qsb_hook_* functions.
 *
 * Only the game thread calls the hooks. Nothing here changes compatibility,
 * routing, sign-in or server traffic.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    RB_QSB_INTERIOR = 0,
    RB_QSB_FASHION,
    RB_QSB_FACE,
    RB_QSB_MINIPET,
    RB_QSB_REMODELING,
    RB_QSB_MODELHOUSE,
    RB_QSB_DYEBASE,
    RB_QSB_ROOMEDIT,
    RB_QSB_GARDENEDIT,
    RB_QSB_CREATE,
    RB_QSB_CIRCLESKIN,
    RB_QSB_SHOP_N
};

/* Where the track goes relative to the grid. */
enum { RB_QSB_BELOW = 0, RB_QSB_INSIDE, RB_QSB_ABOVE };

/* Tag of our bar inside the grid's parent node ("RBSB"). */
#define RB_QSB_TAG 0x52425342

typedef struct rb_qsb_shop {
    size_t delegate; /* the shop's table-delegate subobject offset */
    size_t table;    /* main arts::CTableView pointer field; 0 = arts::CPageViewDx grid */
    int place;       /* RB_QSB_BELOW / INSIDE / ABOVE */
} rb_qsb_shop;

typedef struct rb_qsb_layout {
    size_t tv_paging;   /* arts::CTableView: u8 paging enabled */
    size_t tv_cur_page; /* i32 current page */
    size_t tv_page_w;   /* f32 paging width */
    size_t tv_dir;      /* i32 direction, 0 = horizontal */
    size_t pv_dir;      /* arts::CPageViewDx: i32 direction, 0 = horizontal */
    size_t pv_cur_page; /* i32 current page */
    size_t sb_target;   /* NaPageScrollBar: callback target pointer */
    size_t sb_page;     /* i32 current page */
    size_t sb_count;    /* i32 page count */
    size_t sb_drag;     /* u8 touch in progress */
    size_t sb_rect;     /* CCRect of the track in bar space */
    size_t sb_touch_sub; /* CCTouchDelegate subobject offset */
    rb_qsb_shop shop[RB_QSB_SHOP_N];
} rb_qsb_layout;

/*
 * CCPoint is returned through x8 on arm64 (non-trivial copy constructor). A
 * composite larger than 16 bytes makes a C caller do the same; the callee
 * writes only x and y.
 */
typedef struct rb_qsb_point_ret {
    float x;
    float y;
    unsigned char unused[16];
} rb_qsb_point_ret;

typedef void (*rb_qsb_bar_cb)(void *target, void *bar);

typedef struct rb_qsb_stock {
    void *(*bar_create)(int dir, int type, float width);
    void (*bar_set_callback)(void *bar, void *target, rb_qsb_bar_cb fn, intptr_t adj);
    void (*bar_set_gap)(void *bar, float gap);
    void (*bar_set_page_count)(void *bar, int page, int count);
    void (*bar_set_page)(void *bar, int page, bool animated);
    void (*table_set_page)(void *table, int page, bool animated);
    void (*table_show_builtin_bar)(void *table, bool visible);
    rb_qsb_point_ret (*min_offset)(void *scroll_view);
    void (*pager_set_page)(void *pager, int page, bool animated);
    int (*pager_page_count)(void *pager);
    void (*pager_show_builtin_bar)(void *pager, bool visible); /* arts::CTableViewDx::setVisibleScrollBar */
    const void *pager_vtable; /* arts::CPageViewDx vtable address point */
    /* Pager shops whose slot is shared by every arts::CPageViewDx: the grid's
     * parent node must have this vtable address point. NULL = no parent check. */
    const void *shop_parent_vt[RB_QSB_SHOP_N];
    /* Original slot values. */
    void (*shop_scroll[RB_QSB_SHOP_N])(void *delegate, void *view);
    bool (*touch_began)(void *sub, void *touch, void *event);
} rb_qsb_stock;

/* Copies and publishes the config. Call once, before patching any slot. */
void rb_qsb_configure(const rb_qsb_layout *layout, const rb_qsb_stock *stock);

/* Replacements for each shop's main-grid scrollViewDidScroll slot. */
void rb_qsb_hook_interior(void *delegate, void *view);
void rb_qsb_hook_fashion(void *delegate, void *view);
void rb_qsb_hook_face(void *delegate, void *view);
void rb_qsb_hook_minipet(void *delegate, void *view);
void rb_qsb_hook_remodeling(void *delegate, void *view);
void rb_qsb_hook_modelhouse(void *delegate, void *view);
void rb_qsb_hook_dyebase(void *delegate, void *view);
void rb_qsb_hook_roomedit(void *delegate, void *view);
void rb_qsb_hook_gardenedit(void *delegate, void *view);
void rb_qsb_hook_create(void *delegate, void *view);
/* Rides arts::CPageViewDx's own CCScrollViewDelegate scrollViewDidScroll slot
 * (the Circle Skin Shop grid has no table delegate); called for every pager. */
void rb_qsb_hook_circleskin(void *delegate, void *view);
/* Replacement for NaPageScrollBar's CCTouchDelegate ccTouchBegan slot. */
bool rb_qsb_hook_touch_began(void *sub, void *touch, void *event);

/* Stock arts::CTableView::SetPage page count, floored at 1. */
int rb_qsb_page_count(float min_offset_x, float page_w);

#endif
