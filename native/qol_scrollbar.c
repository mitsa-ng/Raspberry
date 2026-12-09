#include "qol_scrollbar.h"

#include <string.h>

/*
 * cocos2d-x 2.2.5 CCNode vtable byte offsets and CCScrollView fields. Verified
 * identical in the locked Android arm64 libgame.so and iOS LINEPlay_Store.
 */
enum {
    VT_GET_SCALE_X = 104,
    VT_SET_POSITION = 152,
    VT_GET_POSITION = 160,
    VT_GET_CONTENT_SIZE = 280,
    VT_SET_VISIBLE = 288,
    VT_IS_VISIBLE = 296,
    VT_ADD_CHILD = 416,
    VT_GET_CHILD_BY_TAG = 424,
    VT_GET_PARENT = 456,
    VT_GET_TAG = 560,
    SV_VIEW_W = 472,
    SV_VIEW_H = 476
};

#define QSB_Z 100
#define QSB_GAP 20.0f /* touch band around the track, as in the Closet */
#define QSB_MAX_PAGES 10000
#define QSB_MAX_DEPTH 64

static rb_qsb_layout g_l;
static rb_qsb_stock g_s;
static int g_ready;

#define AT(p, off, T) (*(T *)((char *)(p) + (off)))

static void *vfn(void *obj, size_t off) {
    return AT(AT(obj, 0, void *), off, void *);
}

static void *node_parent(void *n) {
    return ((void *(*)(void *))vfn(n, VT_GET_PARENT))(n);
}

static void *node_child(void *n, int tag) {
    return ((void *(*)(void *, int))vfn(n, VT_GET_CHILD_BY_TAG))(n, tag);
}

static int node_tag(void *n) {
    return ((int (*)(void *))vfn(n, VT_GET_TAG))(n);
}

static bool node_visible(void *n) {
    return ((bool (*)(void *))vfn(n, VT_IS_VISIBLE))(n);
}

static void node_set_visible(void *n, bool v) {
    ((void (*)(void *, bool))vfn(n, VT_SET_VISIBLE))(n, v);
}

static const float *node_pos(void *n) {
    return ((const float *(*)(void *))vfn(n, VT_GET_POSITION))(n);
}

static void node_set_pos(void *n, const float *p) {
    ((void (*)(void *, const float *))vfn(n, VT_SET_POSITION))(n, p);
}

static void node_add(void *parent, void *child, int z, int tag) {
    ((void (*)(void *, void *, int, int))vfn(parent, VT_ADD_CHILD))(parent, child, z, tag);
}

int rb_qsb_page_count(float min_offset_x, float page_w) {
    float n;
    if (!(page_w > 0.0f)) {
        return 1;
    }
    /* Same single-precision steps and truncation as arts::CTableView::SetPage. */
    n = 1.0f - min_offset_x / page_w;
    if (!(n >= 1.0f)) {
        return 1; /* also NaN */
    }
    if (n >= (float)QSB_MAX_PAGES) {
        return QSB_MAX_PAGES;
    }
    return (int)n;
}

static int table_pages(void *table) {
    rb_qsb_point_ret min = g_s.min_offset(table);
    return rb_qsb_page_count(min.x, AT(table, g_l.tv_page_w, float));
}

/* arts::CPageViewDx::getMaxPageCount, floored at 1 and capped. */
static int pager_pages(void *pager) {
    int n = g_s.pager_page_count(pager);
    if (n < 1) {
        return 1;
    }
    return n > QSB_MAX_PAGES ? QSB_MAX_PAGES : n;
}

static bool is_pager(int shop) {
    return g_l.shop[shop].table == 0;
}

/*
 * BELOW: track directly under the grid, like the Closet's L_SCROLL_AREA band.
 * INSIDE: the grid reaches the bottom of the screen (Face shop), so the track
 * sits one track height inside its bottom edge. ABOVE: the grid reaches the
 * bottom and its rows are full (Model House), so the track sits on its top edge.
 */
static void place_bar(int shop, void *bar, void *view) {
    const float *tp = node_pos(view);
    const float *r = &AT(bar, g_l.sb_rect, float); /* x, y, w, h */
    const float *bp = node_pos(bar);
    float want[2];
    want[0] = tp[0] - r[0];
    switch (g_l.shop[shop].place) {
    case RB_QSB_INSIDE:
        want[1] = tp[1] + r[3] - r[1];
        break;
    case RB_QSB_ABOVE:
        want[1] = tp[1] + AT(view, SV_VIEW_H, float) - r[1];
        break;
    default:
        want[1] = tp[1] - (r[1] + r[3]);
        break;
    }
    if (bp[0] != want[0] || bp[1] != want[1]) {
        node_set_pos(bar, want);
    }
}

/* Bar dragged or tapped: same as NaClosetLayer::OnPageScrollBarSetPage, plus a range check. */
static void on_bar(void *table, void *bar) {
    int page;
    if (!__atomic_load_n(&g_ready, __ATOMIC_ACQUIRE) || !table || !bar ||
        node_tag(bar) != RB_QSB_TAG) {
        return;
    }
    page = AT(bar, g_l.sb_page, int32_t);
    /* An out-of-range page makes the stock table call its overscroll delegate
     * (the Face shop then switches category). */
    if (page < 0 || page >= table_pages(table)) {
        return;
    }
    g_s.table_set_page(table, page, false);
}

/* Same as NaDyeShopBaseItemSelectPopup::OnPageScrollBarEvent, plus a range check. */
static void on_bar_pager(void *pager, void *bar) {
    int page;
    if (!__atomic_load_n(&g_ready, __ATOMIC_ACQUIRE) || !pager || !bar ||
        node_tag(bar) != RB_QSB_TAG) {
        return;
    }
    page = AT(bar, g_l.sb_page, int32_t);
    if (page < 0 || page >= pager_pages(pager)) {
        return;
    }
    g_s.pager_set_page(pager, page, false);
}

static void *attach(int shop, void *view, void *parent) {
    void *bar = g_s.bar_create(0, 0, AT(view, SV_VIEW_W, float));
    if (!bar) {
        return NULL;
    }
    g_s.bar_set_callback(bar, view, is_pager(shop) ? on_bar_pager : on_bar, 0);
    g_s.bar_set_gap(bar, QSB_GAP);
    node_set_visible(bar, false);
    place_bar(shop, bar, view);
    node_add(parent, bar, QSB_Z, RB_QSB_TAG);
    if (!is_pager(shop)) {
        g_s.table_show_builtin_bar(view, false);
    } else if (g_s.pager_show_builtin_bar) {
        g_s.pager_show_builtin_bar(view, false);
    }
    return bar;
}

/* A pager slot shared by every arts::CPageViewDx acts only on its shop's grid. */
static bool parent_ok(int shop, void *view) {
    const void *vt = g_s.shop_parent_vt[shop];
    void *parent;
    if (!vt) {
        return true;
    }
    parent = node_parent(view);
    return parent && AT(parent, 0, const void *) == vt;
}

static void sync(int shop, void *view) {
    void *parent;
    void *bar;
    int count;
    int cur;
    bool show;
    if (is_pager(shop)) {
        if (AT(view, g_l.pv_dir, int32_t) != 0) {
            return;
        }
    } else if (!AT(view, g_l.tv_paging, uint8_t) || AT(view, g_l.tv_dir, int32_t) != 0) {
        return;
    }
    parent = node_parent(view);
    if (!parent) {
        return;
    }
    bar = node_child(parent, RB_QSB_TAG);
    if (!bar) {
        bar = attach(shop, view, parent);
    } else if (AT(bar, g_l.sb_target, void *) != view) {
        bar = NULL;
    }
    if (!bar) {
        return;
    }
    if (is_pager(shop)) {
        count = pager_pages(view);
        cur = AT(view, g_l.pv_cur_page, int32_t);
    } else {
        count = table_pages(view);
        cur = AT(view, g_l.tv_cur_page, int32_t);
    }
    if (cur < 0) {
        cur = 0;
    } else if (cur >= count) {
        cur = count - 1;
    }
    show = count > 1;
    if (AT(bar, g_l.sb_count, int32_t) != count) {
        g_s.bar_set_page_count(bar, cur, count);
    } else if (show && !AT(bar, g_l.sb_drag, uint8_t) && AT(bar, g_l.sb_page, int32_t) != cur) {
        g_s.bar_set_page(bar, cur, true);
    }
    place_bar(shop, bar, view);
    if (node_visible(bar) != show) {
        node_set_visible(bar, show);
    }
}

static void on_scroll(int shop, void *delegate, void *view) {
    const rb_qsb_shop *s;
    if (!__atomic_load_n(&g_ready, __ATOMIC_ACQUIRE)) {
        return; /* stock slots are empty stubs */
    }
    g_s.shop_scroll[shop](delegate, view);
    if (!delegate || !view) {
        return;
    }
    s = &g_l.shop[shop];
    if (s->table) {
        /* Only the shop's own main grid (other tables share the delegate). */
        if (AT((char *)delegate - s->delegate, s->table, void *) == view) {
            sync(shop, view);
        }
    } else if (AT(view, 0, const void *) == g_s.pager_vtable && parent_ok(shop, view)) {
        sync(shop, view);
    }
}

void rb_qsb_hook_interior(void *delegate, void *view) {
    on_scroll(RB_QSB_INTERIOR, delegate, view);
}

void rb_qsb_hook_fashion(void *delegate, void *view) {
    on_scroll(RB_QSB_FASHION, delegate, view);
}

void rb_qsb_hook_face(void *delegate, void *view) {
    on_scroll(RB_QSB_FACE, delegate, view);
}

void rb_qsb_hook_minipet(void *delegate, void *view) {
    on_scroll(RB_QSB_MINIPET, delegate, view);
}

void rb_qsb_hook_remodeling(void *delegate, void *view) {
    on_scroll(RB_QSB_REMODELING, delegate, view);
}

void rb_qsb_hook_modelhouse(void *delegate, void *view) {
    on_scroll(RB_QSB_MODELHOUSE, delegate, view);
}

void rb_qsb_hook_dyebase(void *delegate, void *view) {
    on_scroll(RB_QSB_DYEBASE, delegate, view);
}

void rb_qsb_hook_roomedit(void *delegate, void *view) {
    on_scroll(RB_QSB_ROOMEDIT, delegate, view);
}

void rb_qsb_hook_gardenedit(void *delegate, void *view) {
    on_scroll(RB_QSB_GARDENEDIT, delegate, view);
}

void rb_qsb_hook_create(void *delegate, void *view) {
    on_scroll(RB_QSB_CREATE, delegate, view);
}

void rb_qsb_hook_circleskin(void *delegate, void *view) {
    on_scroll(RB_QSB_CIRCLESKIN, delegate, view);
}

static bool shown_on_screen(void *n) {
    int depth;
    for (depth = 0; n && depth < QSB_MAX_DEPTH; depth++, n = node_parent(n)) {
        if (!node_visible(n)) {
            return false;
        }
    }
    return true;
}

/*
 * CCLayer touch handlers ignore visibility, and a later-registered handler of
 * equal priority runs first. Keep a hidden bar (one page, or a shop step that
 * hides the grid) from swallowing taps meant for other controls.
 */
bool rb_qsb_hook_touch_began(void *sub, void *touch, void *event) {
    void *bar;
    if (!__atomic_load_n(&g_ready, __ATOMIC_ACQUIRE)) {
        return false;
    }
    if (sub) {
        bar = (char *)sub - g_l.sb_touch_sub;
        if (node_tag(bar) == RB_QSB_TAG && !shown_on_screen(bar)) {
            return false;
        }
    }
    return g_s.touch_began(sub, touch, event);
}

void rb_qsb_configure(const rb_qsb_layout *layout, const rb_qsb_stock *stock) {
    g_l = *layout;
    g_s = *stock;
    __atomic_store_n(&g_ready, 1, __ATOMIC_RELEASE);
}
