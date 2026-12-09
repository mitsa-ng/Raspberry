#include "qol_scrollbar.c"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>

static int g_fails;

static void check(int cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "fail: %s\n", msg);
        g_fails++;
    }
}

/* Fake cocos2d node: vtable pointer at 0, layout fields inside pad. */
typedef struct fake {
    void **vt;
    unsigned char pad[1200];
    struct fake *parent;
    struct fake *kids[8];
    int kid_tag[8];
    int kid_z[8];
    int nkids;
    int tag;
    bool visible;
    float pos[2];
    float content_w;
    int pages;
    int set_pos_calls;
} fake;

static const rb_qsb_layout k_layout = {
    .tv_paging = 700,
    .tv_cur_page = 704,
    .tv_page_w = 708,
    .tv_dir = 712,
    .sb_target = 720,
    .sb_page = 728,
    .sb_count = 732,
    .sb_drag = 736,
    .sb_rect = 740,
    .pv_dir = 744,
    .pv_cur_page = 748,
    .sb_touch_sub = 304,
    .shop = {
        {776, 840, RB_QSB_BELOW},
        {776, 848, RB_QSB_BELOW},
        {776, 832, RB_QSB_INSIDE},
        {776, 840, RB_QSB_BELOW},
        {784, 872, RB_QSB_BELOW},
        {760, 792, RB_QSB_ABOVE},
        {760, 0, RB_QSB_BELOW},
        {376, 536, RB_QSB_INSIDE},
        {376, 408, RB_QSB_INSIDE},
        {776, 0, RB_QSB_INSIDE},
        {560, 0, RB_QSB_INSIDE},
    },
};

static void *f_parent(void *n) { return ((fake *)n)->parent; }
static int f_tag(void *n) { return ((fake *)n)->tag; }
static bool f_visible(void *n) { return ((fake *)n)->visible; }
static void f_set_visible(void *n, bool v) { ((fake *)n)->visible = v; }
static const float *f_pos(void *n) { return ((fake *)n)->pos; }
static void f_set_pos(void *n, const float *p) {
    ((fake *)n)->pos[0] = p[0];
    ((fake *)n)->pos[1] = p[1];
    ((fake *)n)->set_pos_calls++;
}
static void *f_child(void *n, int tag) {
    fake *f = n;
    int i;
    for (i = 0; i < f->nkids; i++) {
        if (f->kid_tag[i] == tag) {
            return f->kids[i];
        }
    }
    return NULL;
}
static void f_add(void *p, void *c, int z, int tag) {
    fake *f = p;
    f->kids[f->nkids] = c;
    f->kid_tag[f->nkids] = tag;
    f->kid_z[f->nkids] = z;
    f->nkids++;
    ((fake *)c)->parent = f;
    ((fake *)c)->tag = tag;
}

static void *g_vt[80];

static fake *new_fake(void) {
    fake *f = calloc(1, sizeof *f);
    f->vt = g_vt;
    f->visible = true;
    return f;
}

/* Stock fakes. */
static int n_create, n_cb, n_gap, n_count, n_page, n_tpage, n_builtin, n_shop, n_touch;
static float last_width, last_gap;
static void *last_target;
static rb_qsb_bar_cb last_fn;
static int last_page, last_count, last_anim, last_tpage, last_tanim, last_builtin;
static fake *last_bar;
static int touch_ret = 1;

static void *s_create(int dir, int type, float width) {
    fake *b = new_fake();
    float *r = &AT(b, k_layout.sb_rect, float);
    (void)dir;
    (void)type;
    n_create++;
    last_width = width;
    r[0] = 0.0f;
    r[1] = 0.0f;
    r[2] = width;
    r[3] = 20.0f;
    last_bar = b;
    return b;
}
static void s_cb(void *bar, void *target, rb_qsb_bar_cb fn, intptr_t adj) {
    n_cb++;
    AT(bar, k_layout.sb_target, void *) = target;
    last_target = target;
    last_fn = fn;
    check(adj == 0, "adj zero");
}
static void s_gap(void *bar, float gap) {
    (void)bar;
    n_gap++;
    last_gap = gap;
}
static void s_count(void *bar, int page, int count) {
    n_count++;
    last_page = page;
    last_count = count;
    AT(bar, k_layout.sb_count, int32_t) = count;
    if (count > 1) {
        AT(bar, k_layout.sb_page, int32_t) = page;
    }
}
static void s_page(void *bar, int page, bool animated) {
    n_page++;
    last_page = page;
    last_anim = animated;
    AT(bar, k_layout.sb_page, int32_t) = page;
}
static void s_tpage(void *table, int page, bool animated) {
    n_tpage++;
    last_tpage = page;
    last_tanim = animated;
    AT(table, k_layout.tv_cur_page, int32_t) = page;
}
static void s_builtin(void *table, bool visible) {
    (void)table;
    n_builtin++;
    last_builtin = visible;
}
static rb_qsb_point_ret s_min(void *sv) {
    rb_qsb_point_ret r;
    memset(&r, 0, sizeof r);
    r.x = AT(sv, SV_VIEW_W, float) - ((fake *)sv)->content_w;
    return r;
}
static void s_shop(void *d, void *v) {
    (void)d;
    (void)v;
    n_shop++;
}
static bool s_touch(void *sub, void *t, void *e) {
    (void)sub;
    (void)t;
    (void)e;
    n_touch++;
    return touch_ret != 0;
}

static int n_ppage, last_ppage, last_panim;
static void s_ppage(void *pager, int page, bool animated) {
    n_ppage++;
    last_ppage = page;
    last_panim = animated;
    AT(pager, k_layout.pv_cur_page, int32_t) = page;
}
static int s_pcount(void *pager) {
    return ((fake *)pager)->pages;
}
static int n_pbuiltin, last_pbuiltin;
static void s_pbuiltin(void *pager, bool visible) {
    (void)pager;
    n_pbuiltin++;
    last_pbuiltin = visible;
}

static void *g_circle_vt[80];

static void setup_vt(void) {
    g_vt[VT_GET_SCALE_X / 8] = NULL;
    g_vt[VT_SET_POSITION / 8] = (void *)f_set_pos;
    g_vt[VT_GET_POSITION / 8] = (void *)f_pos;
    g_vt[VT_SET_VISIBLE / 8] = (void *)f_set_visible;
    g_vt[VT_IS_VISIBLE / 8] = (void *)f_visible;
    g_vt[VT_ADD_CHILD / 8] = (void *)f_add;
    g_vt[VT_GET_CHILD_BY_TAG / 8] = (void *)f_child;
    g_vt[VT_GET_PARENT / 8] = (void *)f_parent;
    g_vt[VT_GET_TAG / 8] = (void *)f_tag;
}

static void test_page_count(void) {
    check(rb_qsb_page_count(-640.0f, 320.0f) == 3, "three pages");
    check(rb_qsb_page_count(0.0f, 320.0f) == 1, "one page");
    check(rb_qsb_page_count(320.0f, 320.0f) == 1, "empty floors at one");
    check(rb_qsb_page_count(-480.0f, 320.0f) == 2, "partial page truncates like stock");
    check(rb_qsb_page_count(-640.0f, 0.0f) == 1, "zero page width");
    check(rb_qsb_page_count(NAN, 320.0f) == 1, "nan offset");
    check(rb_qsb_page_count(-640.0f, NAN) == 1, "nan width");
    check(rb_qsb_page_count(-1e30f, 1.0f) == QSB_MAX_PAGES, "capped");
}

typedef struct world {
    fake *parent;
    fake *table;
    unsigned char *shop;
    void *delegate;
} world;

static world make_world(int shop_index) {
    world w;
    w.parent = new_fake();
    w.table = new_fake();
    f_add(w.parent, w.table, 5, 16);
    AT(w.table, k_layout.tv_paging, uint8_t) = 1;
    AT(w.table, k_layout.tv_dir, int32_t) = 0;
    AT(w.table, k_layout.tv_page_w, float) = 320.0f;
    AT(w.table, SV_VIEW_W, float) = 320.0f;
    w.table->content_w = 960.0f; /* three pages */
    w.table->pos[0] = 10.0f;
    w.table->pos[1] = 60.0f;
    w.shop = calloc(1, 2048);
    if (k_layout.shop[shop_index].table) {
        AT(w.shop, k_layout.shop[shop_index].table, void *) = w.table;
    }
    w.delegate = w.shop + k_layout.shop[shop_index].delegate;
    return w;
}

static void reset_counts(void) {
    n_create = n_cb = n_gap = n_count = n_page = n_tpage = n_builtin = n_shop = n_touch = 0;
    last_bar = NULL;
}

static void test_attach_and_sync(void) {
    world w = make_world(RB_QSB_FASHION);
    fake *bar;
    reset_counts();
    rb_qsb_hook_fashion(w.delegate, w.table);
    check(n_shop == 1, "stock slot called");
    check(n_create == 1 && last_width == 320.0f, "bar created at view width");
    check(n_cb == 1 && last_target == w.table && last_fn == on_bar, "callback targets table");
    check(n_gap == 1 && last_gap == QSB_GAP, "touch gap");
    check(n_builtin == 1 && last_builtin == 0, "builtin bar hidden");
    bar = last_bar;
    check(bar && bar->parent == w.parent && bar->tag == RB_QSB_TAG, "bar sibling of table");
    check(w.parent->kid_z[1] == QSB_Z, "bar z");
    check(bar->pos[0] == 10.0f && bar->pos[1] == 40.0f, "track directly under grid");
    check(n_count == 1 && last_count == 3 && last_page == 0, "count set");
    check(bar->visible, "shown with three pages");

    /* Same state: nothing to do, no second bar. */
    rb_qsb_hook_fashion(w.delegate, w.table);
    check(n_create == 1 && n_count == 1 && n_page == 0, "idempotent");

    /* Swipe moved the table to page 2. */
    AT(w.table, k_layout.tv_cur_page, int32_t) = 2;
    rb_qsb_hook_fashion(w.delegate, w.table);
    check(n_page == 1 && last_page == 2 && last_anim == 1, "follows table page");

    /* While the bar is dragged, the table does not drive it. */
    AT(bar, k_layout.sb_drag, uint8_t) = 1;
    AT(w.table, k_layout.tv_cur_page, int32_t) = 1;
    rb_qsb_hook_fashion(w.delegate, w.table);
    check(n_page == 1, "no update while dragging");
    AT(bar, k_layout.sb_drag, uint8_t) = 0;

    /* Category reload: one page, current page reset. */
    w.table->content_w = 300.0f;
    AT(w.table, k_layout.tv_cur_page, int32_t) = 0;
    rb_qsb_hook_fashion(w.delegate, w.table);
    check(n_count == 2 && last_count == 1, "count drops");
    check(!bar->visible, "hidden with one page");

    /* Shop moved its grid. */
    w.table->pos[1] = 80.0f;
    rb_qsb_hook_fashion(w.delegate, w.table);
    check(bar->pos[1] == 60.0f, "follows grid position");

    /* Stale current page beyond count is clamped. */
    w.table->content_w = 640.0f;
    AT(w.table, k_layout.tv_cur_page, int32_t) = 5;
    rb_qsb_hook_fashion(w.delegate, w.table);
    check(last_count == 2 && last_page == 1, "clamped page");
}

static void test_ignored_tables(void) {
    world w = make_world(RB_QSB_INTERIOR);
    fake *other = new_fake();
    reset_counts();
    f_add(w.parent, other, 0, 815);
    AT(other, k_layout.tv_paging, uint8_t) = 1;
    rb_qsb_hook_interior(w.delegate, other);
    check(n_shop == 1 && n_create == 0, "second table of the same delegate ignored");

    AT(w.table, k_layout.tv_paging, uint8_t) = 0;
    rb_qsb_hook_interior(w.delegate, w.table);
    check(n_create == 0, "non-paging ignored");
    AT(w.table, k_layout.tv_paging, uint8_t) = 1;
    AT(w.table, k_layout.tv_dir, int32_t) = 1;
    rb_qsb_hook_interior(w.delegate, w.table);
    check(n_create == 0, "vertical ignored");
    AT(w.table, k_layout.tv_dir, int32_t) = 0;

    w.table->parent = NULL;
    rb_qsb_hook_interior(w.delegate, w.table);
    check(n_create == 0, "parentless ignored");
    w.table->parent = w.parent;

    /* Foreign node with our tag: never adopted. */
    {
        fake *foreign = new_fake();
        f_add(w.parent, foreign, 0, RB_QSB_TAG);
        rb_qsb_hook_interior(w.delegate, w.table);
        check(n_create == 0 && n_count == 0, "foreign tag ignored");
    }
    rb_qsb_hook_interior(NULL, NULL);
    check(n_shop == 6, "stock slot always called");
}

static void test_bar_drives_table(void) {
    world w = make_world(RB_QSB_FACE);
    fake *bar;
    reset_counts();
    rb_qsb_hook_face(w.delegate, w.table);
    bar = last_bar;
    /* Face grid reaches the screen bottom: track one track height inside it. */
    check(bar->pos[0] == 10.0f && bar->pos[1] == 80.0f, "face track inside grid bottom");
    AT(bar, k_layout.sb_page, int32_t) = 2;
    on_bar(w.table, bar);
    check(n_tpage == 1 && last_tpage == 2 && last_tanim == 0, "bar sets table page");
    AT(bar, k_layout.sb_page, int32_t) = 3;
    on_bar(w.table, bar);
    check(n_tpage == 1, "out of range refused");
    AT(bar, k_layout.sb_page, int32_t) = -1;
    on_bar(w.table, bar);
    check(n_tpage == 1, "negative refused");
    bar->tag = 7;
    AT(bar, k_layout.sb_page, int32_t) = 1;
    on_bar(w.table, bar);
    check(n_tpage == 1, "foreign bar refused");
}

static void test_touch_gate(void) {
    world w = make_world(RB_QSB_FACE);
    fake *bar;
    fake *closet_bar = new_fake();
    reset_counts();
    rb_qsb_hook_face(w.delegate, w.table);
    bar = last_bar;
    check(rb_qsb_hook_touch_began((char *)bar + 304, NULL, NULL) && n_touch == 1, "visible bar passes");
    w.parent->visible = false;
    touch_ret = 1;
    check(!rb_qsb_hook_touch_began((char *)bar + 304, NULL, NULL) && n_touch == 1, "hidden ancestor blocks");
    w.parent->visible = true;
    bar->visible = false;
    check(!rb_qsb_hook_touch_began((char *)bar + 304, NULL, NULL) && n_touch == 1, "hidden bar blocks");
    closet_bar->tag = 3502;
    closet_bar->visible = false;
    check(rb_qsb_hook_touch_began((char *)closet_bar + 304, NULL, NULL) && n_touch == 2, "stock bars untouched");
    touch_ret = 0;
    check(!rb_qsb_hook_touch_began((char *)closet_bar + 304, NULL, NULL) && n_touch == 3, "stock result kept");
    touch_ret = 1;
}

static void test_new_shops(void) {
    world w;
    fake *bar;

    w = make_world(RB_QSB_MINIPET);
    reset_counts();
    rb_qsb_hook_minipet(w.delegate, w.table);
    bar = last_bar;
    check(n_shop == 1 && bar && bar->pos[1] == 40.0f, "minipet track under grid");

    w = make_world(RB_QSB_REMODELING);
    reset_counts();
    rb_qsb_hook_remodeling(w.delegate, w.table);
    bar = last_bar;
    check(n_shop == 1 && bar && bar->pos[1] == 40.0f && n_builtin == 1, "remodeling track under grid");

    /* Model House: grid at the screen bottom, rows full: track on its top edge. */
    w = make_world(RB_QSB_MODELHOUSE);
    AT(w.table, SV_VIEW_H, float) = 220.0f;
    w.table->pos[1] = 0.0f;
    reset_counts();
    rb_qsb_hook_modelhouse(w.delegate, w.table);
    bar = last_bar;
    check(n_shop == 1 && bar && bar->pos[0] == 10.0f && bar->pos[1] == 220.0f, "model house track on grid top");
    check(bar->visible && last_count == 3, "model house shown");

    /* A table that is not the shop field is ignored. */
    reset_counts();
    {
        fake *other = new_fake();
        f_add(w.parent, other, 0, 2);
        AT(other, k_layout.tv_paging, uint8_t) = 1;
        rb_qsb_hook_modelhouse(w.delegate, other);
        check(n_shop == 1 && n_create == 0, "model house other table ignored");
    }

    /* Room Edit: the list sits on the bottom button bar: track inside its bottom
     * edge, and the sub-category strip (same delegate) is ignored. */
    w = make_world(RB_QSB_ROOMEDIT);
    reset_counts();
    rb_qsb_hook_roomedit(w.delegate, w.table);
    bar = last_bar;
    check(n_shop == 1 && bar && bar->pos[0] == 10.0f && bar->pos[1] == 80.0f && n_builtin == 1,
          "room edit track inside list bottom");
    reset_counts();
    {
        fake *strip = new_fake();
        f_add(w.parent, strip, 0, 506);
        AT(strip, k_layout.tv_paging, uint8_t) = 1;
        rb_qsb_hook_roomedit(w.delegate, strip);
        check(n_shop == 1 && n_create == 0, "room edit sub-category strip ignored");
    }
}

static void test_pager(void) {
    world w = make_world(RB_QSB_DYEBASE);
    fake *bar;
    static void *other_vt[80];
    void **saved;

    w.table->pages = 5;
    AT(w.table, k_layout.pv_cur_page, int32_t) = 0;
    AT(w.table, k_layout.tv_paging, uint8_t) = 0; /* pager has no CTableView paging byte */
    reset_counts();
    n_ppage = 0;
    n_pbuiltin = 0;
    rb_qsb_hook_dyebase(w.delegate, w.table);
    bar = last_bar;
    check(n_shop == 1 && n_create == 1 && bar, "pager bar attached");
    check(last_fn == on_bar_pager && last_target == w.table, "pager callback targets pager");
    check(n_builtin == 0 && n_pbuiltin == 1 && last_pbuiltin == 0, "pager thin bar hidden, table call unused");
    check(bar->pos[1] == 40.0f && last_count == 5 && bar->visible, "pager track under grid");

    AT(w.table, k_layout.pv_cur_page, int32_t) = 3;
    rb_qsb_hook_dyebase(w.delegate, w.table);
    check(n_page == 1 && last_page == 3, "bar follows pager page");

    AT(bar, k_layout.sb_page, int32_t) = 4;
    on_bar_pager(w.table, bar);
    check(n_ppage == 1 && last_ppage == 4 && last_panim == 0, "bar sets pager page");
    AT(bar, k_layout.sb_page, int32_t) = 5;
    on_bar_pager(w.table, bar);
    check(n_ppage == 1, "pager out of range refused");

    w.table->pages = 0;
    rb_qsb_hook_dyebase(w.delegate, w.table);
    check(last_count == 1 && !bar->visible, "empty pager hides bar");

    /* Not a CPageViewDx, or vertical: ignored. */
    w = make_world(RB_QSB_DYEBASE);
    w.table->pages = 5;
    reset_counts();
    saved = w.table->vt;
    w.table->vt = other_vt;
    memcpy(other_vt, g_vt, sizeof other_vt);
    rb_qsb_hook_dyebase(w.delegate, w.table);
    check(n_shop == 1 && n_create == 0, "non-pager view ignored");
    w.table->vt = saved;
    AT(w.table, k_layout.pv_dir, int32_t) = 1;
    rb_qsb_hook_dyebase(w.delegate, w.table);
    check(n_create == 0, "vertical pager ignored");
}

static void test_new_pagers(void) {
    world w;
    fake *bar;

    /* Garden Edit: the Room Edit layout. */
    w = make_world(RB_QSB_GARDENEDIT);
    reset_counts();
    rb_qsb_hook_gardenedit(w.delegate, w.table);
    bar = last_bar;
    check(n_shop == 1 && bar && bar->pos[1] == 80.0f && n_builtin == 1, "garden edit track inside list bottom");

    /* Avatar creation: pager on its own delegate slot, track inside, thin bar hidden. */
    w = make_world(RB_QSB_CREATE);
    w.table->pages = 6;
    reset_counts();
    n_pbuiltin = 0;
    rb_qsb_hook_create(w.delegate, w.table);
    bar = last_bar;
    check(n_shop == 1 && bar && bar->pos[1] == 80.0f && last_count == 6 && bar->visible, "create track inside picker");
    check(n_pbuiltin == 1 && last_pbuiltin == 0 && n_builtin == 0, "create thin bar hidden");

    /* Circle Skin Shop: slot shared by every pager; acts only under the shop layer. */
    w = make_world(RB_QSB_CIRCLESKIN);
    w.table->pages = 4;
    reset_counts();
    rb_qsb_hook_circleskin(w.delegate, w.table);
    check(n_shop == 1 && n_create == 0, "circle: pager under another layer ignored");
    w.parent->vt = g_circle_vt;
    rb_qsb_hook_circleskin(w.delegate, w.table);
    bar = last_bar;
    check(n_shop == 2 && n_create == 1 && bar && bar->pos[1] == 80.0f && last_count == 4, "circle shop grid gets bar");
    w.table->parent = NULL;
    rb_qsb_hook_circleskin(w.delegate, w.table);
    check(n_shop == 3 && n_create == 1, "circle: orphan pager ignored");
}

static void test_not_ready(void) {
    /* Before configure, hooks never touch game objects. */
    check(!rb_qsb_hook_touch_began(NULL, NULL, NULL), "touch not ready");
    rb_qsb_hook_interior(NULL, NULL);
}

int main(void) {
    rb_qsb_stock stock;
    test_page_count();
    test_not_ready();
    setup_vt();
    memset(&stock, 0, sizeof stock);
    stock.bar_create = s_create;
    stock.bar_set_callback = s_cb;
    stock.bar_set_gap = s_gap;
    stock.bar_set_page_count = s_count;
    stock.bar_set_page = s_page;
    stock.table_set_page = s_tpage;
    stock.table_show_builtin_bar = s_builtin;
    stock.min_offset = s_min;
    for (int i = 0; i < RB_QSB_SHOP_N; i++) {
        stock.shop_scroll[i] = s_shop;
    }
    stock.pager_set_page = s_ppage;
    stock.pager_page_count = s_pcount;
    stock.pager_vtable = g_vt;
    stock.pager_show_builtin_bar = s_pbuiltin;
    memcpy(g_circle_vt, g_vt, sizeof g_circle_vt);
    stock.shop_parent_vt[RB_QSB_CIRCLESKIN] = g_circle_vt;
    stock.touch_began = s_touch;
    rb_qsb_configure(&k_layout, &stock);
    test_attach_and_sync();
    test_ignored_tables();
    test_bar_drives_table();
    test_touch_gate();
    test_new_shops();
    test_pager();
    test_new_pagers();
    if (g_fails) {
        fprintf(stderr, "qol_scrollbar_test: %d failure(s)\n", g_fails);
        return 1;
    }
    printf("qol_scrollbar_test: ok\n");
    return 0;
}
