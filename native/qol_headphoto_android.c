#define _GNU_SOURCE

/*
 * Android glue for the optional "profile-head-photo" QoL patch (arm64 only; see qol_headphoto.h).
 *
 * Same hooks as ios/RBQoLHeadPhoto.mm, all .data.rel.ro vtable slots of the locked libgame.so, each pinned and
 * cross-checked against its exported name and stock value: NaDiaryProfileEditView D1/D0, its SbMsgObject MsgProc
 * thunk, its table-delegate tableCellTouched and ccTouchBeganDelegate (CTableViewDx calls these two only while the
 * slot is not the stock stub, so replacing the slot is what enables the calls), and SbMsgDaemon::Send.
 * A head tap calls the stock RunPlatformAlbum (album request 9: ProfileImageActivity square crop, then
 * OnPictureNotifyJNI → SelectPicture → 0x2948 with <image root>/<app>/profile_gallary_crop.jpg, queued on the GL
 * thread). The file is uploaded as is with NaDispatcherAvatar::ReqObsProfileUploadURL and saved with
 * ReqAvatarProfileUpload(path, path, bg).
 *
 * Strings are the game's libstdc++ COW std::string: the object is one char pointer, the rep header (length,
 * capacity, refcount) sits 0x18 bytes before it. Its copy constructor and assign are not exported; they are taken
 * from the branch targets of exported NameData accessors and checked against their pinned VAs.
 */

#include "qol_headphoto.h"

#include <android/log.h>
#include <dlfcn.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

struct rb_game_image;

uintptr_t rb_game_base(const struct rb_game_image *g);
int rb_validate_relro_slot(const struct rb_game_image *g, uintptr_t slot_va, void *expect_val);
int rb_patch_relro_slot(const struct rb_game_image *g, uintptr_t slot_va, void *expect_val, void *new_val);

static void qhp_log(const char *stage) {
    __android_log_print(ANDROID_LOG_WARN, "raspberry", "qol profile-head-photo %s", stage);
}

#if defined(__aarch64__)

enum {
    FN_ALBUM = 0,
    FN_UPLOAD,
    FN_SAVE,
    FN_SET_IMAGE,
    FN_MSGBOX,
    FN_DATA_SET_PROFILE,
    FN_DATA_SET_OBS,
    FN_DATA_GET_PROFILE,
    FN_N
};

static const struct {
    uintptr_t va;
    const char *sym;
} k_fn[FN_N] = {
    {0x1d9bcf4, "_ZN22NaDiaryProfileEditView16RunPlatformAlbumEv"}, /* does not use this */
    {0x1bbb1c8, "_ZN18NaDispatcherAvatar22ReqObsProfileUploadURLEPKc"},
    {0x1bc685c, "_ZN18NaDispatcherAvatar22ReqAvatarProfileUploadERKSsS1_S1_"},
    {0x1d85994, "_ZN30NaDiaryProfileEditViewNameCell15SetProfileImageEv"},
    {0x20cc8d0, "_Z12NaMessageBoxi10eBTN_STYLEPN7cocos2d6CCNodeEij9eBTN_TYPE10eSKIN_TYPEi"},
    {0x1d1ea44, "_ZN30NaDiaryProfileEditViewNameData13SetProfileImgESs"},
    {0x1d1ea54, "_ZN30NaDiaryProfileEditViewNameData16SetObsProfileImgESs"},
    {0x1d1dc9c, "_ZNK30NaDiaryProfileEditViewNameData13GetProfileImgEv"},
};

enum { DATA_DISPATCHER = 0, DATA_NAME_CELL_VT, DATA_N };

static const struct {
    uintptr_t va;
    const char *sym;
} k_data[DATA_N] = {
    {0x3bd6c80, "_ZN11SbSingletonI18NaDispatcherAvatarE12ms_pInstanceE"},
    {0x3982bd0, "_ZTV30NaDiaryProfileEditViewNameCell"}, /* vptr = vtable + 0x10 */
};

enum { SLOT_D1 = 0, SLOT_D0, SLOT_MSGPROC, SLOT_CELL_TOUCHED, SLOT_TOUCH_BEGAN, SLOT_SEND, SLOT_N };

/* String helpers: the instruction that branches to each, and its pinned target. */
#define VA_STR_ASSIGN 0x2f48474u /* std::string::assign(const std::string &) */
#define VA_STR_COPY 0x2f483fcu   /* std::string::string(const std::string &) */
#define INSN_ADD_X0_58 0x91016000u /* SetProfileImg: add x0, x0, #0x58; b assign */
#define INSN_ADD_X0_68 0x9101a000u /* SetObsProfileImg: add x0, x0, #0x68; b assign */
#define INSN_ADD_X1_58 0x91016001u /* GetProfileImg +0x4: add x1, x0, #0x58; ... +0x14: bl copy */

/* Android field offsets (NaDiaryProfileEditView, NameCell, SbMessage). */
#define VIEW_MSGOBJ 0x170
#define VIEW_DELEGATE 0x198
#define CELL_UI 0x148
#define CELL_DATA 0x268
#define CELL_PROFILE 0x278
#define CELL_OBS 0x280
#define CELL_BG 0x288
#define MSG_ID 0x08
#define MSG_TARGET 0x0c
#define MSG_PAYLOAD 0x38
#define COW_LEN (-0x18)
#define TAG_AVATAR 67
#define TAG_HEAD 10

typedef void (*str_assign_fn)(void *dst, const void *src);
typedef void (*str_copy_fn)(void *dst, const void *src);

static void (*g_stock_d1)(void *);
static void (*g_stock_d0)(void *);
static intptr_t (*g_stock_msgproc)(void *, void *);
static void (*g_stock_cell_touched)(void *, void *, void *);
static bool (*g_stock_touch_began)(void *, void *, void *);
static int (*g_stock_send)(void *, void *, bool);
static void (*g_album)(void *);
static void (*g_upload)(void *, const char *);
static void (*g_save)(void *, const void *, const void *, const void *);
static void (*g_set_image)(void *);
static void *(*g_msgbox)(int, int, void *, int, unsigned, int, int, int);
static void (*g_data_set_profile)(void *, const void *);
static void (*g_data_set_obs)(void *, const void *);
static str_assign_fn g_str_assign;
static str_copy_fn g_str_copy;
static void **g_dispatcher;
static void *g_name_cell_vptr;

static rb_qhp g_s;
static char *g_path;     /* COW std::string object; constructed on the first save */
static int g_path_live;
static char *g_bg_default; /* COW std::string "profilebg/12.jpg" (Cherry's DefaultProfileBg) */
static int g_installed;

/* A leaked (refcount -1) rep: the game's copy constructor clones it and never shares or frees it. */
static const struct {
    size_t len, cap;
    int32_t ref, pad;
    char s[17];
} k_bg_rep = {16, 16, -1, 0, "profilebg/12.jpg"};

static uint8_t *at(void *p, size_t off) {
    return (uint8_t *)p + off;
}

static uint32_t u32_at(void *p, size_t off) {
    uint32_t v;
    memcpy(&v, at(p, off), sizeof v);
    return v;
}

static void *ptr_at(void *p, size_t off) {
    void *v;
    memcpy(&v, at(p, off), sizeof v);
    return v;
}

static size_t cow_len(const char *s) {
    size_t n;
    memcpy(&n, s + COW_LEN, sizeof n);
    return n;
}

static void fail_box(void) {
    rb_qhp_fail(&g_s);
    qhp_log("failed");
    g_msgbox(0x273e, 1, NULL, 0, 0xffffffffu, 0, 0, 0); /* the Settings profile popup's failure box */
}

/* Head hit test through the cell's CUIParsePlistObject vtable: +0x18 GetObjectByTag, +0x10 isTouchInside. */
static int head_inside(void *cell, void *touch) {
    void *ui = at(cell, CELL_UI);
    void **vt = *(void ***)ui;
    void *(*by_tag)(void *, int) = (void *(*)(void *, int))vt[3];
    bool (*inside)(void *, void *, void *) = (bool (*)(void *, void *, void *))vt[2];
    void *node = by_tag(ui, TAG_AVATAR);
    if (!node) {
        node = by_tag(ui, TAG_HEAD);
    }
    return node && inside(ui, touch, node);
}

static void hook_d1(void *self) {
    rb_qhp_on_view_gone(&g_s, self);
    g_stock_d1(self);
}

static void hook_d0(void *self) {
    rb_qhp_on_view_gone(&g_s, self);
    g_stock_d0(self);
}

static bool hook_touch_began(void *dlg, void *touch, void *event) {
    g_s.touch = touch;
    return g_stock_touch_began(dlg, touch, event);
}

static void hook_cell_touched(void *dlg, void *table, void *cell) {
    int name;
    g_stock_cell_touched(dlg, table, cell);
    /* Android sends nothing when the album or the crop is cancelled; a new tap re-arms instead of staying dead. */
    if (g_s.state == RB_QHP_ARMED) {
        rb_qhp_fail(&g_s);
    }
    name = cell && *(void **)cell == g_name_cell_vptr;
    if (rb_qhp_on_cell_touched(&g_s, at(dlg, 0) - VIEW_DELEGATE, cell, name, name ? ptr_at(cell, CELL_DATA) : NULL,
                               head_inside)) {
        qhp_log("album");
        g_album(g_s.view);
    }
}

static intptr_t hook_msgproc(void *sub, void *msg) {
    void *view = at(sub, 0) - VIEW_MSGOBJ;
    if (msg && rb_qhp_on_view_msg(&g_s, view, u32_at(msg, MSG_ID)) == RB_QHP_UPLOAD) {
        void *disp = *g_dispatcher;
        if (!disp) {
            fail_box();
        } else {
            qhp_log("upload");
            g_upload(disp, (const char *)ptr_at(msg, MSG_PAYLOAD));
        }
        return 0;
    }
    return g_stock_msgproc(sub, msg);
}

static int hook_send(void *daemon, void *msg, bool del) {
    if (msg) {
        switch (rb_qhp_on_send(&g_s, u32_at(msg, MSG_ID), u32_at(msg, MSG_TARGET))) {
        case RB_QHP_SAVE: {
            void *disp = *g_dispatcher;
            const void *bg = &g_bg_default;
            if (!disp) {
                fail_box();
                break;
            }
            if (g_path_live) {
                g_str_assign(&g_path, at(msg, MSG_PAYLOAD));
            } else {
                g_str_copy(&g_path, at(msg, MSG_PAYLOAD));
                g_path_live = 1;
            }
            if (g_s.cell) {
                const char *cur = (const char *)ptr_at(g_s.cell, CELL_BG);
                if (cur && rb_qhp_bg_ok(cur, cow_len(cur))) {
                    bg = at(g_s.cell, CELL_BG);
                }
            }
            qhp_log("save");
            g_save(disp, &g_path, &g_path, bg);
            break;
        }
        case RB_QHP_REFRESH:
            if (g_s.cell && rb_qhp_can_refresh(&g_s, ptr_at(g_s.cell, CELL_DATA))) {
                g_data_set_profile(g_s.data, &g_path); /* by-value string: the caller owns the argument */
                g_data_set_obs(g_s.data, &g_path);
                g_str_assign(at(g_s.cell, CELL_PROFILE), &g_path);
                g_str_assign(at(g_s.cell, CELL_OBS), &g_path);
                g_set_image(g_s.cell);
            }
            qhp_log("saved");
            break;
        case RB_QHP_FAIL:
            fail_box();
            break;
        default:
            break;
        }
    }
    return g_stock_send(daemon, msg, del);
}

static const struct {
    uintptr_t slot_va;
    uintptr_t expect_va;
    const char *sym;
    void *hook;
} k_slot[SLOT_N] = {
    {0x398deb0, 0x1d9ad1c, "_ZN22NaDiaryProfileEditViewD1Ev", (void *)hook_d1},
    {0x398deb8, 0x1d9b45c, "_ZN22NaDiaryProfileEditViewD0Ev", (void *)hook_d0},
    {0x398e3e8, 0x1ea26ec, "_ZThn368_N22NaDiaryProfileEditView7MsgProcEP9SbMessage", (void *)hook_msgproc},
    {0x398e448, 0x169276c,
     "_ZN4arts21CCTableViewDelegateDx16tableCellTouchedEPNS_12CTableViewDxEPN7cocos2d9extension15CCTableViewCellE",
     (void *)hook_cell_touched},
    {0x398e4b0, 0x16927a8,
     "_ZN4arts21CCTableViewDelegateDx20ccTouchBeganDelegateEPN7cocos2d7CCTouchEPNS1_7CCEventE",
     (void *)hook_touch_began},
    {0x3b55980, 0x2ad1624, "_ZN11SbMsgDaemon4SendEP9SbMessageb", (void *)hook_send},
};

static int resolve(void *libgame, uintptr_t base, uintptr_t va, const char *sym, void **out) {
    void *p = dlsym(libgame, sym);
    if (va > UINTPTR_MAX - base || !p || (uintptr_t)p != base + va) {
        return -1;
    }
    *out = p;
    return 0;
}

static uint32_t insn_at(uintptr_t addr) {
    uint32_t w;
    memcpy(&w, (const void *)addr, sizeof w);
    return w;
}

/* Target of the b (op 0x14000000) or bl (op 0x94000000) at pc, or 0 when the word is something else. */
static uintptr_t branch_target(uintptr_t pc, uint32_t op) {
    uint32_t w = insn_at(pc);
    int64_t off;
    if ((w & 0xfc000000u) != op) {
        return 0;
    }
    off = (int64_t)((uint64_t)(w & 0x03ffffffu) << 38) >> 36; /* sign-extended imm26 * 4 */
    return (uintptr_t)((int64_t)pc + off);
}

int rb_qol_headphoto_install(const struct rb_game_image *g) {
    void *fn[FN_N];
    void *data[DATA_N];
    void *orig[SLOT_N];
    uintptr_t set_profile, set_obs, get_profile;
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
        qhp_log("dlopen");
        return -1;
    }
    for (i = 0; i < FN_N; i++) {
        if (resolve(libgame, base, k_fn[i].va, k_fn[i].sym, &fn[i]) != 0) {
            __android_log_print(ANDROID_LOG_WARN, "raspberry", "qol profile-head-photo fn idx=%d", i);
            return -1;
        }
    }
    for (i = 0; i < DATA_N; i++) {
        if (resolve(libgame, base, k_data[i].va, k_data[i].sym, &data[i]) != 0) {
            __android_log_print(ANDROID_LOG_WARN, "raspberry", "qol profile-head-photo data idx=%d", i);
            return -1;
        }
    }
    set_profile = (uintptr_t)fn[FN_DATA_SET_PROFILE];
    set_obs = (uintptr_t)fn[FN_DATA_SET_OBS];
    get_profile = (uintptr_t)fn[FN_DATA_GET_PROFILE];
    if (insn_at(set_profile) != INSN_ADD_X0_58 || insn_at(set_obs) != INSN_ADD_X0_68 ||
        branch_target(set_profile + 4, 0x14000000u) != base + VA_STR_ASSIGN ||
        branch_target(set_obs + 4, 0x14000000u) != base + VA_STR_ASSIGN || insn_at(get_profile + 4) != INSN_ADD_X1_58 ||
        branch_target(get_profile + 0x14, 0x94000000u) != base + VA_STR_COPY) {
        qhp_log("string");
        return -1;
    }
    for (i = 0; i < SLOT_N; i++) {
        if (resolve(libgame, base, k_slot[i].expect_va, k_slot[i].sym, &orig[i]) != 0 ||
            rb_validate_relro_slot(g, k_slot[i].slot_va, orig[i]) != 0) {
            __android_log_print(ANDROID_LOG_WARN, "raspberry", "qol profile-head-photo slot idx=%d", i);
            return -1;
        }
    }

    g_stock_d1 = (void (*)(void *))orig[SLOT_D1];
    g_stock_d0 = (void (*)(void *))orig[SLOT_D0];
    g_stock_msgproc = (intptr_t(*)(void *, void *))orig[SLOT_MSGPROC];
    g_stock_cell_touched = (void (*)(void *, void *, void *))orig[SLOT_CELL_TOUCHED];
    g_stock_touch_began = (bool (*)(void *, void *, void *))orig[SLOT_TOUCH_BEGAN];
    g_stock_send = (int (*)(void *, void *, bool))orig[SLOT_SEND];
    g_album = (void (*)(void *))fn[FN_ALBUM];
    g_upload = (void (*)(void *, const char *))fn[FN_UPLOAD];
    g_save = (void (*)(void *, const void *, const void *, const void *))fn[FN_SAVE];
    g_set_image = (void (*)(void *))fn[FN_SET_IMAGE];
    g_msgbox = (void *(*)(int, int, void *, int, unsigned, int, int, int))fn[FN_MSGBOX];
    g_data_set_profile = (void (*)(void *, const void *))fn[FN_DATA_SET_PROFILE];
    g_data_set_obs = (void (*)(void *, const void *))fn[FN_DATA_SET_OBS];
    g_str_assign = (str_assign_fn)(base + VA_STR_ASSIGN);
    g_str_copy = (str_copy_fn)(base + VA_STR_COPY);
    g_dispatcher = (void **)data[DATA_DISPATCHER];
    g_name_cell_vptr = (uint8_t *)data[DATA_NAME_CELL_VT] + 0x10;
    if (!g_bg_default) {
        const char *src = k_bg_rep.s;
        g_str_copy(&g_bg_default, &src); /* never freed */
    }

    for (i = 0; i < SLOT_N; i++) {
        if (rb_patch_relro_slot(g, k_slot[i].slot_va, orig[i], k_slot[i].hook) != 0) {
            while (--i >= 0) {
                (void)rb_patch_relro_slot(g, k_slot[i].slot_va, k_slot[i].hook, orig[i]);
            }
            qhp_log("patch");
            return -1;
        }
    }
    __atomic_store_n(&g_installed, 1, __ATOMIC_RELEASE);
    __android_log_print(ANDROID_LOG_INFO, "raspberry", "qol profile-head-photo ok");
    return 0;
}

#else

int rb_qol_headphoto_install(const struct rb_game_image *g) {
    (void)g;
    qhp_log("unsupported-abi");
    return -1;
}

#endif
