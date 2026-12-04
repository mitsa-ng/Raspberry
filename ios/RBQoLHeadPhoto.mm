/*
 * iOS glue for the optional "profile-head-photo" QoL patch (native/qol_headphoto.h).
 *
 * The diary's Edit Profile view (NaDiaryProfileEditView) is the delegate of its own table. Hooks, all vtable slots in
 * __DATA,__const of the UUID-locked LINEPlay_Store, each checked for its stock value before anything is written:
 * the view's D1/D0 destructors, its SbMsgObject MsgProc thunk, its table-delegate tableCellTouched and
 * ccTouchBeganDelegate, and SbMsgDaemon::Send. A tap on the Name cell's head (tag 67, else 10) calls the stock
 * RunPlatformAlbum. The picked file (0x2948, <Caches>/image_picker.jpg) is uploaded as is with the game's
 * NaDispatcherAvatar::ReqObsProfileUploadURL and saved with ReqAvatarProfileUpload(path, path, bg), the calls of
 * the Settings profile popup, whose replies go to (10, 0x2e) and are read here before the stock Send drops them.
 */

#import "RBQoLHeadPhoto.h"

#include "qol_headphoto.h"

#include <os/log.h>
#include <stdint.h>
#include <string.h>
#include <string>

static_assert(sizeof(std::string) == 24, "the game's libc++ std::string is 24 bytes");

namespace {

enum { SLOT_D1 = 0, SLOT_D0, SLOT_MSGPROC, SLOT_CELL_TOUCHED, SLOT_TOUCH_BEGAN, SLOT_SEND, SLOT_N };

const struct {
    uintptr_t slot_rva;
    uintptr_t expect_rva;
} k_slot[SLOT_N] = {
    {0x1D796E8, 0x173EEC},  /* NaDiaryProfileEditView D1 */
    {0x1D796F0, 0x173F10},  /* NaDiaryProfileEditView D0 */
    {0x1D79C20, 0x17770C},  /* SbMsgObject (+0x170) MsgProc thunk */
    {0x1D79C80, 0x6C58},    /* table delegate (+0x198) tableCellTouched: shared ret */
    {0x1D79CE8, 0x8154},    /* table delegate ccTouchBeganDelegate: shared "return true" */
    {0x2028068, 0x189FB7C}, /* SbMsgDaemon::Send */
};

enum { FN_ALBUM = 0, FN_UPLOAD, FN_SAVE, FN_SET_IMAGE, FN_MSGBOX, FN_N };

const uintptr_t k_fn_rva[FN_N] = {
    0x1778F8, /* NaDiaryProfileEditView::RunPlatformAlbum() (does not use this) */
    0xBE1174, /* NaDispatcherAvatar::ReqObsProfileUploadURL(const char *) */
    0xBE1680, /* NaDispatcherAvatar::ReqAvatarProfileUpload(const string &, const string &, const string &) */
    0xA32528, /* NaDiaryProfileEditViewNameCell::SetProfileImage() */
    0xA83D50, /* NaMessageBox(id, style, node, ...) */
};

const uintptr_t k_dispatcher_rva = 0x2202C78; /* SbSingleton<NaDispatcherAvatar>::ms_pInstance */
const uintptr_t k_name_cell_vptr_rva = 0x1ECD6A0;

/* iOS field offsets. */
const size_t VIEW_MSGOBJ = 0x170, VIEW_DELEGATE = 0x198;
const size_t CELL_UI = 0x148, CELL_DATA = 0x270, CELL_PROFILE = 0x280, CELL_OBS = 0x298, CELL_BG = 0x2B0;
const size_t DATA_PROFILE = 0x78, DATA_OBS = 0xA8;
const size_t MSG_ID = 0x08, MSG_TARGET = 0x0C, MSG_PAYLOAD = 0x38;
const int TAG_AVATAR = 67, TAG_HEAD = 10;
const char k_default_bg[] = "profilebg/12.jpg"; /* Cherry's DefaultProfileBg */

void (*g_stock_d1)(void *);
void (*g_stock_d0)(void *);
intptr_t (*g_stock_msgproc)(void *, void *);
void (*g_stock_cell_touched)(void *, void *, void *);
bool (*g_stock_touch_began)(void *, void *, void *);
int (*g_stock_send)(void *, void *, bool);
void (*g_album)(void *);
void (*g_upload)(void *, const char *);
void (*g_save)(void *, const std::string &, const std::string &, const std::string &);
void (*g_set_image)(void *);
void *(*g_msgbox)(int, int, void *, int, unsigned, int, int, int);
void **g_dispatcher;
void *g_name_cell_vptr;
int g_installed;

rb_qhp g_s;
std::string *g_path;

void qhp_log(const char *what) {
    os_log(OS_LOG_DEFAULT, "raspberry-ios qol profile-head-photo %{public}s", what);
}

uint8_t *at(void *p, size_t off) { return static_cast<uint8_t *>(p) + off; }

template <typename T> T field(void *p, size_t off) {
    T v;
    memcpy(&v, at(p, off), sizeof v);
    return v;
}

void fail_box() {
    rb_qhp_fail(&g_s);
    qhp_log("failed");
    g_msgbox(0x273E, 1, nullptr, 0, 0xFFFFFFFFu, 0, 0, 0); /* the Settings profile popup's failure box */
}

/* Head hit test through the cell's CUIParsePlistObject vtable: +0x18 GetObjectByTag, +0x10 isTouchInside. */
int head_inside(void *cell, void *touch) {
    void *ui = at(cell, CELL_UI);
    void **vt = *static_cast<void ***>(ui);
    auto by_tag = reinterpret_cast<void *(*)(void *, int)>(vt[3]);
    auto inside = reinterpret_cast<bool (*)(void *, void *, void *)>(vt[2]);
    void *node = by_tag(ui, TAG_AVATAR);
    if (node == nullptr) {
        node = by_tag(ui, TAG_HEAD);
    }
    return node != nullptr && inside(ui, touch, node);
}

void hook_d1(void *self) {
    rb_qhp_on_view_gone(&g_s, self);
    g_stock_d1(self);
}

void hook_d0(void *self) {
    rb_qhp_on_view_gone(&g_s, self);
    g_stock_d0(self);
}

bool hook_touch_began(void *dlg, void *touch, void *event) {
    g_s.touch = touch;
    return g_stock_touch_began(dlg, touch, event);
}

void hook_cell_touched(void *dlg, void *table, void *cell) {
    g_stock_cell_touched(dlg, table, cell);
    bool name = cell != nullptr && *static_cast<void **>(cell) == g_name_cell_vptr;
    void *data = name ? field<void *>(cell, CELL_DATA) : nullptr;
    if (rb_qhp_on_cell_touched(&g_s, at(dlg, 0) - VIEW_DELEGATE, cell, name, data, head_inside)) {
        qhp_log("album");
        g_album(g_s.view);
    }
}

intptr_t hook_msgproc(void *sub, void *msg) {
    void *view = at(sub, 0) - VIEW_MSGOBJ;
    if (msg != nullptr && rb_qhp_on_view_msg(&g_s, view, field<uint32_t>(msg, MSG_ID)) == RB_QHP_UPLOAD) {
        void *disp = *g_dispatcher;
        if (disp == nullptr) {
            fail_box();
        } else {
            qhp_log("upload");
            g_upload(disp, reinterpret_cast<const std::string *>(at(msg, MSG_PAYLOAD))->c_str());
        }
        return 0;
    }
    return g_stock_msgproc(sub, msg);
}

int hook_send(void *daemon, void *msg, bool del) {
    if (msg != nullptr) {
        switch (rb_qhp_on_send(&g_s, field<uint32_t>(msg, MSG_ID), field<uint32_t>(msg, MSG_TARGET))) {
        case RB_QHP_SAVE: {
            void *disp = *g_dispatcher;
            if (disp == nullptr) {
                fail_box();
                break;
            }
            *g_path = *reinterpret_cast<const std::string *>(at(msg, MSG_PAYLOAD));
            std::string bg(k_default_bg);
            if (g_s.cell != nullptr) {
                const std::string &cur = *reinterpret_cast<const std::string *>(at(g_s.cell, CELL_BG));
                if (rb_qhp_bg_ok(cur.data(), cur.size())) {
                    bg = cur;
                }
            }
            qhp_log("save");
            g_save(disp, *g_path, *g_path, bg);
            break;
        }
        case RB_QHP_REFRESH:
            if (g_s.cell != nullptr && rb_qhp_can_refresh(&g_s, field<void *>(g_s.cell, CELL_DATA))) {
                void *data = g_s.data;
                *reinterpret_cast<std::string *>(at(data, DATA_PROFILE)) = *g_path;
                *reinterpret_cast<std::string *>(at(data, DATA_OBS)) = *g_path;
                *reinterpret_cast<std::string *>(at(g_s.cell, CELL_PROFILE)) = *g_path;
                *reinterpret_cast<std::string *>(at(g_s.cell, CELL_OBS)) = *g_path;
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

void *const k_hook[SLOT_N] = {
    reinterpret_cast<void *>(hook_d1),
    reinterpret_cast<void *>(hook_d0),
    reinterpret_cast<void *>(hook_msgproc),
    reinterpret_cast<void *>(hook_cell_touched),
    reinterpret_cast<void *>(hook_touch_began),
    reinterpret_cast<void *>(hook_send),
};

bool inside(uint64_t lo, uint64_t size, uint64_t rva, uint64_t n) {
    return rva >= lo && n <= size && rva - lo <= size - n;
}

} // namespace

extern "C" int rb_ios_qol_headphoto_install(const rb_ios_qol_image *img) {
    void **slot[SLOT_N];
    void *orig[SLOT_N];
    void *fn[FN_N];
    if (img == nullptr || img->base == 0) {
        return -1;
    }
    if (__atomic_load_n(&g_installed, __ATOMIC_ACQUIRE)) {
        return 0;
    }
    for (int i = 0; i < FN_N; i++) {
        if (!inside(img->text_rva, img->text_size, k_fn_rva[i], 4)) {
            return -1;
        }
        fn[i] = reinterpret_cast<void *>(img->base + k_fn_rva[i]);
    }
    if (!inside(img->data_rva, img->data_size, k_dispatcher_rva, sizeof(void *)) ||
        !inside(img->data_rva, img->data_size, k_name_cell_vptr_rva, sizeof(void *))) {
        return -1;
    }
    for (int i = 0; i < SLOT_N; i++) {
        if (!inside(img->data_rva, img->data_size, k_slot[i].slot_rva, sizeof(void *)) ||
            (k_slot[i].slot_rva % sizeof(void *)) != 0 ||
            !inside(img->text_rva, img->text_size, k_slot[i].expect_rva, 4)) {
            return -1;
        }
        slot[i] = reinterpret_cast<void **>(img->base + k_slot[i].slot_rva);
        orig[i] = reinterpret_cast<void *>(img->base + k_slot[i].expect_rva);
        if (__atomic_load_n(slot[i], __ATOMIC_ACQUIRE) != orig[i]) {
            return -1;
        }
    }

    g_stock_d1 = reinterpret_cast<void (*)(void *)>(orig[SLOT_D1]);
    g_stock_d0 = reinterpret_cast<void (*)(void *)>(orig[SLOT_D0]);
    g_stock_msgproc = reinterpret_cast<intptr_t (*)(void *, void *)>(orig[SLOT_MSGPROC]);
    g_stock_cell_touched = reinterpret_cast<void (*)(void *, void *, void *)>(orig[SLOT_CELL_TOUCHED]);
    g_stock_touch_began = reinterpret_cast<bool (*)(void *, void *, void *)>(orig[SLOT_TOUCH_BEGAN]);
    g_stock_send = reinterpret_cast<int (*)(void *, void *, bool)>(orig[SLOT_SEND]);
    g_album = reinterpret_cast<void (*)(void *)>(fn[FN_ALBUM]);
    g_upload = reinterpret_cast<void (*)(void *, const char *)>(fn[FN_UPLOAD]);
    g_save = reinterpret_cast<void (*)(void *, const std::string &, const std::string &, const std::string &)>(
        fn[FN_SAVE]);
    g_set_image = reinterpret_cast<void (*)(void *)>(fn[FN_SET_IMAGE]);
    g_msgbox = reinterpret_cast<void *(*)(int, int, void *, int, unsigned, int, int, int)>(fn[FN_MSGBOX]);
    g_dispatcher = reinterpret_cast<void **>(img->base + k_dispatcher_rva);
    g_name_cell_vptr = reinterpret_cast<void *>(img->base + k_name_cell_vptr_rva);
    g_path = new std::string(); /* never freed: no exit-time destructor */

    for (int i = 0; i < SLOT_N; i++) {
        __atomic_store_n(slot[i], k_hook[i], __ATOMIC_RELEASE);
    }
    __atomic_store_n(&g_installed, 1, __ATOMIC_RELEASE);
    return 0;
}
