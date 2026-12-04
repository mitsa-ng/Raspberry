#include "qol_headphoto.h"

#include <string.h>

int rb_qhp_on_cell_touched(rb_qhp *s, void *view, void *cell, int is_name_cell, void *data,
                           int (*inside)(void *cell, void *touch)) {
    void *touch = s->touch;
    s->touch = NULL;
    if (s->state != RB_QHP_IDLE || !is_name_cell || touch == NULL || !inside(cell, touch)) {
        return 0;
    }
    s->view = view;
    s->cell = cell;
    s->data = data;
    s->state = RB_QHP_ARMED;
    return 1;
}

int rb_qhp_on_view_msg(rb_qhp *s, void *view, uint32_t id) {
    if (s->state != RB_QHP_ARMED || view != s->view) {
        return RB_QHP_PASS;
    }
    switch (id) {
    case RB_QHP_MSG_PICKED:
        s->state = RB_QHP_UPLOADING;
        return RB_QHP_UPLOAD;
    case RB_QHP_MSG_CANCEL:
    case RB_QHP_MSG_ADD_TILE:
    case RB_QHP_MSG_POPUP:
        /* The album never answered (cancel, or permission denied without a
         * callback) and the player went on: the photo grid owns the picker. */
        s->state = RB_QHP_IDLE;
        break;
    }
    return RB_QHP_PASS;
}

int rb_qhp_on_send(rb_qhp *s, uint32_t id, uint32_t target) {
    if (target != RB_QHP_REPLY_TARGET || (s->state != RB_QHP_UPLOADING && s->state != RB_QHP_SAVING)) {
        return RB_QHP_PASS;
    }
    if (id == RB_QHP_MSG_UPLOADED && s->state == RB_QHP_UPLOADING) {
        s->state = RB_QHP_SAVING;
        return RB_QHP_SAVE;
    }
    if (id == RB_QHP_MSG_SAVED && s->state == RB_QHP_SAVING) {
        s->state = RB_QHP_IDLE;
        return RB_QHP_REFRESH;
    }
    if (id == RB_QHP_MSG_UPLOAD_ERR || id == RB_QHP_MSG_SAVE_ERR) {
        s->state = RB_QHP_IDLE;
        return RB_QHP_FAIL;
    }
    return RB_QHP_PASS;
}

void rb_qhp_fail(rb_qhp *s) {
    s->state = RB_QHP_IDLE;
}

void rb_qhp_on_view_gone(rb_qhp *s, void *view) {
    if (view == NULL || view != s->view) {
        return;
    }
    s->view = NULL;
    s->cell = NULL;
    s->data = NULL;
    if (s->state == RB_QHP_ARMED) {
        s->state = RB_QHP_IDLE;
    }
}

int rb_qhp_can_refresh(const rb_qhp *s, void *cell_data) {
    return s->view != NULL && s->cell != NULL && cell_data == s->data;
}

int rb_qhp_bg_ok(const char *bg, size_t n) {
    static const char pre[] = "profilebg/";
    const size_t np = sizeof pre - 1;
    size_t i;
    if (bg == NULL || n < np + 1 + 4 || n > np + 4 + 4 || memcmp(bg, pre, np) != 0 ||
        memcmp(bg + n - 4, ".jpg", 4) != 0) {
        return 0;
    }
    for (i = np; i < n - 4; i++) {
        if (bg[i] < '0' || bg[i] > '9') {
            return 0;
        }
    }
    return 1;
}
