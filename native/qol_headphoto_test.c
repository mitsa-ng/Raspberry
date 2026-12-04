#include "qol_headphoto.c"

#include <stdio.h>

static int g_fails;

static void eq(int got, int want, const char *msg) {
    if (got != want) {
        fprintf(stderr, "fail: %s: got %d want %d\n", msg, got, want);
        g_fails++;
    }
}

static int g_inside;
static int f_inside(void *cell, void *touch) {
    (void)cell;
    (void)touch;
    return g_inside;
}

static int V, C, D, D2, T; /* fake objects: only their addresses matter */

static rb_qhp armed(void) {
    rb_qhp s = {0};
    s.touch = &T;
    g_inside = 1;
    eq(rb_qhp_on_cell_touched(&s, &V, &C, 1, &D, f_inside), 1, "arm");
    return s;
}

int main(void) {
    rb_qhp s = {0};

    /* Arms only for the Name cell, with a touch, inside the head, when idle. */
    s.touch = &T;
    g_inside = 1;
    eq(rb_qhp_on_cell_touched(&s, &V, &C, 0, &D, f_inside), 0, "other cell");
    eq(s.touch == NULL, 1, "touch cleared");
    eq(rb_qhp_on_cell_touched(&s, &V, &C, 1, &D, f_inside), 0, "no touch");
    s.touch = &T;
    g_inside = 0;
    eq(rb_qhp_on_cell_touched(&s, &V, &C, 1, &D, f_inside), 0, "outside head");
    s = armed();
    eq(s.state, RB_QHP_ARMED, "armed state");
    s.touch = &T;
    eq(rb_qhp_on_cell_touched(&s, &V, &C, 1, &D, f_inside), 0, "no double tap");

    /* 0x2948 is taken only when armed by this view; otherwise the grid gets it. */
    s = (rb_qhp){0};
    eq(rb_qhp_on_view_msg(&s, &V, RB_QHP_MSG_PICKED), RB_QHP_PASS, "idle pick goes to grid");
    s = armed();
    eq(rb_qhp_on_view_msg(&s, &C, RB_QHP_MSG_PICKED), RB_QHP_PASS, "other view");
    eq(rb_qhp_on_view_msg(&s, &V, 0x1234u), RB_QHP_PASS, "unrelated msg");
    eq(s.state, RB_QHP_ARMED, "still armed");
    eq(rb_qhp_on_view_msg(&s, &V, RB_QHP_MSG_PICKED), RB_QHP_UPLOAD, "head pick");
    eq(s.state, RB_QHP_UPLOADING, "uploading");
    eq(rb_qhp_on_view_msg(&s, &V, RB_QHP_MSG_PICKED), RB_QHP_PASS, "second pick goes to grid");

    /* Cancel, the "+" tile and the popup answer disarm. */
    {
        const uint32_t ids[] = {RB_QHP_MSG_CANCEL, RB_QHP_MSG_ADD_TILE, RB_QHP_MSG_POPUP};
        int i;
        for (i = 0; i < 3; i++) {
            s = armed();
            eq(rb_qhp_on_view_msg(&s, &V, ids[i]), RB_QHP_PASS, "disarm passes on");
            eq(s.state, RB_QHP_IDLE, "disarmed");
        }
    }

    /* Send filter: wrong target or state passes through untouched. */
    s = (rb_qhp){0};
    eq(rb_qhp_on_send(&s, RB_QHP_MSG_UPLOADED, RB_QHP_REPLY_TARGET), RB_QHP_PASS, "idle send");
    s = armed();
    eq(rb_qhp_on_send(&s, RB_QHP_MSG_UPLOADED, RB_QHP_REPLY_TARGET), RB_QHP_PASS, "armed send");
    rb_qhp_on_view_msg(&s, &V, RB_QHP_MSG_PICKED);
    eq(rb_qhp_on_send(&s, RB_QHP_MSG_UPLOADED, 0x000e0014u), RB_QHP_PASS, "wrong target");
    eq(rb_qhp_on_send(&s, RB_QHP_MSG_SAVED, RB_QHP_REPLY_TARGET), RB_QHP_PASS, "saved before upload");
    eq(rb_qhp_on_send(&s, RB_QHP_MSG_UPLOADED, RB_QHP_REPLY_TARGET), RB_QHP_SAVE, "uploaded");
    eq(s.state, RB_QHP_SAVING, "saving");
    eq(rb_qhp_on_send(&s, RB_QHP_MSG_SAVED, RB_QHP_REPLY_TARGET), RB_QHP_REFRESH, "saved");
    eq(s.state, RB_QHP_IDLE, "idle after save");
    eq(rb_qhp_can_refresh(&s, &D), 1, "refresh live view");

    /* Errors show the box and go idle. */
    s = armed();
    rb_qhp_on_view_msg(&s, &V, RB_QHP_MSG_PICKED);
    eq(rb_qhp_on_send(&s, RB_QHP_MSG_UPLOAD_ERR, RB_QHP_REPLY_TARGET), RB_QHP_FAIL, "upload error");
    eq(s.state, RB_QHP_IDLE, "idle after upload error");
    s = armed();
    rb_qhp_on_view_msg(&s, &V, RB_QHP_MSG_PICKED);
    rb_qhp_on_send(&s, RB_QHP_MSG_UPLOADED, RB_QHP_REPLY_TARGET);
    eq(rb_qhp_on_send(&s, RB_QHP_MSG_SAVE_ERR, RB_QHP_REPLY_TARGET), RB_QHP_FAIL, "save error");

    /* No refresh after the view is gone or the cell's data changed. */
    s = armed();
    rb_qhp_on_view_msg(&s, &V, RB_QHP_MSG_PICKED);
    rb_qhp_on_view_gone(&s, &C);
    eq(s.view == &V, 1, "other view's D0 ignored");
    rb_qhp_on_view_gone(&s, &V);
    eq(s.state, RB_QHP_UPLOADING, "upload continues after D0");
    rb_qhp_on_send(&s, RB_QHP_MSG_UPLOADED, RB_QHP_REPLY_TARGET);
    eq(rb_qhp_on_send(&s, RB_QHP_MSG_SAVED, RB_QHP_REPLY_TARGET), RB_QHP_REFRESH, "saved after D0");
    eq(rb_qhp_can_refresh(&s, NULL), 0, "no refresh after D0");
    s = armed();
    eq(rb_qhp_can_refresh(&s, &D2), 0, "no refresh when data changed");
    rb_qhp_on_view_gone(&s, &V);
    eq(s.state, RB_QHP_IDLE, "D0 while armed disarms");

    /* bgUrl check (else the glue falls back to profilebg/12.jpg). */
    eq(rb_qhp_bg_ok("profilebg/12.jpg", 16), 1, "bg ok");
    eq(rb_qhp_bg_ok("profilebg/1234.jpg", 18), 1, "bg 4 digits");
    eq(rb_qhp_bg_ok("profilebg/12345.jpg", 19), 0, "bg 5 digits");
    eq(rb_qhp_bg_ok("profilebg/.jpg", 14), 0, "bg no digits");
    eq(rb_qhp_bg_ok("profilebg/1a.jpg", 16), 0, "bg letter");
    eq(rb_qhp_bg_ok("profilebg/12.png", 16), 0, "bg png");
    eq(rb_qhp_bg_ok("/profilebg/12.jpg", 17), 0, "bg slash");
    eq(rb_qhp_bg_ok("", 0), 0, "bg empty");
    eq(rb_qhp_bg_ok(NULL, 0), 0, "bg null");

    if (g_fails) {
        return 1;
    }
    printf("qol_headphoto: ok\n");
    return 0;
}
