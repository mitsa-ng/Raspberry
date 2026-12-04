#ifndef RASPBERRY_QOL_HEADPHOTO_H
#define RASPBERRY_QOL_HEADPHOTO_H

/*
 * Optional QoL patch "profile-head-photo": in the diary's Edit Profile page,
 * tapping the head opens the photo album, and the picked photo becomes the
 * profile picture. Platform-neutral state machine; the glue does the game calls.
 *
 * IDLE --tap on the head--> ARMED (album open) --0x2948 picked--> UPLOADING
 * --0x2cbb uploaded--> SAVING --0x2b21 saved--> IDLE (refresh the head).
 * Cancel, the photo-grid flow or an error returns to IDLE. Game thread only.
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { RB_QHP_IDLE = 0, RB_QHP_ARMED, RB_QHP_UPLOADING, RB_QHP_SAVING };

/* Messages to the Edit Profile view (objid 0x000e0014). */
#define RB_QHP_MSG_PICKED 0x2948u   /* album photo picked, path at msg+0x38 */
#define RB_QHP_MSG_CANCEL 0x2817u   /* picker cancelled */
#define RB_QHP_MSG_ADD_TILE 0x296du /* the photo grid's "+" tile */
#define RB_QHP_MSG_POPUP 0x29acu    /* Camera/Album popup answer */
/* Profile-picture replies, sent to (10, 0x2e) where nothing is registered on this page. */
#define RB_QHP_REPLY_TARGET 0x002e000au
#define RB_QHP_MSG_UPLOADED 0x2cbbu /* payload "/lineplay/pr/<oid>" */
#define RB_QHP_MSG_UPLOAD_ERR 0x2cbcu
#define RB_QHP_MSG_SAVED 0x2b21u
#define RB_QHP_MSG_SAVE_ERR 0x2b22u

typedef struct rb_qhp {
    int state;
    void *view; /* Edit Profile view that armed; NULL once destroyed */
    void *cell; /* its Name cell */
    void *data; /* the cell's data pointer when armed */
    void *touch; /* last CCTouch from ccTouchBeganDelegate */
} rb_qhp;

/* Return values of rb_qhp_on_view_msg / rb_qhp_on_send. */
enum { RB_QHP_PASS = 0, RB_QHP_UPLOAD, RB_QHP_SAVE, RB_QHP_REFRESH, RB_QHP_FAIL };

/* tableCellTouched on the view's main table. inside(cell, touch) is the
 * head hit test. Returns 1 when armed: the glue then opens the album. */
int rb_qhp_on_cell_touched(rb_qhp *s, void *view, void *cell, int is_name_cell, void *data,
                           int (*inside)(void *cell, void *touch));

/* A message for the view. RB_QHP_UPLOAD: the glue uploads the picked file and
 * does not pass the message on (the photo grid never sees it). */
int rb_qhp_on_view_msg(rb_qhp *s, void *view, uint32_t id);

/* A message going through SbMsgDaemon::Send. RB_QHP_SAVE: save the uploaded
 * path; RB_QHP_REFRESH: saved, refresh the head if rb_qhp_can_refresh;
 * RB_QHP_FAIL: show the failure box. The glue always passes the message on. */
int rb_qhp_on_send(rb_qhp *s, uint32_t id, uint32_t target);

/* The glue could not start a step: back to IDLE. */
void rb_qhp_fail(rb_qhp *s);

/* The view is being destroyed. */
void rb_qhp_on_view_gone(rb_qhp *s, void *view);

/* 1 when the arming view is alive and its Name cell still holds the same data. */
int rb_qhp_can_refresh(const rb_qhp *s, void *cell_data);

/* 1 when bg is a bgUrl the server accepts: profilebg/<1-4 digits>.jpg. */
int rb_qhp_bg_ok(const char *bg, size_t n);

#ifdef __cplusplus
}
#endif

#endif
