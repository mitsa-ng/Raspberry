#ifndef RB_QOL_HEADPHOTO_H
#define RB_QOL_HEADPHOTO_H

#include "RBQoLShopScrollBar.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Optional QoL "profile-head-photo": tap the head in the diary's Edit Profile page to pick the profile picture
 * from the album (native/qol_headphoto.h). Hooks six vtable slots of the UUID-locked LINEPlay_Store after checking
 * each holds its stock value. Returns 0 when installed; on failure nothing was written. */
int rb_ios_qol_headphoto_install(const rb_ios_qol_image *img);

#ifdef __cplusplus
}
#endif

#endif
