#ifndef RB_QOL_DRESSZ_H
#define RB_QOL_DRESSZ_H

#include "RBQoLShopScrollBar.h"

/* Optional QoL "animal-outfit-layers": fills the slot of the packaged AddChild thunk (RBQoLDressZ.c) after
 * checking the patched call and thunk words. Returns 0 when installed; an unpatched executable stays stock. */
int rb_ios_qol_dressz_install(const rb_ios_qol_image *img);

#endif
