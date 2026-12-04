#ifndef RASPBERRY_DRESS_Z_H
#define RASPBERRY_DRESS_Z_H

/*
 * Optional QoL patch "animal-outfit-layers": human clothes on an animal avatar.
 *
 * Every item part carries a global draw order (z) made for one body: the
 * body-node z tables (libgame 0x3006038: human front/back, animal front/back)
 * put the animal body 5..15 above the human one, so a human outfit's bodice
 * (z 170) ends up under the animal chest (z 178). Animal clothes (23xx ids)
 * are drawn with the animal values. rb_dress_z moves a human clothing part by
 * the same per-node offset the original animal clothes use. Platform-neutral.
 */

#include <stddef.h>
#include <stdint.h>

/* Draw order for one part of item_id. animal: the avatar is the animal body.
 * bone: the part's body node (1..13). back: the part belongs to the back view
 * (file "1_*.png"). Anything that is not human clothing on an animal keeps z. */
uint8_t rb_dress_z(uint8_t z, int animal, uint32_t item_id, uint8_t bone, int back);

/* 1 when the file name (or path) of a part is a back-view file: its last component starts with "1_". */
int rb_dress_back(const char *path, size_t n);

#endif
