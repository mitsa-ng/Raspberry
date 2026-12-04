/*
 * iOS glue for the optional "animal-outfit-layers" QoL patch (native/dress_z.h).
 * The packaged executable has AvItem::AttatchSprite's call to AvSprite::AddChild (RVA 0x1740e18) turned into a call
 * to a thunk in the zero __TEXT gap (RVA 0x4800). The thunk loads the __DATA tail slot (RVA 0x29cbf00, past
 * __common): empty -> stock AddChild (RVA 0x171e884); set -> hook_addchild with the avatar ([sp+0x10]), the
 * SbDressItem ([sp+0x8]), the part copy (sp+0x60) and the part's path (libc++ std::string at x29-0x70).
 */

#include "RBQoLDressZ.h"

#include "dress_z.h"

#include <stdatomic.h>
#include <stdint.h>
#include <string.h>

#define RVA_ADDCHILD 0x171e884u
#define RVA_CALL 0x1740e18u
#define RVA_THUNK 0x4800u
#define RVA_SLOT 0x29cbf00u

/* Field offsets in the UUID-locked executable: SbActor body type (2 = animal, see IsHuman at RVA 0x18d5124),
 * SbItem id (read by AvItem::PutOn), sNodeParts body node. */
#define AV_BODY 0x1c8
#define ITEM_ID 0x20
#define PART_BONE 0x8

typedef void (*addchild_fn)(void *node, void *sprite, uint8_t z, int32_t tag);

static addchild_fn g_stock;
static atomic_int g_installed;

/* libc++ std::string (arm64): the last byte's top bit marks the long form {data, size, cap}. */
static int path_back(const uint8_t *s) {
    const char *data;
    size_t n;
    if (s == NULL) {
        return 0;
    }
    if (s[23] & 0x80) {
        memcpy(&data, s, sizeof data);
        memcpy(&n, s + 8, sizeof n);
    } else {
        data = (const char *)s;
        n = s[23];
    }
    return rb_dress_back(data, n);
}

static void hook_addchild(void *node, void *sprite, uint32_t z, int32_t tag, const uint8_t *avatar,
                          const uint8_t *item, const uint8_t *part, const uint8_t *path) {
    uint8_t out = (uint8_t)z;
    if (avatar != NULL && item != NULL && part != NULL) {
        uint32_t id;
        memcpy(&id, item + ITEM_ID, sizeof id);
        out = rb_dress_z(out, avatar[AV_BODY] == 2, id, part[PART_BONE], path_back(path));
    }
    g_stock(node, sprite, out, tag);
}

static const uint32_t k_thunk[9] = {
    0xf0014e30u, /* adrp x16, slot page */
    0xf9478210u, /* ldr  x16, [x16, #0xf00] */
    0xb5000050u, /* cbnz x16, +8 */
    0x145c681eu, /* b    AddChild */
    0xf9400be4u, /* ldr  x4, [sp, #0x10] */
    0xf94007e5u, /* ldr  x5, [sp, #0x8] */
    0x910183e6u, /* add  x6, sp, #0x60 */
    0xd101c3a7u, /* sub  x7, x29, #0x70 */
    0xd61f0200u, /* br   x16 */
};
#define CALL_WORD 0x97a30e7au /* bl thunk */

static int inside(uint64_t lo, uint64_t size, uint64_t rva, uint64_t n) {
    return rva >= lo && n <= size && rva - lo <= size - n;
}

int rb_ios_qol_dressz_install(const rb_ios_qol_image *img) {
    void **slot;
    uint32_t call;
    if (img == NULL || img->base == 0) {
        return -1;
    }
    if (atomic_load(&g_installed)) {
        return 0;
    }
    if (!inside(img->text_rva, img->text_size, RVA_THUNK, sizeof k_thunk) ||
        !inside(img->text_rva, img->text_size, RVA_CALL, 4) ||
        !inside(img->data_rva, img->data_size, RVA_SLOT, sizeof(void *))) {
        return -1;
    }
    memcpy(&call, (const void *)(img->base + RVA_CALL), sizeof call);
    if (call != CALL_WORD || memcmp((const void *)(img->base + RVA_THUNK), k_thunk, sizeof k_thunk) != 0) {
        return -1;
    }
    slot = (void **)(img->base + RVA_SLOT);
    if (__atomic_load_n(slot, __ATOMIC_ACQUIRE) != NULL) {
        return -1;
    }
    g_stock = (addchild_fn)(img->base + RVA_ADDCHILD);
    __atomic_store_n(slot, (void *)hook_addchild, __ATOMIC_RELEASE);
    atomic_store(&g_installed, 1);
    return 0;
}
