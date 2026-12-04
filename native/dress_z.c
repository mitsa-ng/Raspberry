#include "dress_z.h"

/*
 * Offsets per body node, measured from the shipped items: for each clothing
 * category (50..56) the most common z of the human (2[0-2]xx) and the animal
 * (23xx) items on the same node and view. They match the body-node table
 * difference (animal - human) except on the head, where clothes sit above the
 * head and the animal items move only by 2.
 */
static const uint8_t k_front[14] = {0, 15, 15, 15, 2, 34, 14, 14, 2, 0, 15, 15, 15, 15};
static const uint8_t k_back[14] = {0, 7, 7, 7, 5, 7, 5, 5, 7, 7, 7, 7, 7, 7};

/* Human head node z (front view); a head part below it (earrings, masks) moves with the head (+11). */
#define HUMAN_HEAD_Z 183
#define HEAD_SHIFT 11

static int human_clothing(uint32_t id) {
    uint32_t attr = id / 100000000u, type = id / 10000000u % 10u, cat = id / 100000u % 100u;
    return attr == 2 && type <= 2 && cat >= 50 && cat <= 56;
}

uint8_t rb_dress_z(uint8_t z, int animal, uint32_t item_id, uint8_t bone, int back) {
    unsigned d, out;
    if (!animal || !human_clothing(item_id) || bone == 0 || bone >= 14) {
        return z;
    }
    d = back ? k_back[bone] : k_front[bone];
    if (!back && bone == 4 && z <= HUMAN_HEAD_Z) {
        d = HEAD_SHIFT;
    }
    out = (unsigned)z + d;
    return (uint8_t)(out > 255 ? 255 : out);
}

int rb_dress_back(const char *path, size_t n) {
    size_t i = n;
    if (!path) {
        return 0;
    }
    while (i > 0 && path[i - 1] != '/') {
        i--;
    }
    return n - i >= 2 && path[i] == '1' && path[i + 1] == '_';
}
