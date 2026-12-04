#include "dress_z.c"

#include <stdio.h>

static int g_fails;

static void eq(unsigned got, unsigned want, const char *msg) {
    if (got != want) {
        fprintf(stderr, "fail: %s: got %u want %u\n", msg, got, want);
        g_fails++;
    }
}

int main(void) {
    /* CUON005KI (225107218), the reported dress: bodice front 171 -> above the animal chest (178). */
    eq(rb_dress_z(171, 1, 225107218u, 2, 0), 186, "outfit bodice front");
    eq(rb_dress_z(207, 1, 225107218u, 2, 1), 214, "outfit bodice back");
    eq(rb_dress_z(121, 1, 225107218u, 7, 0), 135, "outfit right sleeve");
    eq(rb_dress_z(245, 1, 225107218u, 9, 0), 245, "front left hand unchanged");
    /* Same dress on a human: unchanged. */
    eq(rb_dress_z(171, 0, 225107218u, 2, 0), 171, "human avatar");
    /* Animal outfit (235100097) on an animal: already animal values. */
    eq(rb_dress_z(186, 1, 235100097u, 2, 0), 186, "animal outfit");
    /* Male and female human clothes move too; tops, bottoms, shoes, accessories. */
    eq(rb_dress_z(170, 1, 205000001u, 2, 0), 185, "male top");
    eq(rb_dress_z(128, 1, 215200001u, 10, 0), 143, "female bottom leg");
    eq(rb_dress_z(159, 1, 225300185u, 13, 0), 174, "shoe");
    /* Head parts: below the head node move with the head, above it by 2. */
    eq(rb_dress_z(178, 1, 225500001u, 4, 0), 189, "accessory under head");
    eq(rb_dress_z(214, 1, 225100001u, 4, 0), 216, "collar above head");
    eq(rb_dress_z(254, 1, 225100001u, 4, 1), 255, "clamped");
    /* Not clothing: hair (44), human face (38..43), interior, unknown nodes. */
    eq(rb_dress_z(209, 1, 224400001u, 4, 0), 209, "hair");
    eq(rb_dress_z(183, 1, 223800001u, 4, 0), 183, "human head skin");
    eq(rb_dress_z(100, 1, 110300001u, 2, 0), 100, "interior id");
    eq(rb_dress_z(255, 1, 225500001u, 17, 0), 255, "special node");
    eq(rb_dress_z(50, 1, 225100001u, 0, 0), 50, "node 0");
    eq(rb_dress_back("1_0.png", 7), 1, "back name");
    eq(rb_dress_back("0_1.png", 7), 0, "front name");
    eq(rb_dress_back("item/dress/225107218/1_2.png", 28), 1, "back path");
    eq(rb_dress_back("item/dress/1_x/0_2.png", 22), 0, "front path, back-like folder");
    eq(rb_dress_back("1", 1), 0, "short");
    eq(rb_dress_back(NULL, 0), 0, "null");
    if (g_fails) {
        return 1;
    }
    puts("dress_z ok");
    return 0;
}
