#include "map_recovery.c"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <direct.h>
#define rb_mkdir(p) _mkdir(p)
#else
#include <sys/stat.h>
#include <unistd.h>
#define rb_mkdir(p) mkdir((p), 0700)
#endif

static void write_text(const char *path, const char *body) {
    FILE *f = fopen(path, "wb");
    assert(f != NULL);
    assert(fwrite(body, 1u, strlen(body), f) == strlen(body));
    assert(fclose(f) == 0);
}

static void read_text(const char *path, char *buf, size_t cap) {
    FILE *f = fopen(path, "rb");
    size_t n;
    assert(f != NULL);
    n = fread(buf, 1u, cap - 1u, f);
    assert(fclose(f) == 0);
    buf[n] = '\0';
}

static int file_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}

static void test_normalize_stem(void) {
    char out[128];

    assert(rb_map_normalize_stem("2212231000", out, sizeof out) == 1);
    assert(strcmp(out, "2212231000") == 0);

    assert(rb_map_normalize_stem("2212231000.mworldpack", out, sizeof out) == 1);
    assert(strcmp(out, "2212231000") == 0);

    assert(rb_map_normalize_stem("winter_map-01.mworldpack", out, sizeof out) == 1);
    assert(strcmp(out, "winter_map-01") == 0);

    assert(rb_map_normalize_stem("", out, sizeof out) == 0);
    assert(rb_map_normalize_stem(".mworldpack", out, sizeof out) == 0);
    assert(rb_map_normalize_stem("../2212231000", out, sizeof out) == 0);
    assert(rb_map_normalize_stem("world/2212231000", out, sizeof out) == 0);
    assert(rb_map_normalize_stem("2212231000.txt", out, sizeof out) == 0);
    assert(rb_map_normalize_stem("a\\b", out, sizeof out) == 0);
}

static void test_writable_from_world_base(void) {
    char out[256];

    assert(rb_map_writable_from_world_base("/data/user/0/jp.naver.lineplay.android/files/world/", out, sizeof out) == 1);
    assert(strcmp(out, "/data/user/0/jp.naver.lineplay.android/files") == 0);

    assert(rb_map_writable_from_world_base("/var/mobile/Library/Caches/world", out, sizeof out) == 1);
    assert(strcmp(out, "/var/mobile/Library/Caches") == 0);

    assert(rb_map_writable_from_world_base("/data/user/0/jp.naver.lineplay.android/files/garden/", out, sizeof out) == 0);
    assert(rb_map_writable_from_world_base("/data/user/0/jp.naver.lineplay.android/files/circle/", out, sizeof out) == 0);
    assert(rb_map_writable_from_world_base("/world/", out, sizeof out) == 0);
    assert(rb_map_writable_from_world_base("", out, sizeof out) == 0);
}

static void test_filter_animation_ini(void) {
    const char *src =
        "AAAA:/3rd_anniversary/lights.png\n"
        "BBBB:/../world/2212231000.mworldpack\n"
        "CCCC:/../world/22122310000.mworldpack\r\n"
        "DDDD:/world/2212231000.mworldpack\r\n"
        "EEEE:/world_icon/2212231000.png\n";
    const char *want =
        "AAAA:/3rd_anniversary/lights.png\n"
        "CCCC:/../world/22122310000.mworldpack\r\n"
        "EEEE:/world_icon/2212231000.png\n";
    char out[1024];
    size_t out_len = 0;
    int removed = 0;

    assert(rb_map_filter_animation_ini(src, strlen(src), "2212231000", out, sizeof out, &out_len, &removed) == 1);
    assert(removed == 2);
    assert(out_len == strlen(want));
    assert(memcmp(out, want, out_len) == 0);

    assert(rb_map_filter_animation_ini(src, strlen(src), "9999999999", out, sizeof out, &out_len, &removed) == 1);
    assert(removed == 0);
    assert(out_len == strlen(src));
    assert(memcmp(out, src, out_len) == 0);
}

static void test_recover_world_pack_fs(void) {
    char root[512];
    char world_dir[576];
    char ver_dir[576];
    char bad_pack[640];
    char other_pack[640];
    char ini_en[640];
    char ini_jp[640];
    char ini_ui[640];
    char ver_file[640];
    char got[1024];
    const char *tmp = getenv("TEMP");
    int rc;

    if (!tmp || tmp[0] == '\0') {
        tmp = getenv("TMPDIR");
    }
    if (!tmp || tmp[0] == '\0') {
        tmp = "/tmp";
    }

    assert(snprintf(root, sizeof root, "%s/rb_map_recovery_test_%u", tmp, (unsigned)rand()) < (int)sizeof root);
    assert(snprintf(world_dir, sizeof world_dir, "%s/world", root) < (int)sizeof world_dir);
    assert(snprintf(ver_dir, sizeof ver_dir, "%s/version", root) < (int)sizeof ver_dir);
    assert(snprintf(bad_pack, sizeof bad_pack, "%s/2212231000.mworldpack", world_dir) < (int)sizeof bad_pack);
    assert(snprintf(other_pack, sizeof other_pack, "%s/2201202900.mworldpack", world_dir) < (int)sizeof other_pack);
    assert(snprintf(ini_en, sizeof ini_en, "%s/animation_en.ini", ver_dir) < (int)sizeof ini_en);
    assert(snprintf(ini_jp, sizeof ini_jp, "%s/animation_jp.ini", ver_dir) < (int)sizeof ini_jp);
    assert(snprintf(ini_ui, sizeof ini_ui, "%s/uiupdate_en.ini", ver_dir) < (int)sizeof ini_ui);
    assert(snprintf(ver_file, sizeof ver_file, "%s/animationlastversion.ini", ver_dir) < (int)sizeof ver_file);

    assert(rb_mkdir(root) == 0);
    assert(rb_mkdir(world_dir) == 0);
    assert(rb_mkdir(ver_dir) == 0);

    write_text(bad_pack, "corrupt");
    write_text(other_pack, "good");
    write_text(ini_en,
               "1111:/../world/2201202900.mworldpack\n"
               "2222:/../world/2212231000.mworldpack\n");
    write_text(ini_jp, "3333:/other.png\n");
    write_text(ini_ui, "4444:/../world/2212231000.mworldpack\n");
    write_text(ver_file, "1234");

    /* Invalid map names must be rejected without touching files. */
    assert(rb_map_recover_world_pack(root, "../2212231000") == -1);
    assert(file_exists(bad_pack));
    assert(file_exists(ver_file));

    rc = rb_map_recover_world_pack(root, "2212231000.mworldpack");
    assert(rc == (RB_MAP_RECOVER_DELETED_PACK | RB_MAP_RECOVER_PRUNED_INI | RB_MAP_RECOVER_DELETED_VER));
    assert(!file_exists(bad_pack));
    assert(file_exists(other_pack));
    assert(!file_exists(ver_file));

    read_text(ini_en, got, sizeof got);
    assert(strcmp(got, "1111:/../world/2201202900.mworldpack\n") == 0);
    /* Unrelated ini files must remain untouched. */
    read_text(ini_jp, got, sizeof got);
    assert(strcmp(got, "3333:/other.png\n") == 0);
    read_text(ini_ui, got, sizeof got);
    assert(strcmp(got, "4444:/../world/2212231000.mworldpack\n") == 0);

    /* Missing pack + missing ini entry still succeeds cleanly (rc == 0). */
    assert(rb_map_recover_world_pack(root, "2212231000") == 0);

    (void)remove(other_pack);
    (void)remove(ini_en);
    (void)remove(ini_jp);
    (void)remove(ini_ui);
#if defined(_WIN32)
    (void)_rmdir(world_dir);
    (void)_rmdir(ver_dir);
    (void)_rmdir(root);
#else
    (void)rmdir(world_dir);
    (void)rmdir(ver_dir);
    (void)rmdir(root);
#endif
}

int main(void) {
    test_normalize_stem();
    test_writable_from_world_base();
    test_filter_animation_ini();
    test_recover_world_pack_fs();
    puts("map_recovery_test ok");
    return 0;
}
