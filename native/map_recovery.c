#include "map_recovery.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#if !defined(_WIN32)
#include <unistd.h>
#endif

#define RB_MAP_STEM_MAX 64u
#define RB_MAP_PATH_MAX 1024u
#define RB_MAP_INI_MAX  (8u * 1024u * 1024u)

static int is_stem_char(unsigned char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') ||
           c == '_' || c == '-';
}

int rb_map_normalize_stem(const char *raw, char *out, size_t cap) {
    static const char k_ext[] = ".mworldpack";
    const size_t ext_len = sizeof(k_ext) - 1u;
    size_t len;
    size_t i;

    if (!raw || !out || cap < 2u) {
        return 0;
    }
    len = strlen(raw);
    if (len > ext_len && memcmp(raw + (len - ext_len), k_ext, ext_len) == 0) {
        len -= ext_len;
    }
    if (len == 0u || len > RB_MAP_STEM_MAX || len + 1u > cap) {
        return 0;
    }
    for (i = 0; i < len; i++) {
        if (!is_stem_char((unsigned char)raw[i])) {
            return 0;
        }
    }
    memcpy(out, raw, len);
    out[len] = '\0';
    return 1;
}

int rb_map_writable_from_world_base(const char *world_base, char *out, size_t cap) {
    static const char k_tail[] = "/world";
    const size_t tail_len = sizeof(k_tail) - 1u;
    size_t len;
    size_t parent_len;

    if (!world_base || !out || cap < 2u) {
        return 0;
    }
    len = strlen(world_base);
    while (len > 0u && world_base[len - 1u] == '/') {
        len--;
    }
    if (len <= tail_len || memcmp(world_base + (len - tail_len), k_tail, tail_len) != 0) {
        return 0;
    }
    parent_len = len - tail_len;
    while (parent_len > 1u && world_base[parent_len - 1u] == '/') {
        parent_len--;
    }
    if (parent_len == 0u || parent_len + 1u > cap) {
        return 0;
    }
    memcpy(out, world_base, parent_len);
    out[parent_len] = '\0';
    return 1;
}

static int line_matches_world_pack(const char *line, size_t len, const char *suffix, size_t suffix_len) {
    size_t trimmed = len;
    const char *colon;

    while (trimmed > 0u && (line[trimmed - 1u] == '\n' || line[trimmed - 1u] == '\r' ||
                            line[trimmed - 1u] == ' ' || line[trimmed - 1u] == '\t')) {
        trimmed--;
    }
    if (trimmed <= suffix_len) {
        return 0;
    }
    colon = memchr(line, ':', trimmed);
    if (!colon) {
        return 0;
    }
    if ((size_t)(line + trimmed - (colon + 1)) < suffix_len) {
        return 0;
    }
    return memcmp(line + trimmed - suffix_len, suffix, suffix_len) == 0 ? 1 : 0;
}

int rb_map_filter_animation_ini(const char *in,
                                size_t in_len,
                                const char *stem,
                                char *out,
                                size_t out_cap,
                                size_t *out_len,
                                int *out_removed) {
    char clean_stem[RB_MAP_STEM_MAX + 1u];
    char suffix[7u + RB_MAP_STEM_MAX + 11u + 1u];
    size_t suffix_len;
    size_t pos = 0u;
    size_t written = 0u;
    int removed = 0;

    if (!out_len || !out_removed || !rb_map_normalize_stem(stem, clean_stem, sizeof clean_stem)) {
        return 0;
    }
    if (in_len > 0u && (!in || !out)) {
        return 0;
    }
    suffix_len = (size_t)snprintf(suffix, sizeof suffix, "/world/%s.mworldpack", clean_stem);
    if (suffix_len == 0u || suffix_len >= sizeof suffix) {
        return 0;
    }

    while (pos < in_len) {
        size_t line_start = pos;
        size_t line_len;
        while (pos < in_len && in[pos] != '\n') {
            pos++;
        }
        if (pos < in_len && in[pos] == '\n') {
            pos++;
        }
        line_len = pos - line_start;
        if (line_matches_world_pack(in + line_start, line_len, suffix, suffix_len)) {
            removed++;
            continue;
        }
        if (line_len > out_cap - written) {
            return 0;
        }
        if (line_len > 0u) {
            memcpy(out + written, in + line_start, line_len);
            written += line_len;
        }
    }

    *out_len = written;
    *out_removed = removed;
    return 1;
}

static int is_regular_nofollow(const char *path, size_t *out_size) {
    struct stat st;
#if defined(_WIN32)
    if (stat(path, &st) != 0) {
        return 0;
    }
#else
    if (lstat(path, &st) != 0) {
        return 0;
    }
#endif
    if (!S_ISREG(st.st_mode) || st.st_size < 0) {
        return 0;
    }
    if (out_size) {
        *out_size = (size_t)st.st_size;
    }
    return 1;
}

static int unlink_regular_file(const char *path) {
    if (!is_regular_nofollow(path, NULL)) {
        return 0;
    }
    return remove(path) == 0 ? 1 : 0;
}

static int is_animation_ini_name(const char *name) {
    static const char k_prefix[] = "animation_";
    static const char k_suffix[] = ".ini";
    const size_t plen = sizeof(k_prefix) - 1u;
    const size_t slen = sizeof(k_suffix) - 1u;
    size_t len;
    size_t i;

    if (!name) {
        return 0;
    }
    len = strlen(name);
    if (len <= plen + slen) {
        return 0;
    }
    if (memcmp(name, k_prefix, plen) != 0 ||
        memcmp(name + (len - slen), k_suffix, slen) != 0) {
        return 0;
    }
    for (i = plen; i < len - slen; i++) {
        if (!is_stem_char((unsigned char)name[i])) {
            return 0;
        }
    }
    return 1;
}

static int prune_animation_ini_file(const char *path, const char *stem) {
    size_t fsize = 0u;
    char *in_buf = NULL;
    char *out_buf = NULL;
    size_t out_len = 0u;
    int removed = 0;
    FILE *f = NULL;
    char tmp_path[RB_MAP_PATH_MAX];
    int n;
    int ok = 0;

    if (!is_regular_nofollow(path, &fsize) || fsize == 0u || fsize > RB_MAP_INI_MAX) {
        return 0;
    }
    in_buf = (char *)malloc(fsize);
    out_buf = (char *)malloc(fsize);
    if (!in_buf || !out_buf) {
        free(in_buf);
        free(out_buf);
        return 0;
    }
    f = fopen(path, "rb");
    if (!f) {
        free(in_buf);
        free(out_buf);
        return 0;
    }
    if (fread(in_buf, 1u, fsize, f) != fsize) {
        fclose(f);
        free(in_buf);
        free(out_buf);
        return 0;
    }
    fclose(f);
    f = NULL;

    if (!rb_map_filter_animation_ini(in_buf, fsize, stem, out_buf, fsize, &out_len, &removed) ||
        removed == 0) {
        free(in_buf);
        free(out_buf);
        return 0;
    }

    n = snprintf(tmp_path, sizeof tmp_path, "%s.rb.tmp", path);
    if (n <= 0 || (size_t)n >= sizeof tmp_path) {
        free(in_buf);
        free(out_buf);
        return 0;
    }

#if defined(_WIN32)
    f = fopen(tmp_path, "wb");
    if (!f) {
        free(in_buf);
        free(out_buf);
        return 0;
    }
    if (out_len == 0u || fwrite(out_buf, 1u, out_len, f) == out_len) {
        if (fclose(f) == 0) {
            f = NULL;
            (void)remove(path);
            if (rename(tmp_path, path) == 0) {
                ok = 1;
            }
        }
    }
    if (f) {
        fclose(f);
    }
    if (!ok) {
        (void)remove(tmp_path);
    }
#else
    {
        int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) {
            size_t off = 0u;
            int write_ok = 1;
            while (off < out_len) {
                ssize_t w = write(fd, out_buf + off, out_len - off);
                if (w < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    write_ok = 0;
                    break;
                }
                off += (size_t)w;
            }
            if (close(fd) != 0) {
                write_ok = 0;
            }
            if (write_ok && rename(tmp_path, path) == 0) {
                ok = 1;
            } else {
                (void)unlink(tmp_path);
            }
        }
    }
#endif

    free(in_buf);
    free(out_buf);
    return ok;
}

static int trim_writable_dir(const char *raw, char *out, size_t cap) {
    size_t len;
    if (!raw || !out || cap < 2u) {
        return 0;
    }
    len = strlen(raw);
    while (len > 1u && (raw[len - 1u] == '/' || raw[len - 1u] == '\\')) {
        len--;
    }
    if (len == 0u || len + 1u > cap) {
        return 0;
    }
    memcpy(out, raw, len);
    out[len] = '\0';
    return 1;
}

int rb_map_recover_world_pack(const char *writable_dir, const char *map_name) {
    char base[RB_MAP_PATH_MAX];
    char stem[RB_MAP_STEM_MAX + 1u];
    char pack_path[RB_MAP_PATH_MAX];
    char ver_dir[RB_MAP_PATH_MAX];
    char ver_file[RB_MAP_PATH_MAX];
    DIR *dir;
    struct dirent *ent;
    int mask = 0;
    int n;

    if (!trim_writable_dir(writable_dir, base, sizeof base) ||
        !rb_map_normalize_stem(map_name, stem, sizeof stem)) {
        return -1;
    }

    n = snprintf(pack_path, sizeof pack_path, "%s/world/%s.mworldpack", base, stem);
    if (n > 0 && (size_t)n < sizeof pack_path) {
        if (unlink_regular_file(pack_path)) {
            mask |= RB_MAP_RECOVER_DELETED_PACK;
        }
    }

    n = snprintf(ver_dir, sizeof ver_dir, "%s/version", base);
    if (n > 0 && (size_t)n < sizeof ver_dir) {
        dir = opendir(ver_dir);
        if (dir) {
            while ((ent = readdir(dir)) != NULL) {
                char ini_path[RB_MAP_PATH_MAX];
                if (!is_animation_ini_name(ent->d_name)) {
                    continue;
                }
                n = snprintf(ini_path, sizeof ini_path, "%s/%s", ver_dir, ent->d_name);
                if (n > 0 && (size_t)n < sizeof ini_path) {
                    if (prune_animation_ini_file(ini_path, stem)) {
                        mask |= RB_MAP_RECOVER_PRUNED_INI;
                    }
                }
            }
            closedir(dir);
        }

        n = snprintf(ver_file, sizeof ver_file, "%s/animationlastversion.ini", ver_dir);
        if (n > 0 && (size_t)n < sizeof ver_file) {
            if (unlink_regular_file(ver_file)) {
                mask |= RB_MAP_RECOVER_DELETED_VER;
            }
        }
    }

    return mask;
}
