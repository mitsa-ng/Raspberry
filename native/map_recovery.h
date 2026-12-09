#ifndef RASPBERRY_MAP_RECOVERY_H
#define RASPBERRY_MAP_RECOVERY_H

#include <stddef.h>

enum {
    RB_MAP_RECOVER_DELETED_PACK = 1 << 0,
    RB_MAP_RECOVER_PRUNED_INI   = 1 << 1,
    RB_MAP_RECOVER_DELETED_VER  = 1 << 2
};

/*
 * Normalize a Square map pack identifier (e.g. "2212231000" or
 * "2212231000.mworldpack") into a strict [A-Za-z0-9_-]{1,64} stem.
 * Returns 1 on success, 0 on invalid/unsafe input.
 */
int rb_map_normalize_stem(const char *raw, char *out, size_t cap);

/*
 * Given MpManager's base path (e.g. "/data/.../files/world/" or
 * "/var/.../Library/Caches/world/"), verify it ends with "/world" (ignoring
 * trailing slashes) and write the parent writable directory (without trailing
 * slash) into out. Returns 1 on success, 0 otherwise.
 */
int rb_map_writable_from_world_base(const char *world_base, char *out, size_t cap);

/*
 * Filter a saved animation_<lang>.ini buffer, omitting any line whose path
 * ends with "/world/<stem>.mworldpack". Preserves all other lines and their
 * line endings byte-for-byte.
 * Returns 1 on success, 0 on invalid input or insufficient output capacity.
 */
int rb_map_filter_animation_ini(const char *in,
                                size_t in_len,
                                const char *stem,
                                char *out,
                                size_t out_cap,
                                size_t *out_len,
                                int *out_removed);

/*
 * Recover from an immediate Square map-load failure for map_name under
 * writable_dir:
 *   1. Remove <writable_dir>/world/<stem>.mworldpack (regular file only).
 *   2. Remove matching /world/<stem>.mworldpack entries from every
 *      <writable_dir>/version/animation_*.ini (atomic temp-file + rename).
 *   3. Remove <writable_dir>/version/animationlastversion.ini so the next
 *      launch re-checks update_<lang>.ini and re-downloads only the missing
 *      pack while keeping all other cached assets.
 *
 * Returns a non-negative bitmask of RB_MAP_RECOVER_* actions, or -1 on error.
 */
int rb_map_recover_world_pack(const char *writable_dir, const char *map_name);

#endif
