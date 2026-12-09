#ifndef RASPBERRY_CURL_TUNING_H
#define RASPBERRY_CURL_TUNING_H

#include <stddef.h>

/* Matches libcurl's ABI for struct curl_slist. */
typedef struct rb_curl_slist {
    char *data;
    struct rb_curl_slist *next;
} rb_curl_slist;

/*
 * Rewrites read-only static-asset URLs (http/https on play-static.line-scdn.net,
 * play-static.line-apps.com, or obs.line-scdn.net) to https://<cdn_host><tail>
 * on standard port 443, preserving path and query verbatim (including iOS
 * /img/read/...). Never rewrites obs.line-apps.com (authenticated uploads),
 * API/notice/web hosts, or paths starting /notice/ or /img/read/notice/.
 *
 * Returns:
 *   1 if rewritten into out
 *   0 if unchanged (no cdn_host, non-matching host/scheme/port, userinfo, etc.)
 *  -1 if matched but output exceeds cap
 */
int rb_curl_rewrite_static_url(const char *url, const char *cdn_host, char *out, size_t cap);

/* Returns 1 if an Expect: header (case-insensitive) is already present in slist. */
int rb_curl_slist_has_expect(const rb_curl_slist *head);

#endif
