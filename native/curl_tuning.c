#include "curl_tuning.h"

#include "endpoint.h"

#include <string.h>

static int ascii_lower(int c) {
    if (c >= 'A' && c <= 'Z') {
        return c + 32;
    }
    return c;
}

static int eq_ci(const char *s, size_t n, const char *lit) {
    size_t i;
    size_t ln = strlen(lit);
    if (n != ln) {
        return 0;
    }
    for (i = 0; i < n; i++) {
        if (ascii_lower((unsigned char)s[i]) != ascii_lower((unsigned char)lit[i])) {
            return 0;
        }
    }
    return 1;
}

static int is_static_cdn_host(const char *host, size_t len) {
    if (len > 0 && host[len - 1] == '.') {
        len--;
        if (len == 0 || host[len - 1] == '.') {
            return 0;
        }
    }
    return eq_ci(host, len, "play-static.line-scdn.net") ||
           eq_ci(host, len, "play-static.line-apps.com") ||
           eq_ci(host, len, "obs.line-scdn.net");
}

int rb_curl_rewrite_static_url(const char *url, const char *cdn_host, char *out, size_t cap) {
    char canon_cdn[RB_HOST_MAX + 1];
    const char *p;
    const char *auth_start;
    const char *auth_end;
    const char *colon = NULL;
    const char *host_start;
    size_t host_len;
    const char *tail;
    size_t tail_len;
    size_t cdn_len;
    size_t prefix_len;
    size_t need;
    int is_https = 0;
    int need_slash = 0;
    size_t i;

    if (!url || !cdn_host || cdn_host[0] == '\0' || !out || cap == 0) {
        return 0;
    }
    if (!rb_validate_cdn(cdn_host, canon_cdn)) {
        return 0;
    }

    if (strncmp(url, "http://", 7) == 0 || eq_ci(url, 7, "http://")) {
        is_https = 0;
        auth_start = url + 7;
    } else if (strncmp(url, "https://", 8) == 0 || eq_ci(url, 8, "https://")) {
        is_https = 1;
        auth_start = url + 8;
    } else {
        return 0;
    }

    p = auth_start;
    while (*p != '\0' && *p != '/' && *p != '?' && *p != '#') {
        unsigned char c = (unsigned char)*p;
        if (c < 0x21u || c >= 0x7fu || c == '@' || c == '\\') {
            return 0;
        }
        if (c == ':') {
            if (colon != NULL) {
                return 0;
            }
            colon = p;
        }
        p++;
    }
    auth_end = p;
    if (auth_end == auth_start) {
        return 0;
    }

    host_start = auth_start;
    if (colon != NULL) {
        const char *port_str = colon + 1;
        size_t port_len = (size_t)(auth_end - port_str);
        host_len = (size_t)(colon - auth_start);
        if (is_https) {
            if (port_len != 3 || memcmp(port_str, "443", 3) != 0) {
                return 0;
            }
        } else {
            if (port_len != 2 || memcmp(port_str, "80", 2) != 0) {
                return 0;
            }
        }
    } else {
        host_len = (size_t)(auth_end - auth_start);
    }

    if (!is_static_cdn_host(host_start, host_len)) {
        return 0;
    }

    tail = auth_end;
    tail_len = strlen(tail);
    for (i = 0; i < tail_len; i++) {
        unsigned char c = (unsigned char)tail[i];
        if (c < 0x20u || c == 0x7fu) {
            return 0;
        }
    }

    /* Notice manifests and notice.json2 stay on the endpoint (Cherry's
     * server-full popup matches the setInitConf client address; the CDN is
     * reached over IPv6 and the endpoint over IPv4). */
    if (strncmp(tail, "/notice/", 8) == 0 || strncmp(tail, "/img/read/notice/", 17) == 0) {
        return 0;
    }

    if (tail_len == 0 || tail[0] != '/') {
        need_slash = 1;
    }

    cdn_len = strlen(canon_cdn);
    prefix_len = 8u + cdn_len + (size_t)need_slash; /* "https://" + cdn + optional '/' */
    if (tail_len > SIZE_MAX - prefix_len - 1u) {
        out[0] = '\0';
        return -1;
    }
    need = prefix_len + tail_len + 1u;
    if (need > cap) {
        out[0] = '\0';
        return -1;
    }

    memcpy(out, "https://", 8u);
    memcpy(out + 8u, canon_cdn, cdn_len);
    if (need_slash) {
        out[8u + cdn_len] = '/';
    }
    if (tail_len > 0) {
        memcpy(out + prefix_len, tail, tail_len);
    }
    out[prefix_len + tail_len] = '\0';
    return 1;
}

int rb_curl_slist_has_expect(const rb_curl_slist *head) {
    const rb_curl_slist *cur = head;
    int limit = 512;
    while (cur != NULL && limit-- > 0) {
        const char *d = cur->data;
        if (d != NULL) {
            size_t len = strlen(d);
            if (len >= 7 && eq_ci(d, 7, "expect:")) {
                return 1;
            }
        }
        cur = cur->next;
    }
    return 0;
}
