/*
 * iOS glue for libcurl static-CDN URL rewriting (ADIGetRequest::_BeginCall)
 * and Expect: 100-continue suppression (ADIPostRequest::_BeginCall and
 * ADIPutRequest::_BeginCall).
 *
 * RVAs are pinned to the UUID-locked LINEPlay_Store arm64 image. Each
 * __DATA,__const vtable slot must hold its exact stock pointer before anything
 * is written; failure is non-fatal and leaves stock behavior unchanged.
 */

#include "RBCurlTuning.h"

#include "curl_tuning.h"
#include "endpoint.h"

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

enum {
    CT_SLOT_GET_BEGIN = 0,
    CT_SLOT_POST_BEGIN,
    CT_SLOT_PUT_BEGIN,
    CT_SLOT_N
};

static const struct {
    uintptr_t slot_rva;
    uintptr_t expect_rva;
} k_slot[CT_SLOT_N] = {
    {0x2024DD8u, 0x17A3988u}, /* ADIGetRequest::_BeginCall(CurlWrapper *) */
    {0x2024718u, 0x179CB98u}, /* ADIPostRequest::_BeginCall(CurlWrapper *) */
    {0x2024770u, 0x179CC58u}, /* ADIPutRequest::_BeginCall(CurlWrapper *) */
};

#define CT_IOS_RVA_CURL_EASY_SETOPT   0x1434B84u
#define CT_IOS_RVA_CURL_SLIST_APPEND  0x142B6DCu
#define CT_IOS_RVA_CURL_APPLY_HEADER  0x17A1614u

#define CT_IOS_OFF_REQ_URL            0x10u
#define CT_IOS_OFF_CURL_EASY          0x10u
#define CT_IOS_OFF_CURL_HEADERS       0x18u
#define CT_IOS_OFF_CURL_LASTERR       0x20u
#define CT_CURLOPT_URL                10002

typedef uint8_t (*rb_ios_begin_call_fn)(void *self, void *curl);
/* Apple arm64 passes variadic args on the stack; match curl_easy_setopt's real variadic ABI. */
typedef int (*rb_ios_curl_easy_setopt_fn)(void *easy, int option, ...);
typedef struct rb_curl_slist *(*rb_ios_curl_slist_append_fn)(struct rb_curl_slist *list,
                                                             const char *str);
typedef uint8_t (*rb_ios_curl_apply_header_fn)(void *curl);

static rb_ios_begin_call_fn g_orig_get_begin;
static rb_ios_begin_call_fn g_orig_post_begin;
static rb_ios_begin_call_fn g_orig_put_begin;
static rb_ios_curl_easy_setopt_fn g_curl_setopt;
static rb_ios_curl_slist_append_fn g_curl_slist_append;
static rb_ios_curl_apply_header_fn g_curl_apply_header;
static char g_cdn_host[RB_HOST_MAX + 1];
static int g_installed;

/* iOS LINEPlay_Store uses Apple libc++ 24-byte SSO std::string (long flag in byte 23 bit 7). */
static const char *libcxx_stdstr_cstr(const void *s) {
    const uint8_t *raw;
    const char *ptr;
    if (!s) {
        return NULL;
    }
    raw = (const uint8_t *)s;
    if ((raw[23] & 0x80u) != 0u) {
        memcpy(&ptr, raw, sizeof ptr);
        return ptr;
    }
    return (const char *)raw;
}

static void suppress_expect_header(void *curl) {
    struct rb_curl_slist *head = NULL;
    struct rb_curl_slist *next;
    if (!curl || !g_curl_slist_append || !g_curl_apply_header) {
        return;
    }
    memcpy(&head, (const char *)curl + CT_IOS_OFF_CURL_HEADERS, sizeof head);
    if (rb_curl_slist_has_expect(head)) {
        return;
    }
    next = g_curl_slist_append(head, "Expect:");
    if (!next) {
        return;
    }
    memcpy((char *)curl + CT_IOS_OFF_CURL_HEADERS, &next, sizeof next);
    (void)g_curl_apply_header(curl);
}

static uint8_t hook_ios_get_begin_call(void *self, void *curl) {
    uint8_t ok = g_orig_get_begin ? g_orig_get_begin(self, curl) : 0u;
    if (!ok || !self || !curl || g_cdn_host[0] == '\0' || !g_curl_setopt) {
        return ok;
    }
    {
        const char *url = libcxx_stdstr_cstr((const char *)self + CT_IOS_OFF_REQ_URL);
        char rewritten[4096];
        if (url && rb_curl_rewrite_static_url(url, g_cdn_host, rewritten, sizeof rewritten) == 1) {
            void *easy = NULL;
            memcpy(&easy, (const char *)curl + CT_IOS_OFF_CURL_EASY, sizeof easy);
            if (easy) {
                int rc = g_curl_setopt(easy, CT_CURLOPT_URL, rewritten);
                memcpy((char *)curl + CT_IOS_OFF_CURL_LASTERR, &rc, sizeof rc);
                if (rc != 0) {
                    return 0u;
                }
            }
        }
    }
    return ok;
}

static uint8_t hook_ios_post_begin_call(void *self, void *curl) {
    uint8_t ok = g_orig_post_begin ? g_orig_post_begin(self, curl) : 0u;
    if (ok && curl) {
        suppress_expect_header(curl);
    }
    return ok;
}

static uint8_t hook_ios_put_begin_call(void *self, void *curl) {
    uint8_t ok = g_orig_put_begin ? g_orig_put_begin(self, curl) : 0u;
    if (ok && curl) {
        suppress_expect_header(curl);
    }
    return ok;
}

static bool inside(uint64_t lo, uint64_t size, uint64_t rva, uint64_t n) {
    return rva >= lo && n <= size && rva - lo <= size - n;
}

int rb_ios_curl_tuning_install(const rb_ios_curl_tuning_image *img, const char *cdn_host) {
    void **slot[CT_SLOT_N];
    void *orig[CT_SLOT_N];
    char canon_cdn[RB_HOST_MAX + 1];
    int i;

    if (!img || img->base == 0) {
        return -1;
    }
    if (__atomic_load_n(&g_installed, __ATOMIC_ACQUIRE)) {
        return 0;
    }
    memset(canon_cdn, 0, sizeof canon_cdn);
    if (cdn_host && cdn_host[0] != '\0') {
        if (!rb_validate_cdn(cdn_host, canon_cdn)) {
            return -1;
        }
    }

    if (!inside(img->text_rva, img->text_size, CT_IOS_RVA_CURL_EASY_SETOPT, 4u) ||
        (CT_IOS_RVA_CURL_EASY_SETOPT % 4u) != 0u ||
        !inside(img->text_rva, img->text_size, CT_IOS_RVA_CURL_SLIST_APPEND, 4u) ||
        (CT_IOS_RVA_CURL_SLIST_APPEND % 4u) != 0u ||
        !inside(img->text_rva, img->text_size, CT_IOS_RVA_CURL_APPLY_HEADER, 4u) ||
        (CT_IOS_RVA_CURL_APPLY_HEADER % 4u) != 0u) {
        return -1;
    }

    for (i = 0; i < CT_SLOT_N; i++) {
        if (!inside(img->data_rva, img->data_size, k_slot[i].slot_rva, sizeof(void *)) ||
            (k_slot[i].slot_rva % sizeof(void *)) != 0u ||
            !inside(img->text_rva, img->text_size, k_slot[i].expect_rva, 4u) ||
            (k_slot[i].expect_rva % 4u) != 0u) {
            return -1;
        }
        slot[i] = (void **)(img->base + k_slot[i].slot_rva);
        orig[i] = (void *)(img->base + k_slot[i].expect_rva);
        if (__atomic_load_n(slot[i], __ATOMIC_ACQUIRE) != orig[i]) {
            return -1;
        }
    }

    memcpy(g_cdn_host, canon_cdn, sizeof g_cdn_host);
    g_orig_get_begin = (rb_ios_begin_call_fn)orig[CT_SLOT_GET_BEGIN];
    g_orig_post_begin = (rb_ios_begin_call_fn)orig[CT_SLOT_POST_BEGIN];
    g_orig_put_begin = (rb_ios_begin_call_fn)orig[CT_SLOT_PUT_BEGIN];
    g_curl_setopt = (rb_ios_curl_easy_setopt_fn)(img->base + CT_IOS_RVA_CURL_EASY_SETOPT);
    g_curl_slist_append = (rb_ios_curl_slist_append_fn)(img->base + CT_IOS_RVA_CURL_SLIST_APPEND);
    g_curl_apply_header = (rb_ios_curl_apply_header_fn)(img->base + CT_IOS_RVA_CURL_APPLY_HEADER);

    __atomic_store_n(slot[CT_SLOT_GET_BEGIN], (void *)hook_ios_get_begin_call, __ATOMIC_RELEASE);
    __atomic_store_n(slot[CT_SLOT_POST_BEGIN], (void *)hook_ios_post_begin_call, __ATOMIC_RELEASE);
    __atomic_store_n(slot[CT_SLOT_PUT_BEGIN], (void *)hook_ios_put_begin_call, __ATOMIC_RELEASE);
    __atomic_store_n(&g_installed, 1, __ATOMIC_RELEASE);
    return 0;
}
