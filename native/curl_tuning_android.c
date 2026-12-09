#define _GNU_SOURCE

#include "curl_tuning.h"
#include "endpoint.h"

#include <android/log.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>

struct rb_game_image;

uintptr_t rb_game_base(const struct rb_game_image *g);
int rb_validate_relro_slot(const struct rb_game_image *g, uintptr_t slot_va, void *expect_val);
int rb_patch_relro_slot(const struct rb_game_image *g, uintptr_t slot_va, void *expect_val, void *new_val);

#if defined(__aarch64__)
#define CT_VA_VTABLE_GET_BEGIN   0x3b513e8u
#define CT_VA_EXPECT_GET_BEGIN   0x2a04018u
#define CT_VA_VTABLE_POST_BEGIN  0x3b51440u
#define CT_VA_EXPECT_POST_BEGIN  0x2a041d0u
#define CT_VA_VTABLE_PUT_BEGIN   0x3b51858u
#define CT_VA_EXPECT_PUT_BEGIN   0x2a0af34u
#define CT_VA_CURL_EASY_SETOPT   0x283ac88u
#define CT_VA_CURL_SLIST_APPEND  0x283b374u
#define CT_VA_CURL_APPLY_HEADER  0x2a02becu
#define CT_VA_CRYPTO_NUM_LOCKS   0x284c6b0u
#define CT_VA_CRYPTO_GET_LOCKING 0x284cc80u
#define CT_VA_CRYPTO_SET_LOCKING 0x284cca0u
#define CT_OFF_REQ_URL           0x10u
#define CT_OFF_CURL_EASY         0x10u
#define CT_OFF_CURL_HEADERS      0x18u
#define CT_OFF_CURL_ERR          0x20u
#elif defined(__arm__)
#define CT_VA_VTABLE_GET_BEGIN   0x2206914u
#define CT_VA_EXPECT_GET_BEGIN   (0x1927844u | 1u)
#define CT_VA_VTABLE_POST_BEGIN  0x2206944u
#define CT_VA_EXPECT_POST_BEGIN  (0x1927934u | 1u)
#define CT_VA_VTABLE_PUT_BEGIN   0x2206b64u
#define CT_VA_EXPECT_PUT_BEGIN   (0x192ab54u | 1u)
#define CT_VA_CURL_EASY_SETOPT   (0x178f1d4u | 1u)
#define CT_VA_CURL_SLIST_APPEND  (0x178f560u | 1u)
#define CT_VA_CURL_APPLY_HEADER  (0x1926fc2u | 1u)
#define CT_VA_CRYPTO_NUM_LOCKS   0x179cf84u /* libcrypto is ARM-mode: no Thumb bit */
#define CT_VA_CRYPTO_GET_LOCKING 0x179d8a4u
#define CT_VA_CRYPTO_SET_LOCKING 0x179d8e4u
#define CT_OFF_REQ_URL           0x08u
#define CT_OFF_CURL_EASY         0x08u
#define CT_OFF_CURL_HEADERS      0x0cu
#define CT_OFF_CURL_ERR          0x10u
#else
#error raspberry: arm64-v8a or armeabi-v7a only
#endif

#define CT_SYM_GET_BEGIN         "_ZN3ADI4Impl13ADIGetRequest10_BeginCallEP11CurlWrapper"
#define CT_SYM_POST_BEGIN        "_ZN3ADI4Impl14ADIPostRequest10_BeginCallEP11CurlWrapper"
#define CT_SYM_PUT_BEGIN         "_ZN3ADI4Impl13ADIPutRequest10_BeginCallEP11CurlWrapper"
#define CT_SYM_CURL_EASY_SETOPT  "curl_easy_setopt"
#define CT_SYM_CURL_SLIST_APPEND "curl_slist_append"
#define CT_SYM_CURL_APPLY_HEADER "_ZN11CurlWrapper11ApplyHeaderEv"

#define CT_CURLOPT_URL           10002

typedef uint8_t (*begin_call_fn)(void *self, void *curl);
typedef int (*curl_easy_setopt_fn)(void *easy, int option, ...);
typedef rb_curl_slist *(*curl_slist_append_fn)(rb_curl_slist *list, const char *str);
typedef int (*curl_apply_header_fn)(void *curl);

static begin_call_fn g_orig_get_begin;
static begin_call_fn g_orig_post_begin;
static begin_call_fn g_orig_put_begin;
static curl_easy_setopt_fn g_curl_setopt;
static curl_slist_append_fn g_curl_slist_append;
static curl_apply_header_fn g_curl_apply_header;
static char g_cdn_host[RB_HOST_MAX + 1];
static int g_installed;

/* Android libgame.so uses GNU libstdc++ COW std::string: word 0 is the NUL-terminated char*. */
static const char *gnu_stdstr_cstr(const void *s) {
    if (!s) {
        return NULL;
    }
    return *(const char *const *)s;
}

static void suppress_expect_100(void *curl) {
    rb_curl_slist **headers_ptr;
    rb_curl_slist *cur;
    rb_curl_slist *next;
    if (!curl || !g_curl_slist_append || !g_curl_apply_header) {
        return;
    }
    headers_ptr = (rb_curl_slist **)((char *)curl + CT_OFF_CURL_HEADERS);
    cur = *headers_ptr;
    if (rb_curl_slist_has_expect(cur)) {
        return;
    }
    next = g_curl_slist_append(cur, "Expect:");
    if (!next) {
        return;
    }
    *headers_ptr = next;
    (void)g_curl_apply_header(curl);
}

static uint8_t hook_get_begin_call(void *self, void *curl) {
    uint8_t ok = g_orig_get_begin ? g_orig_get_begin(self, curl) : 0u;
    if (ok && self && curl && g_cdn_host[0] != '\0' && g_curl_setopt) {
        const char *url = gnu_stdstr_cstr((const char *)self + CT_OFF_REQ_URL);
        void *easy = *(void *const *)((const char *)curl + CT_OFF_CURL_EASY);
        if (url && easy) {
            char rewritten[4096];
            if (rb_curl_rewrite_static_url(url, g_cdn_host, rewritten, sizeof rewritten) == 1) {
                int rc = g_curl_setopt(easy, CT_CURLOPT_URL, rewritten);
                *(int *)((char *)curl + CT_OFF_CURL_ERR) = rc;
                if (rc != 0) {
                    return 0u;
                }
            }
        }
    }
    return ok;
}

static uint8_t hook_post_begin_call(void *self, void *curl) {
    uint8_t ok = g_orig_post_begin ? g_orig_post_begin(self, curl) : 0u;
    if (ok && curl) {
        suppress_expect_100(curl);
    }
    return ok;
}

static uint8_t hook_put_begin_call(void *self, void *curl) {
    uint8_t ok = g_orig_put_begin ? g_orig_put_begin(self, curl) : 0u;
    if (ok && curl) {
        suppress_expect_100(curl);
    }
    return ok;
}

static int resolve_pinned(void *libgame, uintptr_t base, const char *sym_name, uintptr_t expected_va, void **out) {
    void *sym;
    if (expected_va > UINTPTR_MAX - base) {
        return 0;
    }
    sym = dlsym(libgame, sym_name);
    if (!sym || (uintptr_t)sym != base + expected_va) {
        return 0;
    }
    *out = sym;
    return 1;
}

/*
 * libgame's OpenSSL 1.0.2h is thread-safe only with a locking callback, and the
 * stock game never sets one, although every ADIManager worker uses TLS.
 * Must run before the engine starts those workers.
 */
#define CT_SSL_LOCKS_MAX 64
#define CT_CRYPTO_LOCK   1

typedef void (*crypto_locking_fn)(int mode, int type, const char *file, int line);

static pthread_mutex_t g_ssl_lock[CT_SSL_LOCKS_MAX]; /* all-zero = PTHREAD_MUTEX_INITIALIZER on bionic */

static void ssl_locking(int mode, int type, const char *file, int line) {
    (void)file;
    (void)line;
    if (type < 0 || type >= CT_SSL_LOCKS_MAX) {
        return;
    }
    if (mode & CT_CRYPTO_LOCK) {
        pthread_mutex_lock(&g_ssl_lock[type]);
    } else {
        pthread_mutex_unlock(&g_ssl_lock[type]);
    }
}

static void install_ssl_locks(void *libgame, uintptr_t base) {
    void *num = NULL;
    void *get = NULL;
    void *set = NULL;
    int n;
    if (!resolve_pinned(libgame, base, "CRYPTO_num_locks", CT_VA_CRYPTO_NUM_LOCKS, &num) ||
        !resolve_pinned(libgame, base, "CRYPTO_get_locking_callback", CT_VA_CRYPTO_GET_LOCKING, &get) ||
        !resolve_pinned(libgame, base, "CRYPTO_set_locking_callback", CT_VA_CRYPTO_SET_LOCKING, &set)) {
        __android_log_print(ANDROID_LOG_WARN, "raspberry", "ssl-locks dlsym mismatch");
        return;
    }
    n = ((int (*)(void))num)();
    if (n <= 0 || n > CT_SSL_LOCKS_MAX || ((crypto_locking_fn (*)(void))get)() != NULL) {
        __android_log_print(ANDROID_LOG_WARN, "raspberry", "ssl-locks skipped n=%d", n);
        return;
    }
    ((void (*)(crypto_locking_fn))set)(ssl_locking);
    __android_log_print(ANDROID_LOG_INFO, "raspberry", "ssl-locks ok n=%d", n);
}

int rb_curl_tuning_install(const struct rb_game_image *g, const char *cdn_host) {
    void *libgame;
    uintptr_t base;
    void *sym_get = NULL;
    void *sym_post = NULL;
    void *sym_put = NULL;
    void *sym_setopt = NULL;
    void *sym_slist = NULL;
    void *sym_apply = NULL;
    char canon_cdn[RB_HOST_MAX + 1];

    if (!g) {
        return -1;
    }
    if (__atomic_load_n(&g_installed, __ATOMIC_ACQUIRE)) {
        return 0;
    }
    memset(canon_cdn, 0, sizeof canon_cdn);
    if (cdn_host && cdn_host[0] != '\0') {
        if (!rb_validate_cdn(cdn_host, canon_cdn)) {
            __android_log_print(ANDROID_LOG_WARN, "raspberry", "curl-tuning invalid cdn");
            return -1;
        }
    }

    base = rb_game_base(g);
    libgame = dlopen("libgame.so", RTLD_NOW | RTLD_NOLOAD);
    if (!libgame) {
        return -1;
    }
    install_ssl_locks(libgame, base);
    if (!resolve_pinned(libgame, base, CT_SYM_GET_BEGIN, CT_VA_EXPECT_GET_BEGIN, &sym_get) ||
        !resolve_pinned(libgame, base, CT_SYM_POST_BEGIN, CT_VA_EXPECT_POST_BEGIN, &sym_post) ||
        !resolve_pinned(libgame, base, CT_SYM_PUT_BEGIN, CT_VA_EXPECT_PUT_BEGIN, &sym_put) ||
        !resolve_pinned(libgame, base, CT_SYM_CURL_EASY_SETOPT, CT_VA_CURL_EASY_SETOPT, &sym_setopt) ||
        !resolve_pinned(libgame, base, CT_SYM_CURL_SLIST_APPEND, CT_VA_CURL_SLIST_APPEND, &sym_slist) ||
        !resolve_pinned(libgame, base, CT_SYM_CURL_APPLY_HEADER, CT_VA_CURL_APPLY_HEADER, &sym_apply)) {
        __android_log_print(ANDROID_LOG_WARN, "raspberry", "curl-tuning dlsym mismatch");
        return -1;
    }

    if (rb_validate_relro_slot(g, CT_VA_VTABLE_GET_BEGIN, sym_get) != 0 ||
        rb_validate_relro_slot(g, CT_VA_VTABLE_POST_BEGIN, sym_post) != 0 ||
        rb_validate_relro_slot(g, CT_VA_VTABLE_PUT_BEGIN, sym_put) != 0) {
        __android_log_print(ANDROID_LOG_WARN, "raspberry", "curl-tuning slot mismatch");
        return -1;
    }

    memcpy(g_cdn_host, canon_cdn, sizeof g_cdn_host);
    g_orig_get_begin = (begin_call_fn)sym_get;
    g_orig_post_begin = (begin_call_fn)sym_post;
    g_orig_put_begin = (begin_call_fn)sym_put;
    g_curl_setopt = (curl_easy_setopt_fn)sym_setopt;
    g_curl_slist_append = (curl_slist_append_fn)sym_slist;
    g_curl_apply_header = (curl_apply_header_fn)sym_apply;

    if (rb_patch_relro_slot(g, CT_VA_VTABLE_GET_BEGIN, sym_get, (void *)hook_get_begin_call) != 0) {
        __android_log_print(ANDROID_LOG_WARN, "raspberry", "curl-tuning patch get failed");
        return -1;
    }
    if (rb_patch_relro_slot(g, CT_VA_VTABLE_POST_BEGIN, sym_post, (void *)hook_post_begin_call) != 0) {
        (void)rb_patch_relro_slot(g, CT_VA_VTABLE_GET_BEGIN, (void *)hook_get_begin_call, sym_get);
        __android_log_print(ANDROID_LOG_WARN, "raspberry", "curl-tuning patch post failed");
        return -1;
    }
    if (rb_patch_relro_slot(g, CT_VA_VTABLE_PUT_BEGIN, sym_put, (void *)hook_put_begin_call) != 0) {
        (void)rb_patch_relro_slot(g, CT_VA_VTABLE_POST_BEGIN, (void *)hook_post_begin_call, sym_post);
        (void)rb_patch_relro_slot(g, CT_VA_VTABLE_GET_BEGIN, (void *)hook_get_begin_call, sym_get);
        __android_log_print(ANDROID_LOG_WARN, "raspberry", "curl-tuning patch put failed");
        return -1;
    }

    __atomic_store_n(&g_installed, 1, __ATOMIC_RELEASE);
    __android_log_print(ANDROID_LOG_INFO, "raspberry", "curl-tuning ok cdn=%d",
                        g_cdn_host[0] != '\0' ? 1 : 0);
    return 0;
}
