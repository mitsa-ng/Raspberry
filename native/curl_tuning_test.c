#include "endpoint.c"
#include "curl_tuning.c"

#include <stdio.h>
#include <string.h>

static int g_fails;

static void check(int cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "fail: %s\n", msg);
        g_fails++;
    }
}

static void test_rewrite_matches(void) {
    char out[512];
    int rc;

    rc = rb_curl_rewrite_static_url(
        "https://play-static.line-scdn.net/arts_item_set_1/dp.png?v=2",
        "CDN.Example.ORG", out, sizeof out);
    check(rc == 1 && strcmp(out, "https://cdn.example.org/arts_item_set_1/dp.png?v=2") == 0,
          "https play-static.line-scdn.net");

    rc = rb_curl_rewrite_static_url(
        "http://play-static.line-scdn.net/img/read/arts_ui_en_3/ui.plist",
        "cdn.example.org", out, sizeof out);
    check(rc == 1 && strcmp(out, "https://cdn.example.org/img/read/arts_ui_en_3/ui.plist") == 0,
          "http iOS /img/read/ promoted to https");

    rc = rb_curl_rewrite_static_url(
        "https://play-static.line-scdn.net/arts_item_notice_1/notice/dp.png",
        "cdn.example.org", out, sizeof out);
    check(rc == 1 && strcmp(out, "https://cdn.example.org/arts_item_notice_1/notice/dp.png") == 0,
          "path merely containing notice is rewritten");

    rc = rb_curl_rewrite_static_url(
        "http://play-static.line-scdn.net/img/read/arts_notice/x.png",
        "cdn.example.org", out, sizeof out);
    check(rc == 1 && strcmp(out, "https://cdn.example.org/img/read/arts_notice/x.png") == 0,
          "/img/read/ path with notice prefix but no slash is rewritten");

    rc = rb_curl_rewrite_static_url(
        "HTTP://PLAY-STATIC.LINE-APPS.COM:80/img/read/world/2212231000.mworldpack",
        "cdn.example.org", out, sizeof out);
    check(rc == 1 && strcmp(out, "https://cdn.example.org/img/read/world/2212231000.mworldpack") == 0,
          "http play-static.line-apps.com default port 80");

    rc = rb_curl_rewrite_static_url(
        "HTTPS://OBS.LINE-SCDN.NET.:443/r/lineplay/abc?x=1&y=2",
        "cdn.example.org", out, sizeof out);
    check(rc == 1 && strcmp(out, "https://cdn.example.org/r/lineplay/abc?x=1&y=2") == 0,
          "https obs.line-scdn.net trailing dot + default port 443");

    rc = rb_curl_rewrite_static_url(
        "https://play-static.line-scdn.net",
        "cdn.example.org", out, sizeof out);
    check(rc == 1 && strcmp(out, "https://cdn.example.org/") == 0,
          "empty path adds root slash");

    rc = rb_curl_rewrite_static_url(
        "https://play-static.line-scdn.net?k=v",
        "cdn.example.org", out, sizeof out);
    check(rc == 1 && strcmp(out, "https://cdn.example.org/?k=v") == 0,
          "query without slash adds root slash");
}

static void test_rewrite_skips(void) {
    char out[256];
    const char *keep[] = {
        "https://obs.line-apps.com/lineplay/pr/upload.nhn",
        "https://obs.line-apps.com/lineplay/r/upload.nhn",
        "https://fapi.play.naver.jp/v4/avatar/save/v2",
        "https://fapi-diary.play.naver.jp/v4/diary/list",
        "https://event.play.naver.jp/web/probability/item/luckyspin/1/false",
        "http://notice2.line.me/v1/lineplay/android",
        "https://lan3rd.line.me/v1/lineplay/ios",
        "https://play-static-beta.line-apps.com/img/read/x.png",
        "https://play-static.line-scdn.net.evil.example/x.png",
        "https://evilplay-static.line-scdn.net/x.png",
        "https://user@play-static.line-scdn.net/x.png",
        "https://play-static.line-scdn.net:8443/x.png",
        "http://play-static.line-scdn.net:443/x.png",
        "https://play-static.line-scdn.net:80/x.png",
        "https://play-static.line-scdn.net:0443/x.png",
        "ftp://play-static.line-scdn.net/x.png",
        "https://play-static.line-scdn.net../x.png",
        "https://play-static.line-scdn.net/x\r\n",
        "https://play-static.line-scdn.net/notice/adr/checkresource2.json",
        "https://play-static.line-scdn.net/notice/notice.json2",
        "http://play-static.line-scdn.net/img/read/notice/ios/checkresource2.json",
        "http://play-static.line-scdn.net/img/read/notice/notice.json2",
        "https://play-static.line-apps.com/notice/notice.json2?t=1",
        "",
    };
    size_t i;
    for (i = 0; i < sizeof keep / sizeof keep[0]; i++) {
        memset(out, 'Z', sizeof out);
        out[sizeof out - 1] = '\0';
        check(rb_curl_rewrite_static_url(keep[i], "cdn.example.org", out, sizeof out) == 0,
              keep[i]);
    }
    check(rb_curl_rewrite_static_url("https://play-static.line-scdn.net/a", NULL, out, sizeof out) == 0,
          "null cdn");
    check(rb_curl_rewrite_static_url("https://play-static.line-scdn.net/a", "", out, sizeof out) == 0,
          "empty cdn");
    check(rb_curl_rewrite_static_url("https://play-static.line-scdn.net/a", "203.0.113.10", out, sizeof out) == 0,
          "ip cdn refused");
    check(rb_curl_rewrite_static_url("https://play-static.line-scdn.net/a", "play-static.line-scdn.net", out, sizeof out) == 0,
          "line cdn refused");
    check(rb_curl_rewrite_static_url("https://play-static.line-scdn.net/abcdef", "cdn.example.org", out, 16) == -1 &&
          out[0] == '\0',
          "buffer too small returns -1 and clears");
}

static void test_slist_expect(void) {
    rb_curl_slist n1 = {"Connection: Keep-Alive", NULL};
    rb_curl_slist n2 = {"Expect:", NULL};
    rb_curl_slist n3 = {"expect: 100-continue", NULL};
    rb_curl_slist n4 = {"Expected: foo", NULL};

    check(rb_curl_slist_has_expect(NULL) == 0, "null slist");
    check(rb_curl_slist_has_expect(&n1) == 0, "no expect");
    check(rb_curl_slist_has_expect(&n4) == 0, "expected prefix not expect:");
    n1.next = &n2;
    check(rb_curl_slist_has_expect(&n1) == 1, "found Expect:");
    n1.next = &n3;
    check(rb_curl_slist_has_expect(&n1) == 1, "found case-insensitive expect:");
}

int main(void) {
    test_rewrite_matches();
    test_rewrite_skips();
    test_slist_expect();
    if (g_fails) {
        fprintf(stderr, "%d failed\n", g_fails);
        return 1;
    }
    return 0;
}
