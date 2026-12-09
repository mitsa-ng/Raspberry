package dev.raspberry.core;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import javax.net.ssl.X509TrustManager;

public final class CoreTest {
    private static int fails;

    private static final Attempt.Writer OK = new Attempt.Writer() {
        public boolean write() {
            return true;
        }
    };
    private static final String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    public static void main(String[] args) {
        pkce();
        callback();
        attempt();
        attemptCompletion();
        pendingExchange();
        rewrite();
        noticeRewrite();
        noticeMigration();
        descriptor();
        turkishLocale();
        pin();
        exchangeBody();
        sessionCookie();
        reauthState();
        browserPicker();
        bundledRootsAndTrust();
        serverList();
        signInText();
        if (fails != 0) {
            System.err.println("FAILED " + fails);
            System.exit(1);
        }
        System.out.println("ok");
    }

    private static void pkce() {
        String verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        check(Pkce.challenge(verifier).equals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"), "rfc7636");
        byte[] raw = B64Url.dec(verifier);
        check(raw != null && raw.length == 32, "verifier-len");
        Pkce p = Pkce.of(raw);
        check(p.verifier.equals(verifier), "verifier-roundtrip");
        check(p.challenge.equals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"), "challenge-of");
        check(B64Url.enc(new byte[32]).equals("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), "b64-zeros");
        boolean threw = false;
        try {
            Pkce.of(new byte[31]);
        } catch (IllegalArgumentException e) {
            threw = "pkce".equals(e.getMessage());
        }
        check(threw, "pkce-len");
    }

    private static void callback() {
        String ticket = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        String state = "abcdefghij123456";
        Callback ok = Callback.parseTarget("raspberry://auth?ticket=" + ticket + "&state=" + state);
        check(ok != null && ticket.equals(ok.ticket) && state.equals(ok.state) && ok.error == null, "cb-ok");
        check(Callback.parseTarget("raspberry://auth?state=" + state + "&ticket=" + ticket) != null, "cb-order");
        check(Callback.parseTarget("raspberry://auth?ticket=" + ticket + "&state=" + state + "&ticket=" + ticket) == null, "cb-dup");
        check(Callback.parseTarget("raspberry://auth?ticket=" + ticket + "&state=" + state + "&state=" + state) == null, "cb-dup-state");
        check(Callback.parseTarget("raspberry://auth?state=" + state) == null, "cb-missing-ticket");
        check(Callback.parseTarget("raspberry://other?state=abcdefghij123456") == null, "cb-path");
        check(Callback.parseTarget("raspberry://auth/extra?ticket=" + ticket + "&state=" + state) == null, "cb-path-extra");
        check(Callback.parseTarget("raspberry://auth?ticket=" + ticket + "&state=" + state + "&error=x") == null, "cb-both");
        check(Callback.parseTarget("raspberry://auth?ticket=" + ticket + "&state=" + state + "&x=1") == null, "cb-extra");
        String big = "raspberry://auth?ticket=" + ticket + "&state=" + state + "&error=" + repeat('a', 65);
        check(Callback.parseTarget(big) == null, "cb-oversize-error");
        Callback err = Callback.parseTarget("raspberry://auth?error=access_denied&state=" + pct(state));
        check(err != null && err.ticket == null && "access_denied".equals(err.error) && state.equals(err.state), "cb-error-encoded");
        check(Callback.parseTarget("raspberry://auth?ticket=" + ticket + "&state=%2") == null, "cb-bad-pct");
        check(Callback.parseTarget("raspberry://auth?ticket=" + ticket + "&state=%00aaaa") == null, "cb-nul");
        check(Callback.parseTarget("raspberry://auth?ticket=" + ticket + "&state=" + state + "#x") == null, "cb-fragment");
        String q = "ticket=" + ticket + "&state=" + state;
        check(Callback.parseTarget("raspberry://auth?" + q + "&" + q) == null, "cb-replay-query");
        check(Callback.parseTarget("raspberry://auth?ticket=" + repeat('A', 44) + "&state=" + state) == null, "cb-ticket-long");
        check(Callback.parseTarget("raspberry://auth?ticket=" + ticket + "&state=" + repeat('a', 15)) == null, "cb-state-short");
        check(Callback.parseTarget("raspberry://auth?ticket=" + ticket + "&state=" + repeat('a', 65)) == null, "cb-state-long");
    }

    private static void attempt() {
        Attempt a = new Attempt();
        String state = "abcdefghij123456";
        String other = "zzzzzzzzzzzzzzzz";
        String ticket = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        long t0 = 1_000L;
        int gen = a.begin(state, t0);
        check(gen != 0, "begin");
        check(new Attempt().begin(repeat('a', 65), t0) == 0, "begin-overlong");
        check(new Attempt().begin(repeat('a', 15), t0) == 0, "begin-short");
        check(a.begin(other, t0) == 0, "one-live");
        Callback wrong = Callback.parseTarget("raspberry://auth?ticket=" + ticket + "&state=" + other);
        check(onCallback(a, gen, wrong, t0) == Attempt.IGNORE, "wrong-state");
        check(a.live(gen, t0), "still-live");
        check(onCallback(a, gen + 1, callback(ticket, state), t0) == Attempt.IGNORE, "other-gen");
        check(a.live(gen, t0), "gen-isolated");
        check(onCallback(a, gen, callback(ticket, state), t0 + Attempt.LIMIT_NS) == Attempt.FAIL, "expiry");
        check(!a.live(gen, t0), "expired-dead");
        int gen2 = a.begin(state, t0);
        check(onCallback(a, gen, callback(ticket, state), t0) == Attempt.IGNORE, "old-gen-after-restart");
        check(onCallback(a, gen2, callback(ticket, state), t0) == Attempt.EXCHANGE, "exchange");
        Attempt.Exchange exchange = a.claimExchange(gen2, t0, true);
        check(exchange != null, "exchange-claimed");
        check(onCallback(a, gen2, callback(ticket, state), t0) == Attempt.IGNORE, "replay");
        check(a.commit(gen2, t0, OK), "commit");
        exchange.clear();
        check(onCallback(a, gen2, callback(ticket, state), t0) == Attempt.IGNORE, "replay-done");
        int gen3 = a.begin(state, t0);
        Callback denied = Callback.parseTarget("raspberry://auth?error=access_denied&state=" + state);
        check(onCallback(a, gen3, denied, t0) == Attempt.FAIL, "error-fails");
        check(onCallback(a, gen3, callback(ticket, state), t0) == Attempt.IGNORE, "no-auto-exchange");
        int gen4 = a.begin(other, t0);
        a.cancel(gen4);
        check(onCallback(a, gen4, Callback.parseTarget("raspberry://auth?ticket=" + ticket + "&state=" + other), t0) == Attempt.IGNORE, "cancel-ignores");
        check(a.begin(state, t0) != 0, "retry-after-cancel");
    }

    /**
     * Stale-completion cases: a cancelled or superseded generation must never write, a new one
     * must be unaffected, and a write that lands after the deadline must be refused.
     */
    private static void attemptCompletion() {
        String state = "abcdefghij123456";
        String ticket = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        long t0 = 1_000L;
        int[] writes = {0};
        Attempt.Writer count = new Attempt.Writer() {
            public boolean write() {
                writes[0]++;
                return true;
            }
        };

        // Cancelled between HTTP completion and the store: the store must not run.
        Attempt a = new Attempt();
        int g1 = a.begin(state, t0);
        check(!a.commit(g1, t0, count) && writes[0] == 0, "c-no-exchange-no-write");
        check(onCallback(a, g1, callback(ticket, state), t0) == Attempt.EXCHANGE, "c-exchange");
        check(!a.commit(g1, t0, count) && writes[0] == 0, "c-before-claim-no-write");
        a.cancel(g1);
        check(!a.commit(g1, t0, count) && writes[0] == 0, "c-cancel-no-write");
        check(a.claimExchange(g1, t0, true) == null, "c-cancel-no-claim");
        check(!a.live(g1, t0), "c-cancel-dead");

        // A newer generation owns the store: the old completion writes nothing and does not
        // clear or consume the new attempt.
        int g2 = a.begin(state, t0);
        check(g2 != 0 && g2 != g1, "c-next-gen");
        check(onCallback(a, g2, callback(ticket, state), t0) == Attempt.EXCHANGE, "c-next-exchange");
        Attempt.Exchange g2Exchange = a.claimExchange(g2, t0, true);
        check(g2Exchange != null, "c-next-claim");
        check(!a.commit(g1, t0, count) && writes[0] == 0, "c-old-gen-no-write");
        check(a.commit(g2, t0, count) && writes[0] == 1, "c-new-gen-write");
        check(!a.commit(g2, t0, count) && writes[0] == 1, "c-done-no-rewrite");
        g2Exchange.clear();

        // Accepted in time, stored after the deadline: refused.
        Attempt b = new Attempt();
        int g3 = b.begin(state, t0);
        check(onCallback(b, g3, callback(ticket, state), t0 + Attempt.LIMIT_NS - 1) == Attempt.EXCHANGE, "x-exchange");
        Attempt.Exchange g3Exchange = b.claimExchange(g3, t0 + Attempt.LIMIT_NS - 1, true);
        check(g3Exchange != null, "x-claim");
        check(!b.commit(g3, t0 + Attempt.LIMIT_NS, count) && writes[0] == 1, "x-expired-no-write");
        check(!b.live(g3, t0 + Attempt.LIMIT_NS), "x-expired-dead");
        g3Exchange.clear();

        // live() enforces the deadline itself.
        Attempt c = new Attempt();
        int g4 = c.begin(state, t0);
        check(c.live(g4, t0 + Attempt.LIMIT_NS - 1), "l-before-deadline");
        check(!c.live(g4, t0 + Attempt.LIMIT_NS), "l-at-deadline");
        check(c.begin(state, t0) != 0, "l-retry-after-expiry");

        // A throwing writer fails the attempt instead of reporting success.
        Attempt d = new Attempt();
        int g5 = d.begin(state, t0);
        check(onCallback(d, g5, callback(ticket, state), t0) == Attempt.EXCHANGE, "t-exchange");
        Attempt.Exchange g5Exchange = d.claimExchange(g5, t0, true);
        check(g5Exchange != null, "t-claim");
        boolean failedClosed = !d.commit(g5, t0, new Attempt.Writer() {
            public boolean write() {
                throw new IllegalStateException("write");
            }
        });
        check(failedClosed && !d.live(g5, t0), "t-throwing-fails");
        g5Exchange.clear();
    }

    private static void pendingExchange() {
        String state = "abcdefghij123456";
        String ticket = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        long t0 = 5_000L;

        // Callback arrives while backgrounded; retain it until the foreground gate claims it.
        Attempt a = new Attempt();
        int g1 = a.begin(state, t0);
        long received = t0 + 10;
        Callback cb = callback(ticket, state);
        Callback duplicate = callback(repeat('B', 43), state);
        check(onCallback(a, g1, cb, received) == Attempt.EXCHANGE, "p-stage");
        check(a.pending(g1), "p-pending");
        check(onCallback(a, g1, duplicate, received) == Attempt.IGNORE, "p-duplicate-pending");
        check(a.live(g1, received + 60_000_000_000L), "p-live-in-background");
        check(a.claimExchange(g1, received + 60_000_000_000L, false) == null, "p-background-no-claim");
        check(a.pending(g1), "p-background-retains");
        Attempt.Exchange queued = a.claimExchange(g1, received + 60_000_000_000L, true);
        check(queued != null, "p-foreground-claim");
        Attempt.Exchange once = a.claimExchange(g1, received + 60_000_000_000L, true);
        check(once == null, "p-only-one-claim");
        check(onCallback(a, g1, duplicate, received + 60_000_000_000L) == Attempt.IGNORE, "p-duplicate-after-claim");
        check(a.exchanging(g1), "p-exchanging");
        if (queued != null) {
            byte[] body = queued.body();
            check(body != null && new String(body).contains(ticket) && new String(body).contains(VERIFIER), "p-exchange-body");
            queued.clear();
            check(queued.body() == null, "p-clear");
            check(allZero(body), "p-body-erased");
        }

        // Simulates the activity already being resumed when the callback is accepted.
        Attempt b = new Attempt();
        int g2 = b.begin(state, t0);
        check(onCallback(b, g2, cb, received) == Attempt.EXCHANGE, "f-stage");
        Attempt.Exchange immediate = b.claimExchange(g2, received, true);
        check(immediate != null && b.claimExchange(g2, received, true) == null, "f-one-exchange");
        if (immediate != null) {
            immediate.clear();
        }

        // Ticket TTL starts at callback receipt and is capped by the original attempt deadline.
        Attempt expired = new Attempt();
        int g3 = expired.begin(state, t0);
        check(onCallback(expired, g3, cb, received) == Attempt.EXCHANGE, "e-stage");
        check(expired.claimExchange(g3, received + Attempt.TICKET_LIMIT_NS, false) == null, "e-ticket-expired");
        check(!expired.live(g3, received + Attempt.TICKET_LIMIT_NS), "e-dead");
        check(expired.begin(state, received + Attempt.TICKET_LIMIT_NS) != 0, "e-retry");

        Attempt capped = new Attempt();
        int g4 = capped.begin(state, t0);
        long nearAttemptDeadline = t0 + Attempt.LIMIT_NS - 1;
        check(onCallback(capped, g4, cb, nearAttemptDeadline) == Attempt.EXCHANGE, "e-attempt-stage");
        check(capped.claimExchange(g4, t0 + Attempt.LIMIT_NS, true) == null, "e-attempt-caps-ticket");

        // Cancellation/retry and stale generations erase queued data and cannot claim or commit.
        Attempt stale = new Attempt();
        int g5 = stale.begin(state, t0);
        check(onCallback(stale, g5, cb, received) == Attempt.EXCHANGE, "s-stage");
        stale.cancel(g5);
        int g6 = stale.begin(state, received);
        check(stale.claimExchange(g5, received, true) == null, "s-cancel-clears-ticket");
        check(onCallback(stale, g5, cb, received) == Attempt.IGNORE, "s-old-callback");
        check(onCallback(stale, g6, cb, received) == Attempt.EXCHANGE, "s-new-stage");
        Attempt.Exchange current = stale.claimExchange(g6, received, true);
        check(current != null, "s-new-claim");
        byte[] currentBody = current == null ? null : current.body();
        stale.cancel(g6);
        check(current != null && current.body() == null && allZero(currentBody), "s-cancel-erases-active");
        int[] writes = {0};
        check(!stale.commit(g6, received, new Attempt.Writer() {
            public boolean write() {
                writes[0]++;
                return true;
            }
        }) && writes[0] == 0, "s-cancel-no-store");
        check(!stale.commit(g5, received, new Attempt.Writer() {
            public boolean write() {
                writes[0]++;
                return true;
            }
        }) && writes[0] == 0, "s-stale-no-store");
        if (current != null) {
            current.clear();
        }

        // The callback TTL still applies after claim; an expired exchange cannot write.
        Attempt inFlight = new Attempt();
        int g7 = inFlight.begin(state, t0);
        long inFlightReceived = t0 + 1;
        check(onCallback(inFlight, g7, cb, inFlightReceived) == Attempt.EXCHANGE, "x-inflight-stage");
        Attempt.Exchange inFlightExchange = inFlight.claimExchange(g7, inFlightReceived, true);
        check(inFlightExchange != null, "x-inflight-claim");
        byte[] inFlightBody = inFlightExchange == null ? null : inFlightExchange.body();
        int[] expiredWrites = {0};
        check(!inFlight.commit(g7, inFlightReceived + Attempt.TICKET_LIMIT_NS, new Attempt.Writer() {
            public boolean write() {
                expiredWrites[0]++;
                return true;
            }
        }) && expiredWrites[0] == 0, "x-inflight-ticket-expired-no-write");
        check(inFlightExchange != null && inFlightExchange.body() == null && allZero(inFlightBody), "x-inflight-ticket-erased");
    }

    private static void rewrite() {
        Descriptor d = Descriptor.parse("{\"v\":1,\"host\":\"Ep.Example\",\"ports\":{\"443\":443}}");
        String raw = "https://event.play.naver.jp/web/a%2Fb?q=1%20#f%2F";
        check(WebRewrite.rewrite(raw, d).equals("https://ep.example/web/a%2Fb?q=1%20#f%2F"), "raw-parts");
        check(WebRewrite.rewrite("http://help2.line.me/x", d).equals("https://ep.example/x"), "http-to-https");
        check(WebRewrite.rewrite("https://event-alpha.play.naver.jp/x", d).equals("https://ep.example/x"), "event-alpha");
        check(WebRewrite.rewrite("https://event-rc.play.naver.jp/x", d).equals("https://ep.example/x"), "event-rc");
        check(WebRewrite.rewrite("https://EVENT.play.naver.jp/Ab", d).equals("https://ep.example/Ab"), "host-case");
        check(same("https://notevent.play.naver.jp/x", d), "not-event");
        check(same("https://event.play.naver.jp.evil.com/x", d), "suffix-trap");
        check(same("https://evil.com/event.play.naver.jp", d), "path-trap");
        check(same("https://user:pw@event.play.naver.jp/x", d), "userinfo");
        check(same("//event.play.naver.jp/x", d), "schemeless");
        check(same("ftp://event.play.naver.jp/x", d), "ftp");
        check(same("https://docs.google.com/viewer?url=https://event.play.naver.jp/a.pdf", d), "google");
        check(same("https://fapi.play.naver.jp/v4", d), "fapi");
        check(same("https://access.line.me/", d), "line-sdk");
        check(WebRewrite.rewrite("https://terms.play.naver.jp/a?b=c#d", d).equals("https://ep.example/a?b=c#d"), "terms");
        check(same("https://help2.line.me.evil.com/", d), "help-suffix");
        check(same("https://prefixhelp2.line.me/", d), "help-prefix");
        check(WebRewrite.rewrite("https://event.play.naver.jp", d).equals("https://ep.example"), "no-added-slash");
        check(WebRewrite.rewrite("https://event.play.naver.jp?x=%2F", d).equals("https://ep.example?x=%2F"), "query-only");
        check(WebRewrite.rewrite("https://lan3rd.line.me/v", d).equals("https://ep.example/v"), "lan3rd");
        check(WebRewrite.rewrite("https://notice2.line-beta.me/n", d).equals("https://ep.example/n"), "notice-beta");
        check(same("https://event.play.naver.jp%2eevil.com/", d), "encoded-dot");
        check(WebRewrite.rewrite(raw, null) == raw, "null-endpoint");
        Descriptor mapped = Descriptor.parse("{\"v\":1,\"host\":\"10.0.2.2\",\"ports\":{\"443\":8443}}");
        check(WebRewrite.rewrite("http://help2.line.me/a", mapped).equals("https://10.0.2.2:8443/a"), "mapped-port");
        String start = AuthUrl.start(d, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", AuthUrl.RETURN, "abcdefghij123456");
        check(start != null && start.startsWith("https://ep.example/auth/v1/discord/start?"), "start-host");
        check(start.indexOf(":443") < 0, "omit-443");
        check(start.indexOf("verifier") < 0, "no-verifier");
        check(start.indexOf("return=raspberry%3A%2F%2Fauth") > 0, "return-encoded");
        check(AuthUrl.RETURN.length() <= 64, "return-cap");
        check(Callback.parseTarget("RASPBERRY://auth?ticket=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&state=abcdefghij123456") == null, "cb-scheme-exact");
        check(Callback.parseTarget("raspberry://auth/?ticket=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&state=abcdefghij123456") == null, "cb-path-exact");
        check(AuthUrl.exchange(mapped).equals("https://10.0.2.2:8443/auth/v1/exchange"), "exchange-url");
        String challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        String ret = AuthUrl.RETURN;
        check(AuthUrl.start(d, challenge + "A", ret, "abcdefghij123456") == null, "start-challenge-long");
        check(AuthUrl.start(d, challenge.substring(1), ret, "abcdefghij123456") == null, "start-challenge-short");
        check(AuthUrl.start(d, challenge, ret, repeat('a', 15)) == null, "start-state-short");
        check(AuthUrl.start(d, challenge, ret, repeat('a', 65)) == null, "start-state-long");
        check(AuthUrl.start(d, challenge, ret, repeat('a', 64)) != null, "start-state-64");
        check(same("https://event.play.naver.jp:0/a%2F?q=1#f", d), "port-0");
        check(same("https://event.play.naver.jp:65536/a%2F?q=1#f", d), "port-65536");
        check(WebRewrite.rewrite("https://event.play.naver.jp:65535/a%2F?q=1%20#f", d).equals("https://ep.example/a%2F?q=1%20#f"), "port-65535");
    }

    private static void noticeRewrite() {
        Descriptor endpoint = Descriptor.parse("{\"v\":1,\"host\":\"Ep.Example\",\"ports\":{\"80\":8080,\"443\":8443}}");
        String raw = "https://lan3rd.line.me:443/v1/lineplay/android/a%2Fb?q=1%20#f%2F";
        NoticeRewrite.Route route = NoticeRewrite.route(raw, endpoint);
        check(route.routed(), "notice-api-target");
        check(route.url().equals("https://ep.example:8443/v1/lineplay/android/a%2Fb?q=1%20#f%2F"), "notice-raw-parts");
        check(!route.followsRedirects(), "notice-no-redirect");

        route = NoticeRewrite.route("http://play-static.line-scdn.net/img/read/notice/a%2Fb?q=%2F", endpoint);
        check(route.routed() && route.url().equals("http://ep.example:8080/img/read/notice/a%2Fb?q=%2F"), "notice-http-port");
        route = NoticeRewrite.route("https://fapi.play.naver.jp:443/v4/a", endpoint);
        check(route.routed() && route.url().equals("https://ep.example:8443/v4/a"), "notice-suffix-default-port");
        check(NoticeRewrite.route("https://fapi.play.naver.net/v4/a", endpoint).routed(), "notice-naver-net-family");
        check(NoticeRewrite.route("https://asset.line-apps.com/a", endpoint).routed(), "notice-line-apps-family");
        check(NoticeRewrite.route("https://sdk.line.naver.jp/a", endpoint).routed(), "notice-line-naver-family");
        String[] apexHosts = {
                "play.naver.jp", "play.naver.net", "line-scdn.net", "line-apps.com", "line.naver.jp"
        };
        for (String host : apexHosts) {
            route = NoticeRewrite.route("https://" + host + "/v1", endpoint);
            check(route.routed() && route.url().equals("https://ep.example:8443/v1"), "notice-apex-" + host);
            check(!NoticeRewrite.route("https://x" + host + "/v1", endpoint).routed(), "notice-prefix-trap-" + host);
            check(!NoticeRewrite.route("https://" + host + ".evil.example/v1", endpoint).routed(),
                    "notice-suffix-trap-" + host);
        }
        route = NoticeRewrite.route("https://LAN3RD.LINE.ME./v1", endpoint);
        check(route.routed() && route.url().equals("https://ep.example:8443/v1"), "notice-case-trailing-dot");
        route = NoticeRewrite.route("https://terms.line.me/v1", endpoint);
        check(route.routed(), "notice-exact-contract-host");
        route = NoticeRewrite.route("https://sdbx-terms3rd.line-apps.com/v1", endpoint);
        check(route.routed(), "notice-sdk-sandbox-host");

        route = NoticeRewrite.route("https://unrelated.example/a%2Fb?q=1%20#f%2F", null);
        check(!route.routed() && route.followsRedirects(), "notice-unrelated-no-config");
        check(route.url().equals("https://unrelated.example/a%2Fb?q=1%20#f%2F"), "notice-unrelated-raw");
        check(!NoticeRewrite.route("https://evil.line.me/v1", endpoint).routed(), "notice-no-line-me-suffix");
        check(!NoticeRewrite.route("https://fapi.play.naver.jp.evil.com/v1", endpoint).routed(), "notice-suffix-trap");
        check(!NoticeRewrite.route("http://127.0.0.1:8080/v1", endpoint).routed(), "notice-ip-unrelated");
        String ipv6 = "http://[2001:db8::1]:8080/a%2Fb?q=%2F";
        route = NoticeRewrite.route(ipv6, endpoint);
        check(!route.routed() && route.url().equals(ipv6), "notice-ipv6-unrelated-raw");

        route = NoticeRewrite.route("https://lan3rd.line.me/v1", Descriptor.parse("{\"v\":1,\"host\":\"lan3rd.line.me\"}"));
        check(route.routed() && route.url().equals("https://lan3rd.line.me/v1") && !route.followsRedirects(), "notice-same-authority-still-no-redirect");
        badNotice("https://lan3rd.line.me/v1", null, "notice-missing-config");
        badNotice("https://lan3rd.line.me:444/v1", endpoint, "notice-nondefault-port");
        badNotice("http://lan3rd.line.me:81/v1", endpoint, "notice-http-nondefault-port");
        badNotice("https://lan3rd.line.me:0/v1", endpoint, "notice-port-zero");
        badNotice("https://lan3rd.line.me:65536/v1", endpoint, "notice-port-overflow");
        badNotice("https://lan3rd.line.me:/v1", endpoint, "notice-port-empty");
        badNotice("https://lan3rd.line.me:bad/v1", endpoint, "notice-port-malformed");
        badNotice("https://user@lan3rd.line.me/v1", endpoint, "notice-userinfo");
        badNotice("https://lan3rd.line%2Eme/v1", endpoint, "notice-percent-host");
        badNotice("https://lan3rd.line.me/v1?bad=%2", endpoint, "notice-malformed-url");
        badNotice("https://lan3rd.line.me.evil.com:bad/v1", endpoint, "notice-malformed-unrelated");
        check(sameNotice("https://lan3rd.line.me:443/v1", null), "notice-target-fails-closed");
    }

    private static void noticeMigration() {
        String origin = "https://endpoint.example:8443";
        NoticeStore matching = new NoticeStore();
        matching.origin = origin;
        check(!migrate(origin, false, matching), "migration-match-skip");
        check(matching.calls.size() == 1 && matching.calls.get(0).equals("origin"), "migration-match-no-reset");
        check(matching.rows.containsKey("notification_pref") && matching.prefs.containsKey("notice_last_revision"),
                "migration-match-preserves-cache");

        NoticeStore first = new NoticeStore();
        first.origin = "https://old.example";
        check(migrate(origin, false, first), "migration-first-reset");
        check(first.calls.equals(Arrays.asList("origin", "db", "prefs", "marker")), "migration-marker-last");
        check(!first.rows.containsKey("notification_pref") && !first.rows.containsKey("notification_image"),
                "migration-clears-notice-tables");
        check("preserve".equals(first.rows.get("game_state")), "migration-preserves-other-table");
        check(!first.prefs.containsKey("notice_last_revision")
                        && !first.prefs.containsKey("board_request_timestamp_notice")
                        && !first.prefs.containsKey("notice_server_timestamp")
                        && !first.prefs.containsKey("notice_local_timestamp"),
                "migration-clears-exact-keys");
        check("preserve".equals(first.prefs.get("white_list"))
                        && "preserve".equals(first.prefs.get("other_pref")),
                "migration-preserves-other-preferences");
        check(origin.equals(first.origin), "migration-origin-written");

        NoticeStore prefFailure = new NoticeStore();
        prefFailure.origin = null;
        prefFailure.failPreferences = true;
        check(migrationFails(origin, false, prefFailure), "migration-pref-failure");
        check(prefFailure.origin == null && !prefFailure.calls.contains("marker"), "migration-no-marker-on-failure");
        prefFailure.failPreferences = false;
        check(migrate(origin, false, prefFailure), "migration-retries-without-marker");
        check(origin.equals(prefFailure.origin), "migration-retry-marker");

        NoticeStore databaseFailure = new NoticeStore();
        databaseFailure.origin = "https://old.example";
        Map<String, String> originalPreferences = new HashMap<>(databaseFailure.prefs);
        databaseFailure.failDatabase = true;
        check(migrationFails(origin, false, databaseFailure), "migration-db-failure");
        check(databaseFailure.prefs.equals(originalPreferences)
                        && "https://old.example".equals(databaseFailure.origin),
                "migration-db-failure-preserves-preferences-and-marker");
        check(databaseFailure.calls.equals(Arrays.asList("origin", "db")),
                "migration-db-failure-stops-before-preferences");

        NoticeStore markerFailure = new NoticeStore();
        markerFailure.origin = "https://old.example";
        markerFailure.failMarker = true;
        check(migrationFails(origin, false, markerFailure), "migration-marker-failure");
        check(origin.equals(markerFailure.origin), "migration-marker-failure-memory-value");
        markerFailure.failMarker = false;
        check(migrate(origin, true, markerFailure), "migration-force-retry-after-marker-failure");
        check(markerFailure.calls.get(markerFailure.calls.size() - 3).equals("db")
                        && markerFailure.calls.get(markerFailure.calls.size() - 2).equals("prefs")
                        && markerFailure.calls.get(markerFailure.calls.size() - 1).equals("marker"),
                "migration-forced-reset-order");
    }

    private static boolean migrate(String origin, boolean retry, NoticeStore store) {
        try {
            return NoticeMigration.prepare(origin, retry, store);
        } catch (IOException e) {
            check(false, "migration-unexpected-failure");
            return false;
        }
    }

    private static boolean migrationFails(String origin, boolean retry, NoticeStore store) {
        try {
            NoticeMigration.prepare(origin, retry, store);
            return false;
        } catch (IOException e) {
            return true;
        }
    }

    private static final class NoticeStore implements NoticeMigration.Store {
        String origin;
        boolean failPreferences;
        boolean failDatabase;
        boolean failMarker;
        final ArrayList<String> calls = new ArrayList<>();
        final Map<String, String> rows = new HashMap<>();
        final Map<String, String> prefs = new HashMap<>();

        NoticeStore() {
            rows.put("notification_pref", "cached notice");
            rows.put("notification_image", "cached banner");
            rows.put("game_state", "preserve");
            prefs.put("notice_last_revision", "old");
            prefs.put("board_request_timestamp_notice", "old");
            prefs.put("notice_server_timestamp", "old");
            prefs.put("notice_local_timestamp", "old");
            prefs.put("white_list", "preserve");
            prefs.put("other_pref", "preserve");
        }

        public String origin() {
            calls.add("origin");
            return origin;
        }

        public void clearTables(String database, String[] tables) throws IOException {
            calls.add("db");
            if (!NoticeMigration.DATABASE.equals(database)
                    || !Arrays.equals(tables, new String[] {"notification_pref", "notification_image"})) {
                throw new IOException("wrong table scope");
            }
            if (failDatabase) {
                throw new IOException("database reset failed");
            }
            for (String table : tables) {
                rows.remove(table);
            }
        }

        public void removePreferences(String preferences, String[] keys) throws IOException {
            calls.add("prefs");
            if (!NoticeMigration.PREFERENCES.equals(preferences)
                    || !Arrays.equals(keys, new String[] {
                            "notice_last_revision", "board_request_timestamp_notice",
                            "notice_server_timestamp", "notice_local_timestamp"})) {
                throw new IOException("wrong preference scope");
            }
            for (String key : keys) {
                prefs.remove(key);
            }
            if (failPreferences) {
                throw new IOException("preference commit failed");
            }
        }

        public void writeOrigin(String value) throws IOException {
            calls.add("marker");
            origin = value;
            if (failMarker) {
                throw new IOException("marker commit failed");
            }
        }
    }

    private static void descriptor() {
        Descriptor d = Descriptor.parse("{\"v\":1,\"host\":\"Cherry.Example\",\"note\":\"supersecretvalue\"}");
        check(d.host().equals("cherry.example"), "host-lower");
        check(d.cdn().equals(""), "cdn-default-empty");
        Descriptor withCdn = Descriptor.parse("{\"v\":1,\"host\":\"Cherry.Example\",\"cdn\":\"CDN.Example.ORG\"}");
        check(withCdn.cdn().equals("cdn.example.org"), "cdn-lower");
        check(d.port(80) == 80 && d.port(443) == 443 && d.port(10000) == 10000 && d.port(10123) == 10123, "identity");
        check(!d.toString().contains("supersecretvalue"), "no-secret-tostring");
        int[] ports = d.nativePorts();
        check(ports.length == 4 && ports[0] == 80 && ports[1] == 443 && ports[2] == 10000 && ports[3] == 10123, "jni-order");
        Descriptor one = Descriptor.parse("{\"v\":1,\"host\":\"10.0.2.2\",\"ports\":{\"80\":8080}}");
        check(one.port(80) == 8080 && one.port(443) == 443, "partial-ports");
        bad("{\"v\":1,\"host\":\"h.example\",\"token\":\"supersecretvalue\",\"v\":1}", "dup");
        bad("{\"v\":2,\"token\":\"supersecretvalue\"}", "v");
        bad("{\"v\":1,\"host\":\"192.168.001.1\"}", "leading-zero");
        bad("{\"v\":1,\"host\":\"0x7f.0.0.1\"}", "hex-ip");
        bad("{\"v\":1,\"host\":\"127.1\"}", "short-ip");
        bad("{\"v\":1,\"host\":\"198.18.0.1\"}", "reserved-marker");
        bad("{\"v\":1,\"host\":\"h.example\"} trailing", "trailing");
        bad("{\"v\":1,\"host\":\"h.example\",\"ports\":{\"443\":0}}", "port0");
        bad("{\"v\":1,\"host\":\"h.example\",\"ports\":{\"443\":65536}}", "port-hi");
        bad("{\"v\":1,\"host\":\"h.example\",\"ports\":{\"22\":22}}", "port-key");
        bad("{\"v\":1}", "missing-host");
        bad("", "empty");
        bad("{\"v\":1,\"host\":\"user@h.example\"}", "host-userinfo");
        bad("{\"v\":1,\"host\":\"h.example\",\"cdn\":\"\"}", "cdn-empty");
        bad("{\"v\":1,\"host\":\"h.example\",\"cdn\":null}", "cdn-null");
        bad("{\"v\":1,\"host\":\"h.example\",\"cdn\":123}", "cdn-num");
        bad("{\"v\":1,\"host\":\"h.example\",\"cdn\":\"203.0.113.10\"}", "cdn-ip");
        bad("{\"v\":1,\"host\":\"h.example\",\"cdn\":\"198.18.0.1\"}", "cdn-marker");
        bad("{\"v\":1,\"host\":\"h.example\",\"cdn\":\"cdn.example.\"}", "cdn-dot");
        bad("{\"v\":1,\"host\":\"h.example\",\"cdn\":\"https://cdn.example\"}", "cdn-url");
        bad("{\"v\":1,\"host\":\"h.example\",\"cdn\":\"play-static.line-scdn.net\"}", "cdn-line-static");
        bad("{\"v\":1,\"host\":\"h.example\",\"cdn\":\"obs.line-apps.com\"}", "cdn-line-obs");
        bad("{\"v\":1,\"host\":\"h.example\",\"cdn\":\"lan3rd.line.me\"}", "cdn-line-exact");
        check(message("{\"v\":2,\"token\":\"supersecretvalue\"}").indexOf("supersecretvalue") < 0, "error-leak");
    }

    private static void turkishLocale() {
        Locale original = Locale.getDefault();
        try {
            Locale.setDefault(new Locale("tr", "TR"));
            Descriptor d = Descriptor.parse("{\"v\":1,\"host\":\"ASCII.EXAMPLE\",\"cdn\":\"CDN.ASCII.EXAMPLE\"}");
            check(d.host().equals("ascii.example") && d.cdn().equals("cdn.ascii.example"), "host-turkish");
            check(WebRewrite.rewrite("https://NOTICE2.LINE.ME/Ab%2F?q=I%20#f%2F", d).equals("https://ascii.example/Ab%2F?q=I%20#f%2F"), "rewrite-turkish");
            NoticeRewrite.Route route = NoticeRewrite.route("HTTPS://PLAY.NAVER.JP./v1", d);
            check(route.routed() && route.url().equals("HTTPS://ascii.example/v1"), "notice-turkish");
        } finally {
            Locale.setDefault(original);
        }
    }

    private static void pin() {
        String hex = "0123456789abcdef0123456789ABCDEF0123456789abcdef0123456789abcdef";
        byte[] a = HexPin.parse(hex);
        byte[] b = HexPin.parse("  " + hex.toLowerCase() + "\n");
        check(a != null && a.length == 32 && HexPin.eq(a, b), "pin-eq");
        check(HexPin.parse("   ") == null, "pin-blank");
        boolean threw = false;
        try {
            HexPin.parse("supersecretvalue");
        } catch (IllegalArgumentException e) {
            threw = "pin".equals(e.getMessage()) && e.getMessage().indexOf("supersecret") < 0;
        }
        check(threw, "pin-invalid");
        check(PinPolicy.accept(true, true, a, b), "pin-policy");
        check(!PinPolicy.accept(false, true, a, b), "pin-policy-trust");
        check(!PinPolicy.accept(true, false, a, b), "pin-policy-host");
        check(!PinPolicy.accept(true, true, a, new byte[32]), "pin-policy-mismatch");
        check(!PinPolicy.accept(true, true, a, null), "pin-policy-null");
    }

    private static void exchangeBody() {
        String uuid = "550e8400-e29b-41d4-a716-446655440000";
        check(uuid.equals(Json.uniqueCode("{\"uniqueCode\":\"" + uuid + "\",\"aid\":\"0\",\"new\":true}")), "code");
        check(Json.uniqueCode("{\"uniqueCode\":\"" + uuid + "\",\"uniqueCode\":\"" + uuid + "\"}") == null, "code-dup");
        check(Json.uniqueCode("{\"uniqueCode\":\"NOT-A-UUID\"}") == null, "code-shape");
        check(Json.uniqueCode("{\"error\":\"invalid_ticket\"}") == null, "code-error");
        check(UuidShape.ok(uuid) && !UuidShape.ok(uuid.toUpperCase()) && !UuidShape.ok(""), "uuid-shape");
    }

    private static void sessionCookie() {
        File dir = null;
        File cookie = null;
        File nested = null;
        File sibling = null;
        try {
            dir = Files.createTempDirectory("raspberry-session-cookie-").toFile();
            cookie = new File(dir, "avcookie.na");
            sibling = new File(dir, "unrelated.pref");
            writeFile(sibling);
            check(SessionCookie.clear(dir), "cookie-missing");
            check(sibling.isFile(), "cookie-missing-preserves-sibling");

            writeFile(cookie);
            check(SessionCookie.clear(dir) && !cookie.exists(), "cookie-file-removed");
            check(sibling.isFile(), "cookie-removal-preserves-sibling");

            check(cookie.mkdir(), "cookie-directory-create");
            nested = new File(cookie, "keep");
            writeFile(nested);
            check(!SessionCookie.clear(dir), "cookie-directory-refused");
            check(cookie.isDirectory() && nested.isFile() && sibling.isFile(), "cookie-directory-untouched");
        } catch (Exception e) {
            check(false, "cookie-test-io");
        } finally {
            if (nested != null) {
                nested.delete();
            }
            if (cookie != null) {
                cookie.delete();
            }
            if (sibling != null) {
                sibling.delete();
            }
            if (dir != null) {
                dir.delete();
            }
        }
    }

    private static void reauthState() {
        check(ReauthState.validReason(ReauthState.REASON_LOGOUT), "reauth-reason-logout");
        check(ReauthState.validReason(ReauthState.REASON_DELETE_AVATAR), "reauth-reason-delete");
        check(ReauthState.validReason(ReauthState.REASON_CHECK_SESSION_404), "reauth-reason-404");
        check(ReauthState.validReason(ReauthState.REASON_GUEST_400), "reauth-reason-400");
        check(!ReauthState.validReason(0), "reauth-reason-0");
        check(!ReauthState.validReason(-1), "reauth-reason-neg");
        check(!ReauthState.validReason(5), "reauth-reason-5");
        check(!ReauthState.validReason(99), "reauth-reason-99");

        ReauthState state = new ReauthState();
        check(state.currentEpoch() == 0 && !state.isRequired() && !state.isCleanupVerified(), "reauth-init");
        check(state.canStartAuth(), "reauth-init-can-start");
        check(state.canCommit(0) && !state.canCommit(1), "reauth-init-commit");
        check(!state.completeReauth(0), "reauth-init-no-complete");

        check(!state.beginReset(0, ReauthState.REASON_LOGOUT), "reauth-epoch-0-rejected");
        check(!state.beginReset(-5, ReauthState.REASON_LOGOUT), "reauth-epoch-neg-rejected");
        check(!state.beginReset(1, 0), "reauth-bad-reason-0");
        check(!state.beginReset(1, 5), "reauth-bad-reason-5");
        check(state.currentEpoch() == 0 && !state.isRequired(), "reauth-invalid-preserves-init");

        check(state.beginReset(1, ReauthState.REASON_LOGOUT), "reauth-reset-1");
        check(state.currentEpoch() == 1 && state.isRequired() && !state.isCleanupVerified(), "reauth-reset-1-latched");
        check(!state.canStartAuth(), "reauth-blocks-before-cleanup");
        check(!state.canCommit(0), "reauth-fences-epoch-0");
        check(state.canCommit(1), "reauth-allows-epoch-1");
        check(!state.completeReauth(1), "reauth-refuses-unverified-cleanup");

        check(!state.beginReset(1, ReauthState.REASON_DELETE_AVATAR), "reauth-duplicate-epoch-ignored");
        check(!state.beginReset(0, ReauthState.REASON_LOGOUT), "reauth-stale-epoch-ignored");
        check(!state.markCleanupResult(2, true), "reauth-cleanup-wrong-epoch");
        check(!state.markCleanupResult(0, true), "reauth-cleanup-zero-epoch");
        check(!state.canStartAuth(), "reauth-still-blocked");

        check(state.markCleanupResult(1, false), "reauth-cleanup-false-recorded");
        check(!state.isCleanupVerified() && !state.canStartAuth(), "reauth-cleanup-false-blocks");
        check(!state.completeReauth(1), "reauth-cleanup-false-no-complete");

        check(state.markCleanupResult(1, true), "reauth-cleanup-true");
        check(state.isCleanupVerified() && state.canStartAuth(), "reauth-cleanup-unblocks");
        check(!state.completeReauth(0), "reauth-complete-wrong-epoch");
        check(state.isRequired(), "reauth-still-required-after-mismatch");

        // Repeated reset idempotence: reset 2 invalidates reset 1's cleanup and exchange.
        check(state.beginReset(2, ReauthState.REASON_CHECK_SESSION_404), "reauth-reset-2");
        check(state.currentEpoch() == 2 && state.isRequired() && !state.isCleanupVerified(), "reauth-reset-2-clears-cleanup");
        check(!state.canStartAuth(), "reauth-reset-2-blocks-start");
        check(!state.canCommit(1), "reauth-reset-2-fences-1");
        check(!state.markCleanupResult(1, true), "reauth-late-cleanup-1-ignored");
        check(!state.isCleanupVerified(), "reauth-late-cleanup-1-no-effect");
        check(state.markCleanupResult(2, true), "reauth-cleanup-2");
        check(!state.completeReauth(1), "reauth-complete-1-refused-after-2");
        check(state.completeReauth(2), "reauth-complete-2");
        check(!state.isRequired(), "reauth-cleared-after-complete");
        check(!state.completeReauth(2), "reauth-complete-once-only");

        // Subsequent reset after completion advances monotonically.
        check(state.beginReset(5, ReauthState.REASON_GUEST_400), "reauth-reset-5");
        check(state.currentEpoch() == 5 && state.isRequired() && !state.isCleanupVerified(), "reauth-reset-5-state");
        check(!state.canCommit(2), "reauth-reset-5-fences-2");
        check(!state.markCleanupResult(2, true), "reauth-late-cleanup-2-ignored");

        // Attempt + ReauthState race fencing: old attempt cannot store after reset.
        ReauthState race = new ReauthState();
        race.beginReset(1, ReauthState.REASON_LOGOUT);
        race.markCleanupResult(1, true);
        long capturedEpoch = race.currentEpoch();
        Attempt attempt = new Attempt();
        int gen = attempt.begin("abcdefghij123456", 1_000L);
        check(attempt.onCallback(gen, callback("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "abcdefghij123456"), VERIFIER, 1_000L) == Attempt.EXCHANGE, "reauth-race-cb");
        check(attempt.claimExchange(gen, 1_000L, true) != null, "reauth-race-claim");
        check(race.beginReset(2, ReauthState.REASON_CHECK_SESSION_404), "reauth-race-reset-2");
        int[] raceWrites = {0};
        boolean committed = attempt.commit(gen, 1_000L, new Attempt.Writer() {
            public boolean write() {
                if (!race.canCommit(capturedEpoch)) {
                    return false;
                }
                raceWrites[0]++;
                return true;
            }
        });
        check(!committed && raceWrites[0] == 0, "reauth-race-fenced-write");

        // Narrow cleanup tests with fake AuthStore.
        check(!ReauthState.clearNarrowly(null), "narrow-null-store");

        FakeAuthStore cookieFails = new FakeAuthStore();
        cookieFails.failCookie = true;
        check(!ReauthState.clearNarrowly(cookieFails), "narrow-cookie-fail");
        check(cookieFails.cookieCalls == 1 && cookieFails.prefsCalls == 1, "narrow-cookie-fail-still-checks-both");
        check("keep".equals(cookieFails.prefs.get("notice_last_revision"))
                && "keep".equals(cookieFails.prefs.get("endpoint_override")), "narrow-cookie-fail-preserves-unrelated");

        FakeAuthStore prefsFail = new FakeAuthStore();
        prefsFail.failPrefs = true;
        check(!ReauthState.clearNarrowly(prefsFail), "narrow-prefs-fail");
        check(prefsFail.cookieCalls == 1 && prefsFail.prefsCalls == 1, "narrow-prefs-fail-calls-both");

        FakeAuthStore cleanOk = new FakeAuthStore();
        check(ReauthState.clearNarrowly(cleanOk), "narrow-both-ok");
        check(!cleanOk.cookiePresent, "narrow-cookie-cleared");
        check(cleanOk.siblingCookiePresent, "narrow-sibling-file-preserved");
        check(!cleanOk.prefs.containsKey("uuid")
                && !cleanOk.prefs.containsKey("raspberry.discord")
                && !cleanOk.prefs.containsKey("raspberry.discord.origin"), "narrow-auth-prefs-cleared");
        check("keep".equals(cleanOk.prefs.get("notice_last_revision"))
                && "keep".equals(cleanOk.prefs.get("endpoint_override"))
                && "keep".equals(cleanOk.prefs.get("game_setting")), "narrow-unrelated-prefs-preserved");
    }

    private static final class FakeAuthStore implements ReauthState.AuthStore {
        boolean cookiePresent = true;
        boolean siblingCookiePresent = true;
        boolean failCookie;
        boolean failPrefs;
        int cookieCalls;
        int prefsCalls;
        final Map<String, String> prefs = new HashMap<>();

        FakeAuthStore() {
            prefs.put("uuid", "550e8400-e29b-41d4-a716-446655440000");
            prefs.put("raspberry.discord", "true");
            prefs.put("raspberry.discord.origin", "https://cherry.example");
            prefs.put("notice_last_revision", "keep");
            prefs.put("endpoint_override", "keep");
            prefs.put("game_setting", "keep");
        }

        public boolean clearCookie() {
            cookieCalls++;
            if (failCookie) {
                return false;
            }
            cookiePresent = false;
            return true;
        }

        public boolean clearPrefsAndVerify() {
            prefsCalls++;
            if (failPrefs) {
                return false;
            }
            prefs.remove("uuid");
            prefs.remove("raspberry.discord");
            prefs.remove("raspberry.discord.origin");
            return !prefs.containsKey("uuid")
                    && !prefs.containsKey("raspberry.discord")
                    && !prefs.containsKey("raspberry.discord.origin");
        }
    }

    private static void writeFile(File file) throws IOException {
        FileOutputStream out = new FileOutputStream(file);
        try {
            out.write(1);
        } finally {
            out.close();
        }
    }

    private static Callback callback(String ticket, String state) {
        return Callback.parseTarget("raspberry://auth?ticket=" + ticket + "&state=" + state);
    }

    private static int onCallback(Attempt attempt, int gen, Callback callback, long now) {
        return attempt.onCallback(gen, callback, VERIFIER, now);
    }

    private static void browserPicker() {
        check(BrowserPicker.pick(null, null) == null, "bp-null");
        check(BrowserPicker.pick("com.android.chrome", new ArrayList<String>()) == null, "bp-empty");
        check(BrowserPicker.pick("android", Arrays.asList(null, "", "  ", "android")) == null, "bp-invalid-only");

        // Default browser supports Custom Tabs -> respect user's default (even if Chrome is also installed).
        check("org.mozilla.firefox".equals(BrowserPicker.pick(
                "org.mozilla.firefox",
                Arrays.asList("com.android.chrome", "org.mozilla.firefox"))), "bp-respect-default");
        check("com.custom.browser".equals(BrowserPicker.pick(
                "com.custom.browser",
                Arrays.asList("com.android.chrome", "com.custom.browser"))), "bp-respect-custom-default");

        // Default is a WebView-only browser (not in Custom Tabs list) -> prefer Chrome over unknown CT browsers.
        check("com.android.chrome".equals(BrowserPicker.pick(
                "org.lineageos.jelly",
                Arrays.asList("com.other.ct", "com.brave.browser", "com.android.chrome"))), "bp-prefer-chrome");
        check("com.android.chrome".equals(BrowserPicker.pick(
                "com.mmbox.xbrowser",
                Arrays.asList("com.sec.android.app.sbrowser", "com.android.chrome"))), "bp-prefer-chrome-over-sbrowser");
        check("com.sec.android.app.sbrowser".equals(BrowserPicker.pick(
                "android",
                Arrays.asList("com.other.ct", "org.mozilla.firefox", "com.sec.android.app.sbrowser"))), "bp-prefer-sbrowser");
        check("org.mozilla.firefox".equals(BrowserPicker.pick(
                null,
                Arrays.asList("com.other.ct", "com.brave.browser", "org.mozilla.firefox"))), "bp-prefer-firefox");

        // No well-known browser, but a Custom Tabs browser exists -> pick first valid CT browser.
        check("com.other.ct".equals(BrowserPicker.pick(
                "org.lineageos.jelly",
                Arrays.asList("android", "", "com.other.ct", "com.second.ct"))), "bp-first-ct");
    }

    private static void bundledRootsAndTrust() {
        try {
            List<BundledRoots.Root> roots = BundledRoots.roots();
            check(roots.size() == 8, "br-count");
            Set<String> aliases = new HashSet<String>();
            Set<String> bundledShas = new HashSet<String>();
            Map<String, X509Certificate> parsed = new HashMap<String, X509Certificate>();
            for (BundledRoots.Root r : roots) {
                check(aliases.add(r.alias), "br-unique-alias-" + r.alias);
                bundledShas.add(r.sha256);
                X509Certificate cert = BundledRoots.parseAndVerify(r);
                cert.verify(cert.getPublicKey());
                cert.checkValidity();
                check(cert.getBasicConstraints() >= 0, "br-ca-" + r.alias);
                check(cert.getSubjectX500Principal().equals(cert.getIssuerX500Principal()), "br-self-" + r.alias);
                byte[] digest = MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
                check(HexPin.eq(digest, HexPin.parse(r.sha256)), "br-sha-" + r.alias);
                parsed.put(r.alias, cert);
            }
            check(aliases.contains("isrg-root-x1"), "br-has-x1");
            check(aliases.contains("isrg-root-x2"), "br-has-x2");
            check(aliases.contains("isrg-root-yr"), "br-has-yr");
            check(aliases.contains("isrg-root-ye"), "br-has-ye");
            check(aliases.contains("gts-root-r1"), "br-has-r1");
            check(aliases.contains("gts-root-r2"), "br-has-r2");
            check(aliases.contains("gts-root-r3"), "br-has-r3");
            check(aliases.contains("gts-root-r4"), "br-has-r4");

            KeyStore ks = BundledRoots.keyStore();
            for (String a : aliases) {
                check(ks.isCertificateEntry(a), "br-ks-" + a);
            }

            // Tampered SHA-256 must fail closed.
            BundledRoots.Root x1 = roots.get(0);
            String badSha = (x1.sha256.charAt(0) == '0' ? "1" : "0") + x1.sha256.substring(1);
            boolean threw = false;
            try {
                BundledRoots.parseAndVerify(new BundledRoots.Root(x1.alias, badSha, x1.pem));
            } catch (CertificateException e) {
                threw = true;
            }
            check(threw, "br-tampered-sha");

            threw = false;
            try {
                BundledRoots.keyStore(new BundledRoots.Root[0]);
            } catch (CertificateException e) {
                threw = true;
            }
            check(threw, "br-empty-ks");

            // CombinedTrustManager null checks.
            final X509TrustManager systemTm = BundledRoots.systemTrustManager();
            final X509TrustManager bundledTm = BundledRoots.trustManager();
            check(bundledTm.getAcceptedIssuers().length == 8, "br-tm-issuers");

            threw = false;
            try {
                new CombinedTrustManager(null, bundledTm);
            } catch (IllegalArgumentException e) {
                threw = true;
            }
            check(threw, "ctm-null-primary");
            threw = false;
            try {
                new CombinedTrustManager(systemTm, null);
            } catch (IllegalArgumentException e) {
                threw = true;
            }
            check(threw, "ctm-null-fallback");

            final X509Certificate x1Cert = parsed.get("isrg-root-x1");
            final X509Certificate r1Cert = parsed.get("gts-root-r1");
            final X509Certificate yrCert = parsed.get("isrg-root-yr");
            final X509Certificate yeCert = parsed.get("isrg-root-ye");
            final X509Certificate[] x1Chain = new X509Certificate[] {x1Cert};

            // Client auth must always be rejected.
            CombinedTrustManager realCombined = new CombinedTrustManager(systemTm, bundledTm);
            threw = false;
            try {
                realCombined.checkClientTrusted(x1Chain, "RSA");
            } catch (CertificateException e) {
                threw = true;
            }
            check(threw, "ctm-client-reject");

            // Empty / invalid chain rejected.
            threw = false;
            try {
                realCombined.checkServerTrusted(new X509Certificate[0], "RSA");
            } catch (CertificateException e) {
                threw = true;
            }
            check(threw, "ctm-empty-chain");
            threw = false;
            try {
                realCombined.checkServerTrusted(x1Chain, "");
            } catch (CertificateException e) {
                threw = true;
            }
            check(threw, "ctm-empty-authtype");

            // Primary-first ordering: when primary accepts, fallback must not be called.
            final int[] counts = new int[2];
            X509TrustManager acceptPrimary = new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] c, String a) throws CertificateException {
                    throw new CertificateException("no");
                }
                public void checkServerTrusted(X509Certificate[] c, String a) {
                    counts[0]++;
                }
                public X509Certificate[] getAcceptedIssuers() {
                    return new X509Certificate[] {x1Cert};
                }
            };
            X509TrustManager countingFallback = new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] c, String a) throws CertificateException {
                    throw new CertificateException("no");
                }
                public void checkServerTrusted(X509Certificate[] c, String a) {
                    counts[1]++;
                }
                public X509Certificate[] getAcceptedIssuers() {
                    return new X509Certificate[] {r1Cert};
                }
            };
            CombinedTrustManager orderTm = new CombinedTrustManager(acceptPrimary, countingFallback);
            orderTm.checkServerTrusted(x1Chain, "RSA");
            check(counts[0] == 1 && counts[1] == 0, "ctm-primary-first");
            check(orderTm.getAcceptedIssuers().length == 2, "ctm-union-issuers");

            // Simulated Android 6.0/7.0: primary rejects all, fallback trusts bundled roots only.
            X509TrustManager rejectAll = new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] c, String a) throws CertificateException {
                    throw new CertificateException("primary-client");
                }
                public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {
                    throw new CertificateException("primary-untrusted");
                }
                public X509Certificate[] getAcceptedIssuers() {
                    return null;
                }
            };
            CombinedTrustManager oldAndroidTm = new CombinedTrustManager(rejectAll, bundledTm);
            oldAndroidTm.checkServerTrusted(new X509Certificate[] {x1Cert}, "RSA");
            oldAndroidTm.checkServerTrusted(new X509Certificate[] {r1Cert}, "RSA");
            oldAndroidTm.checkServerTrusted(new X509Certificate[] {yrCert}, "RSA");
            oldAndroidTm.checkServerTrusted(new X509Certificate[] {yeCert}, "ECDHE_ECDSA");
            check(oldAndroidTm.getAcceptedIssuers().length == 8, "ctm-null-primary-issuers");

            // Find an unrelated system root NOT in BundledRoots to prove:
            // (a) bundledTm rejects it (not trust-all),
            // (b) oldAndroidTm rejects it and rethrows primaryErr with suppressed fallbackErr,
            // (c) realCombined accepts it via systemTm (never replaces system store).
            X509Certificate unrelated = null;
            for (X509Certificate sys : systemTm.getAcceptedIssuers()) {
                byte[] d = MessageDigest.getInstance("SHA-256").digest(sys.getEncoded());
                String hex = toLowerHex(d);
                if (!bundledShas.contains(hex)) {
                    try {
                        sys.checkValidity();
                        unrelated = sys;
                        break;
                    } catch (CertificateException ignored) {
                        // skip expired system root
                    }
                }
            }
            check(unrelated != null, "ctm-found-unrelated-sys");
            if (unrelated != null) {
                X509Certificate[] uChain = new X509Certificate[] {unrelated};
                String alg = unrelated.getPublicKey().getAlgorithm().equals("EC") ? "ECDHE_ECDSA" : "RSA";
                threw = false;
                try {
                    bundledTm.checkServerTrusted(uChain, alg);
                } catch (CertificateException e) {
                    threw = true;
                }
                check(threw, "ctm-bundled-rejects-unrelated");

                threw = false;
                try {
                    oldAndroidTm.checkServerTrusted(uChain, alg);
                } catch (CertificateException e) {
                    threw = "primary-untrusted".equals(e.getMessage()) && e.getSuppressed().length == 1;
                }
                check(threw, "ctm-both-reject-keeps-primary");

                realCombined.checkServerTrusted(uChain, alg);
                check(true, "ctm-system-still-trusted");
            }

            // HostChainChecker ordering, fallback, and verifyLeafPin.
            final int[] hostCounts = new int[2];
            CombinedTrustManager.HostChainChecker okPrimaryHost = new CombinedTrustManager.HostChainChecker() {
                public List<X509Certificate> checkServerTrusted(X509Certificate[] c, String a, String h) {
                    hostCounts[0]++;
                    return Collections.singletonList(c[0]);
                }
            };
            CombinedTrustManager.HostChainChecker failPrimaryHost = new CombinedTrustManager.HostChainChecker() {
                public List<X509Certificate> checkServerTrusted(X509Certificate[] c, String a, String h)
                        throws CertificateException {
                    hostCounts[0]++;
                    throw new CertificateException("host-primary-fail");
                }
            };
            CombinedTrustManager.HostChainChecker okFallbackHost = new CombinedTrustManager.HostChainChecker() {
                public List<X509Certificate> checkServerTrusted(X509Certificate[] c, String a, String h) {
                    hostCounts[1]++;
                    return Collections.singletonList(c[0]);
                }
            };
            CombinedTrustManager.HostChainChecker failFallbackHost = new CombinedTrustManager.HostChainChecker() {
                public List<X509Certificate> checkServerTrusted(X509Certificate[] c, String a, String h)
                        throws CertificateException {
                    hostCounts[1]++;
                    throw new CertificateException("host-fallback-fail");
                }
            };

            List<X509Certificate> res1 = CombinedTrustManager.checkServerTrustedWithHost(
                    x1Chain, "RSA", "cherry.example.org", okPrimaryHost, okFallbackHost);
            check(res1.size() == 1 && res1.get(0) == x1Cert && hostCounts[0] == 1 && hostCounts[1] == 0,
                    "ctm-host-primary-first");

            List<X509Certificate> res2 = CombinedTrustManager.checkServerTrustedWithHost(
                    x1Chain, "RSA", "cherry.example.org", failPrimaryHost, okFallbackHost);
            check(res2.size() == 1 && res2.get(0) == x1Cert && hostCounts[0] == 2 && hostCounts[1] == 1,
                    "ctm-host-fallback");

            threw = false;
            try {
                CombinedTrustManager.checkServerTrustedWithHost(
                        x1Chain, "RSA", "cherry.example.org", failPrimaryHost, failFallbackHost);
            } catch (CertificateException e) {
                threw = "host-primary-fail".equals(e.getMessage()) && e.getSuppressed().length == 1;
            }
            check(threw, "ctm-host-both-fail");

            // Leaf pin verification: matching pin passes, wrong pin fails.
            byte[] x1Sha = HexPin.parse(x1.sha256);
            CombinedTrustManager.verifyLeafPin(res2, x1Sha);
            check(true, "ctm-pin-match");
            byte[] wrongPin = x1Sha.clone();
            wrongPin[0] ^= 1;
            threw = false;
            try {
                CombinedTrustManager.verifyLeafPin(res2, wrongPin);
            } catch (CertificateException e) {
                threw = "pin".equals(e.getMessage());
            }
            check(threw, "ctm-pin-mismatch");
        } catch (Exception e) {
            e.printStackTrace();
            check(false, "bundled-roots-exception-" + e.getClass().getSimpleName());
        }
    }

    private static String toLowerHex(byte[] bytes) {
        char[] digits = "0123456789abcdef".toCharArray();
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xff;
            out[i * 2] = digits[v >>> 4];
            out[i * 2 + 1] = digits[v & 0x0f];
        }
        return new String(out);
    }

    private static boolean allZero(byte[] bytes) {
        if (bytes == null) {
            return false;
        }
        for (int i = 0; i < bytes.length; i++) {
            if (bytes[i] != 0) {
                return false;
            }
        }
        return true;
    }

    private static boolean same(String raw, Descriptor d) {
        return WebRewrite.rewrite(raw, d) == raw;
    }

    private static boolean sameNotice(String raw, Descriptor d) {
        try {
            NoticeRewrite.route(raw, d);
            return false;
        } catch (IllegalArgumentException e) {
            return true;
        }
    }

    private static void badNotice(String raw, Descriptor d, String name) {
        boolean threw = false;
        try {
            NoticeRewrite.route(raw, d);
        } catch (IllegalArgumentException e) {
            threw = true;
        }
        check(threw, name);
    }

    private static void bad(String json, String name) {
        boolean threw = false;
        try {
            Descriptor.parse(json);
        } catch (IllegalArgumentException e) {
            threw = e.getMessage() != null && e.getMessage().startsWith("descriptor:");
        }
        check(threw, "bad-" + name);
    }

    private static String message(String json) {
        try {
            Descriptor.parse(json);
            return "";
        } catch (IllegalArgumentException e) {
            return e.toString();
        }
    }

    private static String pct(String s) {
        return s.substring(0, 4) + "%65" + s.substring(5);
    }

    private static String repeat(char c, int n) {
        char[] a = new char[n];
        for (int i = 0; i < n; i++) {
            a[i] = c;
        }
        return new String(a);
    }

    private static String hosts(ServerList list) {
        StringBuilder b = new StringBuilder();
        for (String[] s : list.saved()) {
            b.append(s[0]).append(';');
        }
        return b.toString();
    }

    // A new start of the app: a new object over the same files.
    private static ServerList start(File dir) {
        ServerList list = new ServerList(dir);
        list.start();
        return list;
    }

    private static String[] last(ServerList list) {
        List<String[]> saved = list.saved();
        return saved.get(saved.size() - 1);
    }

    private static void serverList() {
        File root = null;
        try {
            root = Files.createTempDirectory("raspberry-server-list-").toFile();
            File dir = new File(root, "raspberry");
            String ipa = "ipa.example.com";
            ServerList list = start(dir);
            check(list.currentHost(ipa).equals(ipa), "servers-first-start");
            check(list.save("a.example.com", "", ""), "servers-save-a");
            check(list.save("b.example.com", "443=8443", ""), "servers-save-b");
            check(list.save("c.example.com", "", ""), "servers-save-c");
            check(!list.save("d.example.com", "22=2222", ""), "servers-reject-port");
            check(ServerList.descriptor("a.example.com", "443=0") == null, "servers-reject-zero");
            check(new File(dir, ServerList.SAVED).isFile(), "servers-file");

            check(list.choose("a.example.com", ""), "servers-pick-a");
            list = start(dir);
            check(list.currentHost(ipa).equals("a.example.com"), "servers-pick-used");
            check(list.isCurrent("a.example.com", ""), "servers-a-current");
            list = start(dir);
            check(list.currentHost(ipa).equals(ipa), "servers-pick-once");
            list.choose("a.example.com", "");
            list = start(dir);
            list.recordSignIn();
            check(start(dir).currentHost(ipa).equals("a.example.com"), "servers-sign-in-sticks");
            list = start(dir);
            list.choose("c.example.com", "");
            check(start(dir).currentHost(ipa).equals("c.example.com"), "servers-start-c");
            list = start(dir);
            check(list.currentHost(ipa).equals("a.example.com"), "servers-back-to-last");

            check(list.replace("b.example.com", "443=8443", " b2.example.com ", "", ""), "servers-edit-b");
            check(hosts(list).equals("a.example.com;b2.example.com;c.example.com;"), "servers-edit-in-place");
            check(!list.replace("b.example.com", "443=8443", "x.example.com", "", ""), "servers-edit-unsaved");
            check(!list.replace("c.example.com", "", "c.example.com", "443=0", ""), "servers-edit-invalid");
            check(!new File(dir, ServerList.NEXT).exists(), "servers-edit-other-no-pick");
            check(list.replace("c.example.com", "", "b2.example.com", "", ""), "servers-edit-into-dup");
            check(hosts(list).equals("a.example.com;b2.example.com;"), "servers-no-dup");

            check(list.replace("a.example.com", "", "a2.example.com", "80=8080", ""), "servers-edit-current");
            check(start(dir).currentHost(ipa).equals("a2.example.com"), "servers-start-follows-edit");
            list = start(dir);
            check(list.currentHost(ipa).equals("a2.example.com"), "servers-record-follows-edit");

            list.remove("b2.example.com", "");
            check(hosts(list).equals("a2.example.com;"), "servers-remove-b2");
            check(list.fallbackHost(ipa).equals("a2.example.com"), "servers-fallback-last");
            list.remove("a2.example.com", "80=8080");
            check(list.saved().isEmpty(), "servers-remove-a2");
            check(!new File(dir, ServerList.LAST).exists(), "servers-record-removed");
            check(list.fallbackHost(ipa).equals(ipa), "servers-fallback-built-in");

            String builtIn = ServerList.descriptor(ipa, "");
            list.choose("a.example.com", "");
            list = start(dir);
            list.recordSignIn();
            list.chooseBuiltIn(builtIn);
            list = start(dir);
            check(list.currentHost("x").equals(ipa), "servers-built-in-pick");
            list.recordSignIn();
            check(start(dir).currentHost("x").equals(ipa), "servers-built-in-recorded");
            check(ServerList.quote("a\"b\\c").equals("\"a\\\"b\\\\c\""), "servers-quote");

            // Names: kept per entry, trimmed; a server is matched by host and ports whatever its name.
            check(list.save("n.example.com", "", " My server "), "servers-name-save");
            check(last(list)[2].equals("My server"), "servers-name-trimmed");
            check(list.replace("n.example.com", "", "n.example.com", "", "Renamed"), "servers-rename");
            check(last(list)[2].equals("Renamed"), "servers-renamed");
            check(list.save("n.example.com", "", null), "servers-name-save-again");
            check(hosts(list).equals("n.example.com;"), "servers-name-one-copy");
            list.replace("n.example.com", "", "n.example.com", "", "Named");
            list.choose("n.example.com", "");
            list = start(dir);
            check("Named".equals(list.currentName()), "servers-current-name");
            list.recordSignIn();
            check("Named".equals(list.fallbackName()), "servers-fallback-name");
            list.remove("n.example.com", "");
            check(list.saved().isEmpty(), "servers-name-remove");
            check(list.currentName() == null, "servers-name-gone");
            check("server.name.festivity".equals(ServerList.defaultNameKey("cherry.festivity.moe")), "servers-default-festivity");
            check("server.name.naot".equals(ServerList.defaultNameKey("168-110-12-27.sslip.io")), "servers-default-naot");
            check(ServerList.defaultNameKey("a.example.com") == null, "servers-default-none");
        } catch (IOException e) {
            check(false, "servers-io");
        } finally {
            deleteTree(root);
        }
    }

    private static void signInText() {
        File root = null;
        try {
            root = Files.createTempDirectory("raspberry-sign-in-text-").toFile();
            for (String key : SignInText.keys()) {
                String en = SignInText.forLanguage(key, "en");
                for (String code : SignInText.CODES) {
                    String t = SignInText.forLanguage(key, code);
                    check(t != null && t.length() > 0, "text-" + key + "-" + code);
                    if (t != null && en != null) {
                        check(t.split("%s", -1).length == en.split("%s", -1).length, "text-arg-" + key + "-" + code);
                    }
                }
            }
            check(SignInText.forLocale(Locale.TAIWAN).equals("zh-Hant"), "text-locale-tw");
            check(SignInText.forLocale(Locale.forLanguageTag("zh-Hant-CN")).equals("zh-Hant"), "text-locale-hant");
            check(SignInText.forLocale(Locale.SIMPLIFIED_CHINESE).equals("en"), "text-locale-hans");
            check(SignInText.forLocale(Locale.JAPAN).equals("ja"), "text-locale-ja");
            check(SignInText.forLocale(new Locale("th", "TH")).equals("th"), "text-locale-th");
            check(SignInText.forLocale(Locale.GERMANY).equals("en"), "text-locale-other");
            SignInText text = new SignInText(new File(root, "raspberry"), Locale.JAPAN);
            check(text.language().equals("ja"), "text-device");
            check(text.text("server.row", "a.example").equals("サーバー：a.example"), "text-fill");
            text.setLanguage("ko");
            check(new SignInText(new File(root, "raspberry"), Locale.JAPAN).language().equals("ko"), "text-saved");
            text.setLanguage("xx");
            check(text.language().equals("ko"), "text-unknown-ignored");
            check(text.text("no.such.key").equals("no.such.key"), "text-unknown-key");
            SignInText bare = new SignInText(null, Locale.KOREA);
            bare.setLanguage("ja");
            check(bare.language().equals("ko"), "text-no-dir");
        } catch (IOException e) {
            check(false, "text-io");
        } finally {
            deleteTree(root);
        }
    }

    private static void deleteTree(File f) {
        if (f == null) {
            return;
        }
        File[] kids = f.listFiles();
        if (kids != null) {
            for (File k : kids) {
                deleteTree(k);
            }
        }
        f.delete();
    }

    private static void check(boolean ok, String name) {
        if (!ok) {
            fails++;
            System.err.println("FAIL " + name);
        }
    }
}
