package dev.raspberry;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Application;
import android.app.Dialog;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.view.Gravity;
import android.view.Window;
import android.view.WindowManager;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.database.DatabaseUtils;
import android.database.sqlite.SQLiteDatabase;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.Process;
import android.text.InputType;
import android.preference.PreferenceManager;
import android.util.Log;
import android.net.http.X509TrustManagerExtensions;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import dev.raspberry.core.Attempt;
import dev.raspberry.core.AuthUrl;
import dev.raspberry.core.BrowserPicker;
import dev.raspberry.core.BundledRoots;
import dev.raspberry.core.Callback;
import dev.raspberry.core.CombinedTrustManager;
import dev.raspberry.core.Descriptor;
import dev.raspberry.core.HexPin;
import dev.raspberry.core.Json;
import dev.raspberry.core.NoticeMigration;
import dev.raspberry.core.NoticeRewrite;
import dev.raspberry.core.Pkce;
import dev.raspberry.core.ReauthState;
import dev.raspberry.core.ServerList;
import dev.raspberry.core.SessionCookie;
import dev.raspberry.core.SignInText;
import dev.raspberry.core.UuidShape;
import dev.raspberry.core.WebRewrite;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLConnection;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * classes5 entry points. The dex patch calls these directly. The manifest patch adds only
 * AuthReturn, the raspberry://auth deep-link receiver.
 * JNI: Java_dev_raspberry_Raspberry_installNative (Ljava/lang/String;[I)Z
 * ports are mapped values in order 80, 443, 10000, 10123.
 */
public final class Raspberry {
    static final String PREF_UUID = "uuid";
    static final String PREF_MARKER = "raspberry.discord";
    private static final String PREF_ORIGIN = "raspberry.discord.origin";
    private static final int MAX_BODY = 16 * 1024;
    private static final Handler MAIN = new Handler(Looper.getMainLooper());

    private static volatile Context app;
    private static volatile Descriptor endpoint;
    private static volatile byte[] pin;
    private static volatile int config; // 0 unread, 1 ok, 2 bad
    private static volatile boolean nativeInstalled;
    private static volatile boolean noticeMigrationRetry;
    private static volatile String noticeReadyOrigin;
    private static SSLSocketFactory httpsDefault;
    private static SSLSocketFactory pinned;
    private static String pinnedHost;
    private static byte[] pinnedPin;
    private static boolean pinLogged;

    // Main thread only: the attempt that owns the dialog, its listener, and the UI flags.
    private static final Attempt attempt = new Attempt();
    private static final ReauthState reauth = new ReauthState();
    private static Pkce proof;
    private static volatile int liveGen;
    private static long attemptResetEpoch;
    private static Activity attemptActivity;
    private static Activity resumedActivity;
    private static Application lifecycleApplication;
    private static boolean lifecycleRegistrationAttempted;

    private static Dialog dialog;
    private static Activity dialogActivity;
    private static TextView statusView;
    private static Button discordBtn;
    private static Button guestBtn;
    private static Button retryBtn;
    private static TextView titleView;
    private static Button exitBtn;
    private static Button serverBtn;
    private static Button languageBtn;
    private static boolean failed;

    // The player's server list and the dialog language (files under files/raspberry). The list's start() runs once,
    // when the endpoint is first read; builtIn is the APK's (or the operator override's) descriptor.
    private static volatile ServerList servers;
    private static volatile String builtIn;
    // naot-client: hosts with Cherry guest sign-in (assets/raspberry/guest-hosts.json, a JSON array of hosts).
    private static volatile java.util.Set<String> guestHosts = java.util.Collections.emptySet();
    private static boolean lastGuest;
    private static SignInText texts;
    // Once per process the dialog also opens for a signed-in player (Continue), so the server and language rows are
    // reachable without signing out. launchCard: the dialog on screen is that card.
    private static boolean launchCardPending = true;
    private static boolean launchCard;
    private static boolean cancelled;

    private Raspberry() {}

    /**
     * Stock guest id, or empty. A leftover uuid without our marker is not a login.
     * Does not mint, and does not read ANDROID_ID.
     */
    public static String deviceUuid(Context context) {
        if (context == null) {
            return "";
        }
        Context application = context.getApplicationContext();
        if (application == null) {
            application = context;
        }
        capture(application);
        if (!ensureConfig(application)) {
            return "";
        }
        Descriptor current = endpoint;
        if (current == null) {
            return "";
        }
        String origin = "https://" + current.httpsAuthority();
        try {
            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(application);
            if (!prefs.getBoolean(PREF_MARKER, false) || !origin.equals(prefs.getString(PREF_ORIGIN, ""))) {
                return "";
            }
            String uuid = prefs.getString(PREF_UUID, "");
            if (!UuidShape.ok(uuid)) {
                return "";
            }
            return uuid;
        } catch (RuntimeException e) {
            return "";
        }
    }

    /** Main thread, every 500 ms. Never blocks and never starts OAuth by itself. */
    public static boolean beforeNative(Activity activity) {
        if (activity == null) {
            return false;
        }
        capture(activity.getApplicationContext());
        if (activity.isFinishing() || activity.isDestroyed()) {
            if (dialogActivity == activity) {
                dismiss();
            }
            if (resumedActivity == activity) {
                resumedActivity = null;
            }
            abandon();
            return false;
        }
        registerLifecycle(activity);
        // The first gate invocation precedes the sign-in Dialog, so focus is only an initial
        // lifecycle-state hint; subsequent foreground changes come from real resume/pause events.
        if (dialog == null && activity.hasWindowFocus()) {
            resumedActivity = activity;
        }
        if (liveGen != 0) {
            maybeStartExchange(liveGen);
        }
        if (!reauth.isRequired() && deviceUuid(activity).length() > 0) {
            if (!launchCardPending) {
                if (launchCard) {
                    dismiss();
                }
                return true;
            }
            boolean showingCard = launchCard && dialog != null && dialogActivity == activity && dialog.isShowing();
            if (!showingCard && !activity.hasWindowFocus()) {
                return false;
            }
            if (!showingCard) {
                dismiss();
                launchCard = true;
                show(activity);
            }
            return false;
        }
        if (launchCard) {
            dismiss(); // signed out meanwhile: the sign-in dialog replaces the card
        }
        ensureConfig(activity.getApplicationContext());
        boolean showing = dialog != null && dialogActivity == activity && dialog.isShowing();
        if (!showing && !activity.hasWindowFocus()) {
            return false;
        }
        show(activity);
        return false;
    }

    /** After libgame is loaded, before cusCocosInit. No auth network. */
    public static void afterGameLoad(Activity activity) {
        if (activity == null) {
            throw new IllegalStateException("raspberry");
        }
        Context application = activity.getApplicationContext();
        capture(application);
        if (!ensureConfig(application)) {
            throw new IllegalStateException("raspberry");
        }
        if (nativeInstalled) {
            return;
        }
        System.loadLibrary("raspberry");
        if (!installNative(endpoint.host(), endpoint.nativePorts())) {
            throw new IllegalStateException("raspberry");
        }
        String initialUuid = deviceUuid(application);
        if (initialUuid.length() == 0 || !nativeSetAuthUuid(initialUuid)) {
            throw new IllegalStateException("raspberry");
        }
        nativeInstalled = true;
        try {
            File filesDir = application.getFilesDir();
            if (filesDir == null || !installMapRecovery(filesDir.getAbsolutePath())) {
                Log.w("raspberry", "map-recovery not installed");
            }
        } catch (Throwable t) {
            Log.w("raspberry", "map-recovery skipped " + t.getClass().getSimpleName());
        }
        try {
            if (!installCurlTuning(endpoint.cdn())) {
                Log.w("raspberry", "curl-tuning not installed");
            }
        } catch (Throwable t) {
            Log.w("raspberry", "curl-tuning skipped " + t.getClass().getSimpleName());
        }
        installQol(application);
    }

    /** Optional QoL patches listed in assets/raspberry/qol. Never fails startup. */
    private static void installQol(Context context) {
        try {
            InputStream in;
            try {
                in = context.getAssets().open("raspberry/qol");
            } catch (FileNotFoundException e) {
                return;
            }
            byte[] raw;
            try {
                raw = readCap(in, 4096, true);
            } finally {
                in.close();
            }
            if (raw == null) {
                return;
            }
            for (String id : new String(raw, StandardCharsets.UTF_8).split("\\s+")) {
                if (id.equals("shop-scrollbar") && !installQolShopScrollbar()) {
                    Log.w("raspberry", "qol shop-scrollbar not installed");
                }
                if (id.equals("item-download") && !installQolItemDownload()) {
                    Log.w("raspberry", "qol item-download not installed");
                }
                if (id.equals("animal-outfit-layers") && !installQolAnimalOutfitLayers()) {
                    Log.w("raspberry", "qol animal-outfit-layers not installed");
                }
                if (id.equals("profile-head-photo") && !installQolProfileHeadPhoto()) {
                    Log.w("raspberry", "qol profile-head-photo not installed");
                }
            }
        } catch (Throwable t) {
            Log.w("raspberry", "qol skipped " + t.getClass().getSimpleName());
        }
    }

    public static String rewrite(String url) {
        Descriptor d = endpoint;
        if (d == null && app != null) {
            ensureConfig(app);
            d = endpoint;
        }
        return WebRewrite.rewrite(url, d);
    }

    /** Captures the Application context before the notice SDK is initialized. */
    public static void captureNoticeContext(Context context) {
        capture(context);
    }

    /**
     * FileProvider authority for this installed package. Falls back to the stock value only when no
     * context has been captured yet.
     */
    public static String fileProviderAuthority(String stock) {
        Context context = app;
        return context == null ? stock : context.getPackageName() + ".provider";
    }

    /**
     * Replaces the stock edit-text clipPath. Stock subtracts the top inset from the bottom too, so a
     * field left at the screen bottom (no soft keyboard, e.g. emulator hardware keyboard) is clipped
     * invisible. Keep the stock top/left/right edges; drop only the bottom edge. With a soft keyboard
     * that band is under the keyboard anyway.
     */
    public static boolean clipEditText(android.graphics.Canvas canvas, android.graphics.Path clip) {
        android.graphics.RectF b = new android.graphics.RectF();
        clip.computeBounds(b, true);
        return canvas.clipRect(b.left, b.top, b.right, 100000f);
    }

    /** Opens a notice URL on the endpoint; target failures never fall back to LINE. */
    public static URLConnection openNoticeConnection(URL source) throws IOException {
        if (source == null) {
            throw new IOException("notice routing unavailable");
        }
        synchronized (Raspberry.class) {
            Context context = app;
            if (endpoint == null && context != null) {
                ensureConfig(context);
            }
            NoticeRewrite.Route route;
            try {
                route = NoticeRewrite.route(source.toExternalForm(), endpoint);
            } catch (IllegalArgumentException e) {
                throw new IOException("notice routing unavailable");
            }
            if (route.noticeListRequest()
                    && (endpoint == null || !noticeOrigin(endpoint).equals(noticeReadyOrigin))) {
                throw new IOException("notice routing unavailable");
            }
            URL target = route.routed() ? new URL(route.url()) : source;
            URLConnection connection = target.openConnection();
            if (route.routed()) {
                if (!(connection instanceof HttpURLConnection)) {
                    throw new IOException("notice connection unavailable");
                }
                ((HttpURLConnection) connection).setInstanceFollowRedirects(route.followsRedirects());
                if ("https".equalsIgnoreCase(target.getProtocol())) {
                    if (!(connection instanceof HttpsURLConnection)) {
                        throw new IOException("notice TLS configuration unavailable");
                    }
                    try {
                        ((HttpsURLConnection) connection).setSSLSocketFactory(
                                httpsFactory(pin, endpoint.host()));
                    } catch (Exception e) {
                        throw new IOException("notice TLS configuration unavailable");
                    }
                }
            }
            return connection;
        }
    }

    /** Runs before the notice task reads local rows or constructs remote-list cursors. */
    public static void prepareNotice() throws IOException {
        synchronized (Raspberry.class) {
            noticeReadyOrigin = null;
            Context context = app;
            if (context == null || !ensureConfig(context) || endpoint == null) {
                noticeMigrationRetry = true;
                throw new IOException("notice migration unavailable");
            }
            final String origin = noticeOrigin(endpoint);
            try {
                NoticeMigration.prepare(origin, noticeMigrationRetry, new NoticeMigration.Store() {
                    public String origin() throws IOException {
                        try {
                            return PreferenceManager.getDefaultSharedPreferences(context)
                                    .getString(NoticeMigration.ORIGIN_KEY, null);
                        } catch (RuntimeException e) {
                            throw new IOException("notice migration unavailable");
                        }
                    }

                    public void clearTables(String database, String[] tables) throws IOException {
                        clearNoticeTables(context, database, tables);
                    }

                    public void removePreferences(String preferences, String[] keys) throws IOException {
                        clearNoticePreferences(context, preferences, keys);
                    }

                    public void writeOrigin(String value) throws IOException {
                        try {
                            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
                            if (!prefs.edit().putString(NoticeMigration.ORIGIN_KEY, value).commit()
                                    || !value.equals(prefs.getString(NoticeMigration.ORIGIN_KEY, null))) {
                                throw new IOException("notice migration unavailable");
                            }
                        } catch (RuntimeException e) {
                            throw new IOException("notice migration unavailable");
                        }
                    }
                });
                noticeMigrationRetry = false;
                noticeReadyOrigin = origin;
            } catch (IOException e) {
                noticeMigrationRetry = true;
                noticeReadyOrigin = null;
                throw e;
            } catch (RuntimeException e) {
                noticeMigrationRetry = true;
                noticeReadyOrigin = null;
                throw new IOException("notice migration unavailable");
            }
        }
    }

    private static String noticeOrigin(Descriptor descriptor) {
        return "https://" + descriptor.httpsAuthority();
    }

    private static void clearNoticeTables(Context context, String database, String[] tables) throws IOException {
        File path = context.getDatabasePath(database);
        if (!path.exists()) {
            return;
        }
        if (!path.isFile()) {
            throw new IOException("notice migration unavailable");
        }
        SQLiteDatabase db = null;
        try {
            db = SQLiteDatabase.openDatabase(path.getPath(), null, SQLiteDatabase.OPEN_READWRITE);
            if (db.getVersion() != 2) {
                throw new IOException("notice migration unavailable");
            }
            db.beginTransaction();
            try {
                for (String table : tables) {
                    db.delete(table, null, null);
                    if (DatabaseUtils.longForQuery(db, "SELECT COUNT(*) FROM " + table, null) != 0) {
                        throw new IOException("notice migration unavailable");
                    }
                }
                db.setTransactionSuccessful();
            } finally {
                db.endTransaction();
            }
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("notice migration unavailable");
        } finally {
            if (db != null) {
                db.close();
            }
        }
    }

    private static void clearNoticePreferences(Context context, String preferences, String[] keys) throws IOException {
        SharedPreferences prefs = context.getSharedPreferences(preferences, Context.MODE_PRIVATE);
        SharedPreferences.Editor editor = prefs.edit();
        for (String key : keys) {
            editor.remove(key);
        }
        if (!editor.commit()) {
            throw new IOException("notice migration unavailable");
        }
        for (String key : keys) {
            if (prefs.contains(key)) {
                throw new IOException("notice migration unavailable");
            }
        }
    }

    private static native boolean installNative(String host, int[] ports);
    private static native boolean nativeSetAuthUuid(String uuid);
    private static native boolean installMapRecovery(String filesDir);
    private static native boolean installCurlTuning(String cdnHost);
    private static native boolean installQolShopScrollbar();
    private static native boolean installQolItemDownload();
    private static native boolean installQolAnimalOutfitLayers();
    private static native boolean installQolProfileHeadPhoto();

    /** Native upcall (qol_itemdl_android.c): Settings → Manage Storage was built (shown) or destroyed. */
    public static void itemDownloadPage(long layer, boolean shown) {
        ItemDownload.page(layer, shown);
    }

    /** The resumed game activity, or null. */
    static Activity currentActivity() {
        Activity a = resumedActivity;
        return a != null && !a.isFinishing() && !a.isDestroyed() ? a : null;
    }

    /** The server's HTTPS origin, or null before an endpoint is known. */
    static String httpsOrigin() {
        Descriptor d = endpoint;
        return d == null ? null : "https://" + d.httpsAuthority();
    }
    private static native boolean nativeOnReauthComplete(long epoch, String uuid);

    /** Native upcall for closed session/auth reset reasons. */
    public static void onResetRequested(final long epoch, final int reason) {
        if (!reauth.beginReset(epoch, reason)) {
            return;
        }
        int gen = liveGen;
        if (gen != 0) {
            attempt.cancel(gen);
        }
        MAIN.post(new Runnable() {
            public void run() {
                if (reauth.currentEpoch() != epoch) {
                    return;
                }
                abandon();
                failed = false;
                cancelled = false;
                boolean cleaned = clearAuthStorage(app);
                reauth.markCleanupResult(epoch, cleaned);
                if (!cleaned) {
                    logStep("reset-cleanup");
                    failed = true;
                }
                Activity current = resumedActivity;
                if (current != null && !current.isFinishing() && !current.isDestroyed()) {
                    show(current);
                }
            }
        });
    }

    private static void capture(Context context) {
        if (context != null) {
            app = context;
        }
    }

    private static void registerLifecycle(final Activity first) {
        if (lifecycleApplication != null || lifecycleRegistrationAttempted) {
            return;
        }
        lifecycleRegistrationAttempted = true;
        try {
            final Application application = first.getApplication();
            application.registerActivityLifecycleCallbacks(new Application.ActivityLifecycleCallbacks() {
                public void onActivityCreated(Activity activity, Bundle state) {}
                public void onActivityStarted(Activity activity) {}
                public void onActivityResumed(Activity activity) {
                    resumedActivity = activity;
                    if (liveGen != 0) {
                        maybeStartExchange(liveGen);
                    }
                    if (reauth.isRequired() && activity != null && !activity.isFinishing() && !activity.isDestroyed()) {
                        boolean showing = dialog != null && dialogActivity == activity && dialog.isShowing();
                        if (!showing) {
                            show(activity);
                        } else {
                            bindButtons();
                        }
                    }
                }
                public void onActivityPaused(Activity activity) {
                    if (resumedActivity == activity) {
                        resumedActivity = null;
                    }
                }
                public void onActivityStopped(Activity activity) {}
                public void onActivitySaveInstanceState(Activity activity, Bundle state) {}
                public void onActivityDestroyed(Activity activity) {
                    if (resumedActivity == activity) {
                        resumedActivity = null;
                    }
                    if (attemptActivity == activity) {
                        if (dialogActivity == activity) {
                            dismiss();
                        }
                        abandon();
                    }
                }
            });
            lifecycleApplication = application;
            if (dialog == null && first.hasWindowFocus()) {
                resumedActivity = first;
            }
        } catch (RuntimeException e) {
            logFailure("lifecycle-register", e);
        }
    }

    private static boolean ensureConfig(Context context) {
        if (config == 1) {
            return true;
        }
        if (config == 2 || context == null) {
            return false;
        }
        synchronized (Raspberry.class) {
            if (config == 1) {
                return true;
            }
            if (config == 2) {
                return false;
            }
            try {
                byte[] raw = readEndpoint(context);
                endpoint = Descriptor.parse(new String(raw, StandardCharsets.UTF_8));
                pin = readPin(context);
                if (pin != null && !pinLogged) {
                    pinLogged = true;
                    Log.w("raspberry", "developer certificate pin active; not a normal build");
                }
                config = 1;
                return true;
            } catch (Exception e) {
                logFailure("endpoint-config", e);
                endpoint = null;
                pin = null;
                config = 2;
                return false;
            }
        }
    }

    private static byte[] readEndpoint(Context context) throws Exception {
        byte[] stock = readBuiltInEndpoint(context);
        builtIn = new String(stock, StandardCharsets.UTF_8);
        ServerList list = new ServerList(raspberryDir(context));
        list.seed(readDefaultServers(context));
        guestHosts = readGuestHosts(context);
        servers = list;
        String chosen = list.start();
        return chosen != null ? chosen.getBytes(StandardCharsets.UTF_8) : stock;
    }

    private static File raspberryDir(Context context) {
        return new File(context.getFilesDir(), "raspberry");
    }

    private static java.util.Set<String> readGuestHosts(Context context) {
        java.util.Set<String> out = new java.util.HashSet<String>();
        InputStream in = null;
        try {
            in = context.getAssets().open("raspberry/guest-hosts.json");
            Object top = dev.raspberry.core.Json.parse(new String(readCap(in, 16 * 1024, false), StandardCharsets.UTF_8));
            if (top instanceof List) {
                for (Object h : (List<?>) top) {
                    if (h instanceof String) {
                        out.add(((String) h).trim().toLowerCase(Locale.ROOT));
                    }
                }
            }
        } catch (Exception e) {
            // no file: no guest sign-in
        } finally {
            if (in != null) {
                try {
                    in.close();
                } catch (IOException ignored) {
                    // nothing to do
                }
            }
        }
        return out;
    }

    private static boolean guestAllowed() {
        Descriptor d = endpoint;
        return d != null && guestHosts.contains(d.host().toLowerCase(Locale.ROOT));
    }

    // Optional assets/raspberry/servers.json: servers listed beside the built-in one on first start.
    private static String readDefaultServers(Context context) {
        InputStream in = null;
        try {
            in = context.getAssets().open("raspberry/servers.json");
            return new String(readCap(in, 64 * 1024, false), StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        } finally {
            if (in != null) {
                try {
                    in.close();
                } catch (IOException ignored) {
                    // nothing to do
                }
            }
        }
    }

    private static byte[] readBuiltInEndpoint(Context context) throws Exception {
        File override = new File(raspberryDir(context), "endpoint.json");
        InputStream in = null;
        try {
            if (override.isFile()) {
                in = new FileInputStream(override);
            } else {
                in = context.getAssets().open("raspberry/endpoint.json");
            }
            return readCap(in, Descriptor.MAX_CHARS, false);
        } finally {
            if (in != null) {
                in.close();
            }
        }
    }

    private static byte[] readPin(Context context) throws Exception {
        InputStream in = null;
        try {
            in = context.getAssets().open("raspberry/devPinSha256");
        } catch (FileNotFoundException e) {
            return null;
        }
        try {
            byte[] raw = readCap(in, Descriptor.MAX_CHARS, true);
            if (raw == null) {
                return null;
            }
            return HexPin.parse(new String(raw, StandardCharsets.UTF_8));
        } finally {
            in.close();
        }
    }

    private static byte[] readCap(InputStream in, int cap, boolean emptyOk) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int total = 0;
        int n;
        while ((n = in.read(buf)) >= 0) {
            total += n;
            if (total > cap) {
                throw new IllegalStateException("raspberry");
            }
            out.write(buf, 0, n);
        }
        if (total == 0) {
            if (emptyOk) {
                return null;
            }
            throw new IllegalStateException("raspberry");
        }
        return out.toByteArray();
    }

    private static void show(final Activity activity) {
        if (dialog != null && dialogActivity == activity && dialog.isShowing()) {
            bindButtons();
            return;
        }
        boolean card = launchCard && !reauth.isRequired(); // dismiss() clears it
        dismiss();
        launchCard = card;
        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(activity, 24);
        root.setPadding(pad, pad, pad, dp(activity, 16));
        root.setBackground(rounded(CARD, dp(activity, 28), 0, 0));
        TextView title = new TextView(activity);
        title.setTextColor(Color.WHITE);
        title.setTextSize(22);
        title.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        root.addView(title);
        titleView = title;
        if (pin != null) {
            TextView warn = new TextView(activity);
            warn.setText("LAB PIN: this build checks a developer certificate pin. Not a normal build.");
            warn.setTextColor(0xFFF0B232);
            root.addView(warn);
        }
        statusView = new TextView(activity);
        statusView.setText(statusText());
        statusView.setTextColor(MUTED);
        statusView.setTextSize(14);
        statusView.setLineSpacing(0, 1.2f);
        statusView.setPadding(0, dp(activity, 8), 0, dp(activity, 12));
        root.addView(statusView);
        discordBtn = button(activity, new View.OnClickListener() {
            public void onClick(View v) {
                if (launchCard) {
                    launchCardPending = false; // beforeNative lets the game start on its next poll
                    dismiss();
                    return;
                }
                start(activity, false);
            }
        });
        guestBtn = button(activity, new View.OnClickListener() {
            public void onClick(View v) {
                start(activity, true);
            }
        });
        retryBtn = button(activity, new View.OnClickListener() {
            public void onClick(View v) {
                retry(activity);
            }
        });
        Button exit = button(activity, new View.OnClickListener() {
            public void onClick(View v) {
                abandon();
                dismiss();
                activity.finish();
            }
        });
        exitBtn = exit;
        serverBtn = button(activity, new View.OnClickListener() {
            public void onClick(View v) {
                showServers(activity);
            }
        });
        languageBtn = button(activity, new View.OnClickListener() {
            public void onClick(View v) {
                showLanguages(activity);
            }
        });
        style(discordBtn, BLURPLE, Color.WHITE, 0, 16);
        style(guestBtn, GREEN, Color.WHITE, 0, 16);
        style(retryBtn, TONAL, Color.WHITE, 0, 15);
        style(serverBtn, TONAL, Color.WHITE, 0, 14);
        style(languageBtn, TONAL, Color.WHITE, 0, 14);
        style(exit, Color.TRANSPARENT, MUTED, OUTLINE, 15);
        root.addView(discordBtn);
        root.addView(guestBtn);
        root.addView(retryBtn);
        View gap = new View(activity);
        root.addView(gap, new LinearLayout.LayoutParams(1, dp(activity, 8)));
        root.addView(serverBtn);
        root.addView(languageBtn);
        root.addView(exit);
        Dialog d = new Dialog(activity);
        d.requestWindowFeature(Window.FEATURE_NO_TITLE);
        d.setCancelable(false);
        d.setCanceledOnTouchOutside(false);
        d.setContentView(root);
        Window w = d.getWindow();
        if (w != null) {
            w.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            int screen = activity.getResources().getDisplayMetrics().widthPixels;
            w.setLayout(Math.min((int) (screen * 0.88f), dp(activity, 400)), WindowManager.LayoutParams.WRAP_CONTENT);
            w.setDimAmount(0.6f);
        }
        dialog = d;
        dialogActivity = activity;
        bindButtons();
        try {
            d.show();
        } catch (RuntimeException e) {
            dismiss();
        }
    }

    // Sign-in card colours (dark, Discord-like).
    private static final int CARD = 0xFF1E1F22;
    private static final int TONAL = 0xFF2B2D31;
    private static final int OUTLINE = 0xFF4E5058;
    private static final int MUTED = 0xFFB5BAC1;
    private static final int BLURPLE = 0xFF5865F2;
    private static final int GREEN = 0xFF248046;

    private static int dp(Context c, float v) {
        return (int) (v * c.getResources().getDisplayMetrics().density + 0.5f);
    }

    private static GradientDrawable rounded(int fill, float radius, int strokeWidth, int stroke) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        g.setCornerRadius(radius);
        if (strokeWidth > 0) {
            g.setStroke(strokeWidth, stroke);
        }
        return g;
    }

    private static void style(Button b, int fill, int text, int stroke, int sp) {
        Context c = b.getContext();
        GradientDrawable shape = rounded(fill, dp(c, 14), stroke != 0 ? dp(c, 1) : 0, stroke);
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(0x33FFFFFF), shape, rounded(Color.WHITE, dp(c, 14), 0, 0)));
        b.setTextColor(text);
        b.setTextSize(sp);
        b.setAllCaps(false);
        b.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        b.setStateListAnimator(null);
        b.setGravity(Gravity.CENTER);
        b.setMinHeight(0);
        b.setMinimumHeight(0);
        b.setPadding(dp(c, 16), 0, dp(c, 16), 0);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(c, 50));
        lp.topMargin = dp(c, 8);
        b.setLayoutParams(lp);
    }

    private static void enable(Button b, boolean on) {
        b.setEnabled(on);
        b.setAlpha(on ? 1f : 0.45f);
    }

    private static Button button(Activity activity, View.OnClickListener click) {
        Button b = new Button(activity);
        b.setOnClickListener(click);
        return b;
    }

    private static void bindButtons() {
        boolean live = liveGen != 0 && attempt.live(liveGen, System.nanoTime());
        if (titleView != null) {
            titleView.setText(t(launchCard ? "launch.title" : guestAllowed() ? "android.signin" : "android.title"));
        }
        if (discordBtn != null) {
            discordBtn.setText(t(launchCard ? "launch.continue" : "android.discord"));
            guestBtn.setText(t("android.guest"));
            guestBtn.setVisibility(!launchCard && guestAllowed() ? View.VISIBLE : View.GONE);
            retryBtn.setVisibility(!launchCard && (live || failed) ? View.VISIBLE : View.GONE);
            retryBtn.setText(t("android.retry"));
            exitBtn.setText(t("android.exit"));
            serverBtn.setText(t("server.row", currentLabel()) + "  \u25BE");
            enable(serverBtn, !live);
            languageBtn.setText("\uD83C\uDF10 " + SignInText.nameOf(texts().language()) + "  \u25BE");
            enable(languageBtn, !live);
        }
        if (discordBtn != null) {
            enable(discordBtn, launchCard || (!live && config != 2));
            enable(guestBtn, !live && config != 2);
        }
        if (retryBtn != null) {
            enable(retryBtn, live || failed);
        }
        if (statusView != null) {
            statusView.setText(statusText());
        }
    }

    private static String statusText() {
        if (launchCard) {
            return t("status.signedin");
        }
        if (config == 2 || (reauth.isRequired() && !reauth.isCleanupVerified())) {
            return t("android.unavailable");
        }
        if (liveGen != 0 && attempt.live(liveGen, System.nanoTime())) {
            if (attempt.pending(liveGen)) {
                return t("android.finishing");
            }
            if (attempt.exchanging(liveGen)) {
                return t("android.finishing");
            }
            return t("android.browser");
        }
        if (cancelled) {
            return t("android.cancelled");
        }
        if (failed) {
            return t("android.failed");
        }
        return t("android.continue");
    }

    private static SignInText texts() {
        if (texts != null) {
            return texts;
        }
        Context context = app;
        if (context == null) {
            return new SignInText(null, Locale.getDefault()); // not kept: the saved choice is not readable yet
        }
        texts = new SignInText(raspberryDir(context), Locale.getDefault());
        return texts;
    }

    private static String t(String key) {
        return texts().text(key);
    }

    private static String t(String key, String value) {
        return texts().text(key, value);
    }

    private static String builtInHost() {
        try {
            return builtIn != null ? Descriptor.parse(builtIn).host() : "?";
        } catch (IllegalArgumentException e) {
            return "?";
        }
    }

    private static String currentHost() {
        ServerList list = servers;
        return list != null ? list.currentHost(builtInHost()) : builtInHost();
    }

    // naot-client: what the server lists show for a server {host, ports, name}: the player's name for it, else the
    // known host's default name, else the host (with its port map).
    private static String label(String[] server) {
        if (server.length > 2 && server[2].length() > 0) {
            return server[2];
        }
        String key = ServerList.defaultNameKey(server[0]);
        if (key != null) {
            return t(key);
        }
        return server[1].length() > 0 ? server[0] + " (" + server[1] + ")" : server[0];
    }

    private static String currentLabel() {
        ServerList list = servers;
        String name = list != null ? list.currentName() : null;
        return label(new String[] {currentHost(), "", name != null ? name : ""});
    }

    private static boolean usable(Activity activity) {
        return activity != null && !activity.isFinishing() && !activity.isDestroyed();
    }

    private static void showLanguages(final Activity activity) {
        if (!usable(activity)) {
            return;
        }
        String current = texts().language();
        String[] items = new String[SignInText.CODES.length];
        for (int i = 0; i < items.length; i++) {
            items[i] = (SignInText.CODES[i].equals(current) ? "✓ " : "") + SignInText.NAMES[i];
        }
        new AlertDialog.Builder(activity, android.R.style.Theme_DeviceDefault_Dialog_Alert)
                .setTitle(t("language.title"))
                .setItems(items, new DialogInterface.OnClickListener() {
                    public void onClick(DialogInterface d, int which) {
                        texts().setLanguage(SignInText.CODES[which]);
                        bindButtons();
                    }
                })
                .setNegativeButton(t("cancel"), null)
                .show();
    }

    private static void showServers(final Activity activity) {
        final ServerList list = servers;
        if (!usable(activity) || list == null) {
            return;
        }
        final List<String[]> saved = list.saved();
        final List<String[]> editable = new ArrayList<String[]>();
        boolean onSaved = false;
        for (String[] server : saved) {
            if (list.isCurrent(server[0], server[1])) {
                onSaved = true;
            } else {
                editable.add(server);
            }
        }
        final String stockHost = builtInHost();
        final boolean onBuiltIn = !onSaved && stockHost.equals(currentHost());
        final String stockLabel = label(new String[] {stockHost, ""});
        final List<String> items = new ArrayList<String>();
        items.add((onBuiltIn ? "✓ " : "") + stockLabel);
        for (String[] server : saved) {
            items.add((list.isCurrent(server[0], server[1]) ? "✓ " : "") + label(server));
        }
        items.add(t("server.add.menu"));
        if (!editable.isEmpty()) {
            items.add(t("server.edit.menu"));
        }
        new AlertDialog.Builder(activity, android.R.style.Theme_DeviceDefault_Dialog_Alert)
                .setTitle(t("server.title"))
                .setItems(items.toArray(new String[0]), new DialogInterface.OnClickListener() {
                    public void onClick(DialogInterface d, int which) {
                        if (which == 0) {
                            if (!onBuiltIn) {
                                list.chooseBuiltIn(builtIn);
                                askRestart(activity, stockLabel);
                            }
                        } else if (which <= saved.size()) {
                            String[] server = saved.get(which - 1);
                            if (list.isCurrent(server[0], server[1])) {
                                return;
                            }
                            if (!list.choose(server[0], server[1])) {
                                showInvalid(activity);
                                return;
                            }
                            askRestart(activity, label(server));
                        } else if (which == saved.size() + 1) {
                            showServerForm(activity, null);
                        } else {
                            showEditList(activity, editable);
                        }
                    }
                })
                .setNegativeButton(t("cancel"), null)
                .show();
    }

    // The saved servers except the one this run is connected to.
    private static void showEditList(final Activity activity, final List<String[]> editable) {
        if (!usable(activity)) {
            return;
        }
        String[] items = new String[editable.size()];
        for (int i = 0; i < items.length; i++) {
            items[i] = label(editable.get(i));
        }
        new AlertDialog.Builder(activity, android.R.style.Theme_DeviceDefault_Dialog_Alert)
                .setTitle(t("server.edit.list"))
                .setItems(items, new DialogInterface.OnClickListener() {
                    public void onClick(DialogInterface d, int which) {
                        showServerForm(activity, editable.get(which));
                    }
                })
                .setNegativeButton(t("cancel"), null)
                .show();
    }

    private static EditText field(Activity activity, String hint, String value) {
        EditText e = new EditText(activity);
        e.setHint(hint);
        e.setText(value);
        e.setSingleLine(true);
        // A host is ASCII: a URI keyboard, no suggestions.
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        return e;
    }

    /** Add (old == null) or edit a saved server. */
    private static void showServerForm(final Activity activity, final String[] old) {
        final ServerList list = servers;
        if (!usable(activity) || list == null) {
            return;
        }
        LinearLayout form = new LinearLayout(activity);
        form.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (16 * activity.getResources().getDisplayMetrics().density);
        form.setPadding(pad, 0, pad, 0);
        final EditText host = field(activity, "play.example.com", old != null ? old[0] : "");
        final EditText ports = field(activity, t("server.ports"), old != null ? old[1] : "");
        final EditText name = field(activity, t("server.name"), old != null ? old[2] : "");
        // Any language: a text keyboard with suggestions, not the URI one.
        name.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_WORDS);
        form.addView(host);
        form.addView(ports);
        form.addView(name);
        AlertDialog.Builder b = new AlertDialog.Builder(activity, android.R.style.Theme_DeviceDefault_Dialog_Alert)
                .setTitle(t(old == null ? "server.add.title" : "server.edit.title"))
                .setMessage(t("server.help"))
                .setView(form)
                .setNegativeButton(t("cancel"), null)
                .setPositiveButton(t(old == null ? "server.connect" : "server.save"),
                        new DialogInterface.OnClickListener() {
                            public void onClick(DialogInterface d, int which) {
                                String h = host.getText().toString().trim();
                                String p = ports.getText().toString().trim();
                                String n = name.getText().toString().trim();
                                if (old == null) {
                                    if (!list.save(h, p, n) || !list.choose(h, p)) {
                                        showInvalid(activity);
                                        return;
                                    }
                                    askRestart(activity, label(new String[] {h, p, n}));
                                    return;
                                }
                                boolean wasCurrent = list.isCurrent(old[0], old[1]);
                                if (!list.replace(old[0], old[1], h, p, n)) {
                                    showInvalid(activity);
                                    return;
                                }
                                if (wasCurrent) {
                                    askRestart(activity, label(new String[] {h, p, n}));
                                }
                            }
                        });
        if (old != null) {
            b.setNeutralButton(t("server.remove"), new DialogInterface.OnClickListener() {
                public void onClick(DialogInterface d, int which) {
                    boolean wasCurrent = list.isCurrent(old[0], old[1]);
                    list.remove(old[0], old[1]);
                    if (wasCurrent) {
                        String name = list.fallbackName();
                        askRestart(activity, label(new String[] {list.fallbackHost(builtInHost()), "",
                                name != null ? name : ""}));
                    }
                }
            });
        }
        b.show();
    }

    private static void showInvalid(Activity activity) {
        if (!usable(activity)) {
            return;
        }
        new AlertDialog.Builder(activity, android.R.style.Theme_DeviceDefault_Dialog_Alert)
                .setTitle(t("server.invalid.title"))
                .setMessage(t("server.invalid.message"))
                .setPositiveButton(t("ok"), null)
                .show();
    }

    /** The native routing is set up once per process, so a switch ends the process. */
    // label: what the lists call the server the next start connects to.
    private static void askRestart(final Activity activity, String label) {
        if (!usable(activity)) {
            return;
        }
        new AlertDialog.Builder(activity, android.R.style.Theme_DeviceDefault_Dialog_Alert)
                .setTitle(t("server.changed.title"))
                .setMessage(t("server.changed.message", label))
                .setCancelable(false)
                .setPositiveButton(t("ok"), new DialogInterface.OnClickListener() {
                    public void onClick(DialogInterface d, int which) {
                        abandon();
                        dismiss();
                        activity.finishAffinity();
                        // Kill, not System.exit: exit would run the game's native static destructors while its
                        // threads still run (the iOS build crashed that way). The server files are already written.
                        Process.killProcess(Process.myPid());
                    }
                })
                .show();
    }

    private static void start(Activity activity, boolean guest) {
        if (liveGen != 0 && attempt.live(liveGen, System.nanoTime())) {
            return;
        }
        cancelled = false;
        if (!ensureConfig(activity.getApplicationContext()) || endpoint == null) {
            setStatus(t("android.unavailable"));
            return;
        }
        if (!ensureCleanupForAuth(activity.getApplicationContext())) {
            failed = true;
            bindButtons();
            setStatus(t("android.unavailable"));
            return;
        }
        long resetEpoch = reauth.currentEpoch();
        int gen = 0;
        boolean armed = false;
        try {
            Pkce p = Pkce.generate();
            String state = Pkce.newState();
            if (guest && !guestAllowed()) {
                return;
            }
            lastGuest = guest;
            String url = AuthUrl.start(endpoint, p.challenge, AuthUrl.RETURN, state, guest);
            if (url == null) {
                failed = true;
                setStatus(t("android.failed"));
                return;
            }
            gen = attempt.begin(state, System.nanoTime());
            if (gen == 0) {
                failed = true;
                setStatus(t("android.failed"));
                return;
            }
            proof = p;
            liveGen = gen;
            attemptResetEpoch = resetEpoch;
            attemptActivity = activity;
            if (guest) {
                startGuest(gen, url); // no browser: the guest start only redirects back
            } else {
                openBrowser(activity, Uri.parse(url));
            }
            armed = true;
            failed = false;
            setStatus(t(guest ? "android.finishing" : "android.browser"));
            bindButtons();
        } catch (Exception e) {
            logFailure("browser-start", e);
            failed = true;
            setStatus(t("android.failed"));
        } finally {
            if (!armed) {
                if (gen != 0) {
                    attempt.cancel(gen);
                }
                if (liveGen == gen) {
                    liveGen = 0;
                    proof = null;
                    attemptActivity = null;
                    attemptResetEpoch = 0;
                }
            }
        }
    }

    private static void retry(Activity activity) {
        if (liveGen != 0 && attempt.live(liveGen, System.nanoTime())) {
            abandon();
            cancelled = true;
            failed = false;
            bindButtons();
            return;
        }
        if (failed) {
            start(activity, lastGuest);
        }
    }

    private static final String ACTION_CUSTOM_TABS_SERVICE =
            "android.support.customtabs.action.CustomTabsService";

    private static void openBrowser(Activity activity, Uri uri) {
        String preferred = pickCustomTabsPackage(activity);
        try {
            Class<?> builderCls = Class.forName("androidx.browser.customtabs.CustomTabsIntent$Builder");
            Object builder = builderCls.getConstructor().newInstance();
            Object tabs = builderCls.getMethod("build").invoke(builder);
            if (preferred != null) {
                Intent ctIntent = customTabsIntent(tabs);
                if (ctIntent != null) {
                    ctIntent.setPackage(preferred);
                }
            }
            tabs.getClass().getMethod("launchUrl", Context.class, Uri.class).invoke(tabs, activity, uri);
            return;
        } catch (Throwable ignored) {
            // Custom Tabs is in the APK; ACTION_VIEW is the fallback. Do not log the URL.
        }
        Intent fallback = new Intent(Intent.ACTION_VIEW, uri);
        if (preferred != null) {
            fallback.setPackage(preferred);
            try {
                activity.startActivity(fallback);
                return;
            } catch (Throwable ignored) {
                fallback.setPackage(null);
            }
        }
        activity.startActivity(fallback);
    }

    private static String pickCustomTabsPackage(Context context) {
        try {
            PackageManager pm = context.getPackageManager();
            if (pm == null) {
                return null;
            }
            Intent probe = new Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com"));
            probe.addCategory(Intent.CATEGORY_BROWSABLE);
            ResolveInfo def = pm.resolveActivity(probe, PackageManager.MATCH_DEFAULT_ONLY);
            String defaultPkg = (def != null && def.activityInfo != null) ? def.activityInfo.packageName : null;
            int flags = Build.VERSION.SDK_INT >= 23 ? PackageManager.MATCH_ALL : 0;
            List<ResolveInfo> resolved = pm.queryIntentActivities(probe, flags);
            if (resolved == null || resolved.isEmpty()) {
                return null;
            }
            List<String> ctPkgs = new ArrayList<String>();
            for (ResolveInfo ri : resolved) {
                if (ri == null || ri.activityInfo == null || ri.activityInfo.packageName == null) {
                    continue;
                }
                String pkg = ri.activityInfo.packageName;
                Intent svc = new Intent(ACTION_CUSTOM_TABS_SERVICE);
                svc.setPackage(pkg);
                if (pm.resolveService(svc, 0) != null) {
                    ctPkgs.add(pkg);
                }
            }
            return BrowserPicker.pick(defaultPkg, ctPkgs);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static Intent customTabsIntent(Object tabs) {
        try {
            Object v = tabs.getClass().getField("intent").get(tabs);
            if (v instanceof Intent) {
                return (Intent) v;
            }
        } catch (Throwable ignored) {
        }
        Intent found = null;
        for (Field f : tabs.getClass().getFields()) {
            if (f.getType() == Intent.class) {
                if (found != null) {
                    return null;
                }
                try {
                    found = (Intent) f.get(tabs);
                } catch (Throwable ignored) {
                    return null;
                }
            }
        }
        return found;
    }

    /**
     * Main thread, from AuthReturn. Stages a raspberry://auth return for the live attempt;
     * anything else is ignored. The exchange still waits for the owner activity to resume.
     */
    static void onAuthReturn(Uri data) {
        int gen = liveGen;
        Pkce p = proof;
        if (gen == 0 || p == null || data == null) {
            return;
        }
        int decision = attempt.onCallback(gen, Callback.parseTarget(data.toString()), p.verifier, System.nanoTime());
        if (decision == Attempt.IGNORE) {
            return;
        }
        proof = null;
        if (decision == Attempt.FAIL) {
            logStep("callback");
            markFailed(gen);
            return;
        }
        maybeStartExchange(gen);
    }

    /** Claims the staged ticket only while its owning activity is lifecycle-resumed. */
    private static void maybeStartExchange(final int gen) {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            MAIN.post(new Runnable() {
                public void run() {
                    maybeStartExchange(gen);
                }
            });
            return;
        }
        if (gen == 0 || liveGen != gen) {
            return;
        }
        long now = System.nanoTime();
        if (!attempt.live(gen, now)) {
            logStep("exchange-expired");
            failed = true;
            liveGen = 0;
            attemptActivity = null;
            attemptResetEpoch = 0;
            setStatus(t("android.failed"));
            bindButtons();
            return;
        }
        if (!ownerOpen()) {
            abandon();
            return;
        }
        boolean foreground = ownerForeground();
        final Attempt.Exchange exchange = attempt.claimExchange(gen, now, foreground);
        if (exchange == null) {
            if (attempt.pending(gen)) {
                setStatus(t("android.finishing"));
                bindButtons();
            }
            return;
        }
        setStatus(t("android.finishing"));
        bindButtons();
        try {
            Thread thread = new Thread(new Runnable() {
                public void run() {
                    finishExchange(gen, exchange);
                }
            }, "raspberry-exchange");
            thread.setDaemon(true);
            thread.start();
        } catch (RuntimeException e) {
            exchange.clear();
            attempt.fail(gen);
            logFailure("exchange-start", e);
            markFailed(gen);
        }
    }

    /**
     * The HTTP call runs off the UI thread. The credential write is returned to the main thread
     * and re-checks this generation, both deadlines, and that the owner is still open.
     */
    private static void finishExchange(final int gen, final Attempt.Exchange exchange) {
        String code = null;
        try {
            code = postExchange(exchange);
        } catch (Exception e) {
            logFailure("exchange", e);
        } finally {
            exchange.clear();
        }
        final String got = code;
        MAIN.post(new Runnable() {
            public void run() {
                if (liveGen != gen) {
                    return; // cancelled, or a newer attempt owns the store
                }
                if (!reauth.canCommit(attemptResetEpoch)) {
                    attempt.cancel(gen);
                    liveGen = 0;
                    attemptActivity = null;
                    attemptResetEpoch = 0;
                    return;
                }
                if (!ownerOpen()) {
                    attempt.cancel(gen);
                    liveGen = 0;
                    attemptActivity = null;
                    attemptResetEpoch = 0;
                    return;
                }
                final long commitEpoch = attemptResetEpoch;
                if (got != null && attempt.commit(gen, System.nanoTime(), new Attempt.Writer() {
                    public boolean write() {
                        // Re-read under the attempt lock. An earlier open check must not authorize.
                        return reauth.canCommit(commitEpoch) && ownerOpen() && store(got);
                    }
                })) {
                    liveGen = 0;
                    attemptActivity = null;
                    attemptResetEpoch = 0;
                    ServerList list = servers;
                    if (list != null) {
                        list.recordSignIn();
                    }
                    launchCardPending = false; // just signed in: no Continue card in this run
                    if (app == null || deviceUuid(app).length() == 0) {
                        failed = true;
                        bindButtons();
                        return;
                    }
                    if (reauth.isRequired()) {
                        if (!reauth.canComplete(commitEpoch)
                                || !nativeOnReauthComplete(commitEpoch, got)
                                || !reauth.completeReauth(commitEpoch)) {
                            logStep("reauth-complete");
                            failed = true;
                            bindButtons();
                            return;
                        }
                    }
                    dismiss();
                    return;
                }
                attempt.fail(gen);
                markFailed(gen);
            }
        });
    }

    private static boolean ownerForeground() {
        Activity owner = attemptActivity;
        return lifecycleApplication != null && ownerOpen() && resumedActivity == owner;
    }

    /** The activity that started this attempt, still able to receive the result. */
    private static boolean ownerOpen() {
        Activity owner = attemptActivity;
        return owner != null && !owner.isFinishing() && !owner.isDestroyed();
    }

    private static boolean store(String code) {
        Context context = app;
        Descriptor current = endpoint;
        if (context == null || current == null || !UuidShape.ok(code)) {
            return false;
        }
        String origin = "https://" + current.httpsAuthority();
        // A fresh SSO must not send the previous endpoint's AV_AUTH to this origin.
        if (!SessionCookie.clear(context.getFilesDir())) {
            logStep("credential-store");
            return false;
        }
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        SharedPreferences.Editor ed = prefs.edit();
        ed.putBoolean(PREF_MARKER, true);
        ed.putString(PREF_UUID, code);
        ed.putString(PREF_ORIGIN, origin);
        boolean stored = false;
        boolean logged = false;
        try {
            stored = ed.commit()
                    && prefs.getBoolean(PREF_MARKER, false)
                    && code.equals(prefs.getString(PREF_UUID, ""))
                    && origin.equals(prefs.getString(PREF_ORIGIN, ""));
        } catch (RuntimeException e) {
            logFailure("credential-store", e);
            logged = true;
            stored = false;
        }
        if (!stored) {
            clearLoginVerified(prefs);
            if (!logged) {
                logStep("credential-store");
            }
            return false;
        }
        return true;
    }

    private static boolean ensureCleanupForAuth(Context context) {
        if (reauth.canStartAuth()) {
            return true;
        }
        long epoch = reauth.currentEpoch();
        boolean cleaned = clearAuthStorage(context);
        reauth.markCleanupResult(epoch, cleaned);
        if (!cleaned) {
            logStep("reset-cleanup");
        }
        return reauth.canStartAuth();
    }

    private static boolean clearAuthStorage(final Context context) {
        if (context == null) {
            return false;
        }
        return ReauthState.clearNarrowly(new ReauthState.AuthStore() {
            public boolean clearCookie() {
                boolean ok = SessionCookie.clear(context.getFilesDir());
                if (!ok) {
                    logStep("cookie-clear");
                }
                return ok;
            }

            public boolean clearPrefsAndVerify() {
                try {
                    return clearLoginVerified(PreferenceManager.getDefaultSharedPreferences(context));
                } catch (RuntimeException e) {
                    logFailure("credential-clear", e);
                    return false;
                }
            }
        });
    }

    private static boolean clearLoginVerified(SharedPreferences prefs) {
        if (prefs == null) {
            return false;
        }
        try {
            SharedPreferences.Editor ed = prefs.edit();
            ed.remove(PREF_UUID);
            ed.remove(PREF_ORIGIN);
            ed.remove(PREF_MARKER);
            return ed.commit()
                    && !prefs.contains(PREF_UUID)
                    && !prefs.contains(PREF_ORIGIN)
                    && !prefs.getBoolean(PREF_MARKER, false);
        } catch (RuntimeException e) {
            // a failed commit must not leave an unverified login in memory
            logFailure("credential-clear", e);
            return false;
        }
    }

    // Guest sign-in in the app: start -> 302 callback -> 302 raspberry://auth?ticket=..., then the normal return path.
    private static void startGuest(final int gen, final String url) {
        new Thread(new Runnable() {
            public void run() {
                String back = null;
                try {
                    String next = guestHop(url);
                    if (!next.startsWith(AuthUrl.RETURN)) {
                        next = guestHop(next);
                    }
                    if (next.startsWith(AuthUrl.RETURN)) {
                        back = next;
                    }
                } catch (Exception e) {
                    logFailure("guest-start", e);
                }
                final String result = back;
                MAIN.post(new Runnable() {
                    public void run() {
                        if (result == null) {
                            markFailed(gen);
                        } else {
                            onAuthReturn(Uri.parse(result));
                        }
                    }
                });
            }
        }, "raspberry-guest").start();
    }

    /** One GET that must answer 302; returns the redirect (https on the endpoint, or the raspberry:// return). */
    private static String guestHop(String url) throws Exception {
        HttpURLConnection raw = null;
        try {
            raw = (HttpURLConnection) new URL(url).openConnection();
            if (!(raw instanceof HttpsURLConnection)) {
                throw new IOException();
            }
            HttpsURLConnection conn = (HttpsURLConnection) raw;
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(15000);
            conn.setReadTimeout(15000);
            conn.setUseCaches(false);
            if (pin != null) {
                conn.setSSLSocketFactory(httpsFactory(pin, endpoint.host()));
            }
            int status = conn.getResponseCode();
            String loc = conn.getHeaderField("Location");
            discard(status >= 400 ? conn.getErrorStream() : conn.getInputStream());
            if (status != 302 || loc == null) {
                throw new IOException("guest status " + status);
            }
            if (loc.startsWith(AuthUrl.RETURN)) {
                return loc;
            }
            String next = new java.net.URI(url).resolve(loc).toString();
            if (!next.startsWith("https://" + endpoint.httpsAuthority() + "/")) {
                throw new IOException("guest redirect");
            }
            return next;
        } finally {
            if (raw != null) {
                raw.disconnect();
            }
        }
    }

    private static String postExchange(Attempt.Exchange exchange) throws Exception {
        byte[] body = exchange.body();
        if (body == null || body.length > 4096) {
            if (body != null) {
                Arrays.fill(body, (byte) 0);
            }
            throw new IOException();
        }
        HttpURLConnection raw = null;
        byte[] response = null;
        try {
            raw = (HttpURLConnection) new URL(AuthUrl.exchange(endpoint)).openConnection();
            if (!(raw instanceof HttpsURLConnection)) {
                throw new IOException();
            }
            HttpsURLConnection conn = (HttpsURLConnection) raw;
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(15000);
            conn.setReadTimeout(15000);
            conn.setUseCaches(false);
            conn.setDoOutput(true);
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            conn.setRequestProperty("Accept", "application/json");
            conn.setFixedLengthStreamingMode(body.length);
            conn.setSSLSocketFactory(httpsFactory(pin, endpoint.host()));
            OutputStream out = conn.getOutputStream();
            out.write(body);
            out.close();
            int status = conn.getResponseCode();
            if (status != 200) {
                discard(conn.getErrorStream());
                throw new IOException();
            }
            response = readCap(conn.getInputStream(), MAX_BODY, false);
            String code = Json.uniqueCode(new String(response, StandardCharsets.UTF_8));
            if (code == null) {
                throw new IOException();
            }
            return code;
        } finally {
            Arrays.fill(body, (byte) 0);
            if (response != null) {
                Arrays.fill(response, (byte) 0);
            }
            if (raw != null) {
                raw.disconnect();
            }
        }
    }

    /**
     * HTTPS socket factory for Raspberry's own connections (OAuth exchange and routed notices).
     * Trusts the Android system store first and supplements it with BundledRoots (ISRG and GTS
     * roots missing from Android 6.0/7.0 or needed after GlobalSign cross-sign expiry).
     * Never disables certificate or hostname validation. When an explicit developer pin is set,
     * requires platform/supplemental chain + X509TrustManagerExtensions host validation plus
     * leaf DER SHA-256 match.
     */
    private static SSLSocketFactory httpsFactory(final byte[] expect, final String host) throws Exception {
        synchronized (Raspberry.class) {
            if (expect == null) {
                if (httpsDefault != null) {
                    return httpsDefault;
                }
                X509TrustManager systemTm = BundledRoots.systemTrustManager();
                X509TrustManager bundledTm = BundledRoots.trustManager();
                CombinedTrustManager combined = new CombinedTrustManager(systemTm, bundledTm);
                CombinedTrustManager.HostChainChecker systemHost = hostCheckerOrNull(systemTm);
                CombinedTrustManager.HostChainChecker bundledHost = hostCheckerOrNull(bundledTm);
                TrustManager tm = (systemHost != null && bundledHost != null)
                        ? new HostAwareTrustManager(combined, systemHost, bundledHost)
                        : combined;
                SSLContext sc = SSLContext.getInstance("TLS");
                sc.init(null, new TrustManager[] {tm}, null);
                httpsDefault = sc.getSocketFactory();
                return httpsDefault;
            }
            if (expect.length != 32 || host == null || host.length() == 0) {
                throw new CertificateException("pin");
            }
            if (pinned != null && host.equals(pinnedHost) && HexPin.eq(pinnedPin, expect)) {
                return pinned;
            }
            X509TrustManager systemTm = BundledRoots.systemTrustManager();
            X509TrustManager bundledTm = BundledRoots.trustManager();
            final CombinedTrustManager combined = new CombinedTrustManager(systemTm, bundledTm);
            final CombinedTrustManager.HostChainChecker systemHost = hostCheckerOrNull(systemTm);
            final CombinedTrustManager.HostChainChecker bundledHost = hostCheckerOrNull(bundledTm);
            if (systemHost == null || bundledHost == null) {
                throw new CertificateException("pin");
            }
            final String endpointHost = host;
            final byte[] expectCopy = expect.clone();
            TrustManager wrapped = new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                    combined.checkClientTrusted(chain, authType);
                }

                public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                    combined.checkServerTrusted(chain, authType);
                    List<X509Certificate> checked = CombinedTrustManager.checkServerTrustedWithHost(
                            chain, authType, endpointHost, systemHost, bundledHost);
                    CombinedTrustManager.verifyLeafPin(checked, expectCopy);
                }

                public X509Certificate[] getAcceptedIssuers() {
                    return combined.getAcceptedIssuers();
                }
            };
            SSLContext sc = SSLContext.getInstance("TLS");
            sc.init(null, new TrustManager[] {wrapped}, null);
            pinned = sc.getSocketFactory();
            pinnedHost = host;
            pinnedPin = expectCopy;
            return pinned;
        }
    }

    private static CombinedTrustManager.HostChainChecker hostCheckerOrNull(X509TrustManager tm) {
        try {
            final X509TrustManagerExtensions ext = new X509TrustManagerExtensions(tm);
            return new CombinedTrustManager.HostChainChecker() {
                public List<X509Certificate> checkServerTrusted(
                        X509Certificate[] chain, String authType, String host) throws CertificateException {
                    return ext.checkServerTrusted(chain, authType, host);
                }
            };
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static final class HostAwareTrustManager implements X509TrustManager {
        private final CombinedTrustManager combined;
        private final CombinedTrustManager.HostChainChecker primaryHost;
        private final CombinedTrustManager.HostChainChecker fallbackHost;

        HostAwareTrustManager(
                CombinedTrustManager combined,
                CombinedTrustManager.HostChainChecker primaryHost,
                CombinedTrustManager.HostChainChecker fallbackHost) {
            this.combined = combined;
            this.primaryHost = primaryHost;
            this.fallbackHost = fallbackHost;
        }

        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            combined.checkClientTrusted(chain, authType);
        }

        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            combined.checkServerTrusted(chain, authType);
        }

        @SuppressWarnings("unused")
        public List<X509Certificate> checkServerTrusted(
                X509Certificate[] chain, String authType, String host) throws CertificateException {
            return CombinedTrustManager.checkServerTrustedWithHost(
                    chain, authType, host, primaryHost, fallbackHost);
        }

        public X509Certificate[] getAcceptedIssuers() {
            return combined.getAcceptedIssuers();
        }
    }

    private static void discard(InputStream in) {
        if (in == null) {
            return;
        }
        try {
            byte[] buf = new byte[1024];
            int n = 0;
            int got = 0;
            while (got < 1024 && (n = in.read(buf)) >= 0) {
                got += n;
            }
        } catch (Exception e) {
            logFailure("exchange-error-body", e);
        }
    }

    private static void markFailed(final int gen) {
        MAIN.post(new Runnable() {
            public void run() {
                if (liveGen != gen) {
                    return;
                }
                failed = true;
                liveGen = 0;
                attemptActivity = null;
                attemptResetEpoch = 0;
                setStatus(t("android.failed"));
                bindButtons();
            }
        });
    }

    private static void abandon() {
        int gen = liveGen;
        if (gen != 0) {
            attempt.cancel(gen);
        }
        proof = null;
        liveGen = 0;
        attemptActivity = null;
        attemptResetEpoch = 0;
        cancelled = false;
    }

    private static void logFailure(String step, Exception error) {
        Log.w("raspberry", "auth-step=" + step + " exception=" + error.getClass().getName());
    }

    private static void logStep(String step) {
        Log.w("raspberry", "auth-step=" + step);
    }

    private static void setStatus(final String text) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            if (statusView != null) {
                statusView.setText(text);
            }
            return;
        }
        MAIN.post(new Runnable() {
            public void run() {
                if (statusView != null) {
                    statusView.setText(text);
                }
            }
        });
    }

    private static void dismiss() {
        Dialog d = dialog;
        dialog = null;
        dialogActivity = null;
        statusView = null;
        discordBtn = null;
        guestBtn = null;
        retryBtn = null;
        launchCard = false;
        titleView = null;
        exitBtn = null;
        serverBtn = null;
        languageBtn = null;
        if (d != null) {
            try {
                d.dismiss();
            } catch (RuntimeException ignored) {
                // the activity is already gone
            }
        }
    }
}
