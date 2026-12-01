package dev.raspberry;

import android.app.Activity;
import android.app.AlertDialog;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.TextView;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;

/**
 * Optional QoL "item-download" (docs/qol.md): Settings → Manage Storage gets a "download all item resources" button.
 * The game fetches item art (files/item/<kind>/<id>/<file>) one item at a time when a shop or room first shows it;
 * the button reads the server's manifest (GET /cherry/items/manifest.txt, "kind/id/file" lines) and downloads every
 * listed file the device lacks from /arts_item_<kind>_<id>/<file>, the URL the game itself uses.
 * native/qol_itemdl_android.c calls {@link Raspberry#itemDownloadPage} when the page is built or destroyed.
 */
final class ItemDownload {
    private static final Pattern KIND = Pattern.compile("[a-z]{1,16}");
    private static final Pattern ID = Pattern.compile("[0-9]{1,18}");
    private static final Pattern FILE = Pattern.compile("[A-Za-z0-9._-]{1,128}");
    private static final int THREADS = 8;
    private static final Handler MAIN = new Handler(Looper.getMainLooper());

    private static long layer;
    private static Button button;
    private static TextView status;
    private static volatile boolean running;
    private static final AtomicBoolean stop = new AtomicBoolean();
    private static int total;
    private static final AtomicInteger done = new AtomicInteger();
    private static final AtomicInteger failed = new AtomicInteger();

    private ItemDownload() {}

    private static final String[][] TEXT = {
        // en, zh, ja, ko, th
        {"Download all item resources", "下載全部道具資源", "アイテムリソースをすべてダウンロード", "아이템 리소스 모두 다운로드", "ดาวน์โหลดทรัพยากรไอเทมทั้งหมด"},
        {"Checking…", "檢查中…", "確認中…", "확인 중…", "กำลังตรวจสอบ…"},
        {"Downloading %d / %d (tap to stop)", "下載中 %d / %d（點一下停止）", "ダウンロード中 %d / %d（タップで停止）", "다운로드 중 %d / %d (탭하면 중지)", "กำลังดาวน์โหลด %d / %d (แตะเพื่อหยุด)"},
        {"Done: %d files downloaded", "完成：已下載 %d 個檔案", "完了：%d ファイルをダウンロードしました", "완료: %d개 파일 다운로드", "เสร็จแล้ว: ดาวน์โหลด %d ไฟล์"},
        {"Done: %d downloaded, %d failed", "完成：已下載 %d 個，%d 個失敗", "完了：%d 件成功、%d 件失敗", "완료: %d개 다운로드, %d개 실패", "เสร็จแล้ว: สำเร็จ %d ล้มเหลว %d"},
        {"All item resources are already on this device", "所有道具資源都已在這台裝置上", "すべてのアイテムリソースはダウンロード済みです", "모든 아이템 리소스가 이미 기기에 있습니다", "ทรัพยากรไอเทมทั้งหมดอยู่ในเครื่องแล้ว"},
        {"Download %d item files from the server? This may use a lot of data; Wi-Fi is recommended.",
         "要從伺服器下載 %d 個道具檔案嗎？可能會使用大量流量，建議使用 Wi-Fi。",
         "サーバーから %d 個のアイテムファイルをダウンロードしますか？通信量が多くなる場合があります。Wi-Fi をおすすめします。",
         "서버에서 아이템 파일 %d개를 다운로드할까요? 데이터를 많이 사용할 수 있으니 Wi-Fi를 권장합니다.",
         "ดาวน์โหลดไฟล์ไอเทม %d ไฟล์จากเซิร์ฟเวอร์ไหม? อาจใช้อินเทอร์เน็ตมาก แนะนำให้ใช้ Wi-Fi"},
        {"Download", "下載", "ダウンロード", "다운로드", "ดาวน์โหลด"},
        {"Cancel", "取消", "キャンセル", "취소", "ยกเลิก"},
        {"Could not reach the server. Please try again later.", "無法連線到伺服器，請稍後再試。", "サーバーに接続できませんでした。しばらくしてからお試しください。", "서버에 연결할 수 없습니다. 잠시 후 다시 시도해 주세요.", "เชื่อมต่อเซิร์ฟเวอร์ไม่ได้ โปรดลองอีกครั้งภายหลัง"},
        {"Stopped: %d files downloaded", "已停止：已下載 %d 個檔案", "停止：%d ファイルをダウンロードしました", "중지됨: %d개 파일 다운로드", "หยุดแล้ว: ดาวน์โหลด %d ไฟล์"},
    };
    private static final int T_TITLE = 0, T_CHECK = 1, T_PROGRESS = 2, T_DONE = 3, T_DONE_FAIL = 4, T_NOTHING = 5,
        T_CONFIRM = 6, T_OK = 7, T_CANCEL = 8, T_ERROR = 9, T_STOPPED = 10;

    private static String text(int id) {
        String lang = Locale.getDefault().getLanguage();
        int col = lang.equals("zh") ? 1 : lang.equals("ja") ? 2 : lang.equals("ko") ? 3 : lang.equals("th") ? 4 : 0;
        return TEXT[id][col];
    }

    /** The page was built (shown) or destroyed; any thread. */
    static void page(final long l, final boolean shown) {
        MAIN.post(new Runnable() {
            @Override
            public void run() {
                if (shown) {
                    show(l);
                } else if (layer == l) {
                    hide();
                }
            }
        });
    }

    private static int dp(Activity a, float v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, a.getResources().getDisplayMetrics());
    }

    private static void show(long l) {
        Activity a = Raspberry.currentActivity();
        if (a == null) {
            return;
        }
        layer = l;
        ViewGroup root = (ViewGroup) a.getWindow().getDecorView();
        if (button == null) {
            button = new Button(a);
            GradientDrawable bg = new GradientDrawable();
            bg.setColor(Color.rgb(0, 181, 222));
            bg.setCornerRadius(dp(a, 14));
            button.setBackground(bg);
            button.setTextColor(Color.WHITE);
            button.setAllCaps(false);
            button.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17);
            button.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    tapped();
                }
            });
            status = new TextView(a);
            status.setTextColor(Color.rgb(115, 115, 115));
            status.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
            status.setGravity(Gravity.CENTER);
        }
        detach();
        int h = root.getHeight() > 0 ? root.getHeight() : a.getResources().getDisplayMetrics().heightPixels;
        FrameLayout.LayoutParams bp = new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(a, 52));
        bp.leftMargin = bp.rightMargin = dp(a, 32);
        bp.topMargin = (int) (h * 0.62f);
        FrameLayout.LayoutParams sp = new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(a, 40));
        sp.leftMargin = sp.rightMargin = dp(a, 24);
        sp.topMargin = bp.topMargin + dp(a, 58);
        root.addView(button, bp);
        root.addView(status, sp);
        refresh();
    }

    private static void detach() {
        for (View v : new View[] {button, status}) {
            if (v != null && v.getParent() instanceof ViewGroup) {
                ((ViewGroup) v.getParent()).removeView(v);
            }
        }
    }

    private static void hide() {
        layer = 0;
        detach();
    }

    private static void refresh() {
        if (button == null) {
            return;
        }
        String t = text(T_TITLE);
        if (running) {
            t = total == 0 ? text(T_CHECK) : String.format(Locale.ROOT, text(T_PROGRESS), done.get() + failed.get(), total);
        }
        button.setText(t);
    }

    private static void setStatus(String s) {
        if (status != null) {
            status.setText(s);
        }
    }

    private static void tapped() {
        if (running) {
            stop.set(true);
            return;
        }
        final String origin = Raspberry.httpsOrigin();
        final Activity a = Raspberry.currentActivity();
        if (origin == null || a == null) {
            setStatus(text(T_ERROR));
            return;
        }
        running = true;
        total = 0;
        done.set(0);
        failed.set(0);
        stop.set(false);
        setStatus("");
        refresh();
        final File root = new File(a.getFilesDir(), "item");
        new Thread(new Runnable() {
            @Override
            public void run() {
                final List<String> missing = missing(origin, root);
                MAIN.post(new Runnable() {
                    @Override
                    public void run() {
                        if (missing == null) {
                            finish(text(T_ERROR));
                        } else if (missing.isEmpty()) {
                            finish(text(T_NOTHING));
                        } else {
                            confirm(missing, origin, root);
                        }
                    }
                });
            }
        }, "raspberry-item-download").start();
    }

    /** The manifest's files the device lacks ("kind/id/file"), or null when the manifest could not be read. */
    private static List<String> missing(String origin, File root) {
        try {
            HttpURLConnection c = (HttpURLConnection) new URL(origin + "/cherry/items/manifest.txt").openConnection();
            c.setConnectTimeout(15000);
            c.setReadTimeout(30000);
            c.setRequestProperty("Accept-Encoding", "gzip");
            try {
                if (c.getResponseCode() != 200) {
                    return null;
                }
                InputStream in = c.getInputStream();
                if ("gzip".equalsIgnoreCase(c.getContentEncoding())) {
                    in = new GZIPInputStream(in);
                }
                String body = new String(readAll(in, 32 << 20), StandardCharsets.UTF_8);
                List<String> out = new ArrayList<>();
                for (String line : body.split("\n")) {
                    String[] p = line.split("/");
                    if (p.length != 3 || !KIND.matcher(p[0]).matches() || !ID.matcher(p[1]).matches()
                        || !FILE.matcher(p[2]).matches() || p[2].equals(".") || p[2].equals("..")) {
                        continue;
                    }
                    if (!new File(root, line).exists()) {
                        out.add(line);
                    }
                }
                return out;
            } finally {
                c.disconnect();
            }
        } catch (Throwable t) {
            Log.w("raspberry", "qol item-download manifest " + t.getClass().getSimpleName());
            return null;
        }
    }

    private static byte[] readAll(InputStream in, int cap) throws java.io.IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[16384];
        int n;
        try {
            while ((n = in.read(buf)) > 0) {
                if (out.size() + n > cap) {
                    throw new java.io.IOException("too large");
                }
                out.write(buf, 0, n);
            }
        } finally {
            in.close();
        }
        return out.toByteArray();
    }

    private static void confirm(final List<String> files, final String origin, final File root) {
        Activity a = Raspberry.currentActivity();
        if (a == null) {
            finish("");
            return;
        }
        new AlertDialog.Builder(a)
            .setTitle(text(T_TITLE))
            .setMessage(String.format(Locale.ROOT, text(T_CONFIRM), files.size()))
            .setNegativeButton(text(T_CANCEL), (d, w) -> finish(""))
            .setPositiveButton(text(T_OK), (d, w) -> download(files, origin, root))
            .setOnCancelListener(d -> finish(""))
            .show();
    }

    private static void download(final List<String> files, final String origin, final File root) {
        total = files.size();
        refresh();
        new Thread(new Runnable() {
            @Override
            public void run() {
                ExecutorService pool = Executors.newFixedThreadPool(THREADS);
                for (final String rel : files) {
                    pool.execute(new Runnable() {
                        @Override
                        public void run() {
                            if (stop.get()) {
                                return;
                            }
                            boolean ok = fetch(origin, root, rel);
                            int n = (ok ? done.incrementAndGet() : failed.incrementAndGet());
                            if ((done.get() + failed.get()) % 25 == 0) {
                                MAIN.post(ItemDownload::refresh);
                            }
                        }
                    });
                }
                pool.shutdown();
                try {
                    pool.awaitTermination(7, TimeUnit.DAYS);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
                final boolean stopped = stop.get();
                Log.i("raspberry", "qol item-download done=" + done.get() + " failed=" + failed.get() + " stopped=" + stopped);
                MAIN.post(new Runnable() {
                    @Override
                    public void run() {
                        int d = done.get(), f = failed.get();
                        finish(stopped ? String.format(Locale.ROOT, text(T_STOPPED), d)
                            : f > 0 ? String.format(Locale.ROOT, text(T_DONE_FAIL), d, f)
                            : String.format(Locale.ROOT, text(T_DONE), d));
                    }
                });
            }
        }, "raspberry-item-download").start();
    }

    private static boolean fetch(String origin, File root, String rel) {
        String[] p = rel.split("/");
        File dest = new File(root, rel);
        File tmp = new File(dest.getPath() + ".part");
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(origin + "/arts_item_" + p[0] + "_" + p[1] + "/" + p[2]).openConnection();
            c.setConnectTimeout(15000);
            c.setReadTimeout(30000);
            if (c.getResponseCode() != 200) {
                return false;
            }
            byte[] data = readAll(c.getInputStream(), 16 << 20);
            if (data.length == 0) {
                return false;
            }
            File dir = dest.getParentFile();
            if (dir != null && !dir.isDirectory() && !dir.mkdirs() && !dir.isDirectory()) {
                return false;
            }
            try (FileOutputStream out = new FileOutputStream(tmp)) {
                out.write(data);
            }
            return tmp.renameTo(dest);
        } catch (Throwable t) {
            return false;
        } finally {
            if (c != null) {
                c.disconnect();
            }
            if (tmp.exists()) {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
        }
    }

    private static void finish(String msg) {
        running = false;
        total = 0;
        setStatus(msg);
        refresh();
    }
}
