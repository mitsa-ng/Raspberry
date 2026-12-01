package dev.raspberry.core;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Text of the sign-in dialog and its server dialogs in the game's languages: en, zh-Hant, ja, ko, th (the order of
 * CODES; the same keys as iOS RBSignInStrings for the shared texts). The player's choice is kept in language.txt in
 * the given directory; until then the device's language is used.
 */
public final class SignInText {
    public static final String[] CODES = {"en", "zh-Hant", "ja", "ko", "th"};
    public static final String[] NAMES = {"English", "繁體中文", "日本語", "한국어", "ไทย"};
    static final String FILE = "language.txt";

    private static final Map<String, String[]> TABLE = new HashMap<String, String[]>();

    private static void put(String key, String en, String zh, String ja, String ko, String th) {
        TABLE.put(key, new String[] {en, zh, ja, ko, th});
    }

    static {
        put("android.title", "Discord sign-in", "Discord 登入", "Discordサインイン", "Discord 로그인",
                "ลงชื่อเข้าใช้ด้วย Discord");
        put("android.discord", "Discord", "Discord", "Discord", "Discord", "Discord");
        put("android.guest", "Play as Guest", "以訪客身分遊玩", "ゲストで遊ぶ", "게스트로 플레이", "เล่นในฐานะผู้เยี่ยมชม");
        put("android.signin", "Sign in", "登入", "サインイン", "로그인", "ลงชื่อเข้าใช้");
        put("android.retry", "Retry", "重試", "再試行", "다시 시도", "ลองอีกครั้ง");
        put("android.exit", "Exit", "離開", "終了", "종료", "ออก");
        put("android.unavailable", "Sign-in is unavailable.", "目前無法登入。", "サインインできません。",
                "로그인할 수 없습니다.", "ไม่สามารถลงชื่อเข้าใช้ได้");
        put("android.finishing", "Finishing sign-in.", "正在完成登入。", "サインインを完了しています。",
                "로그인을 완료하는 중입니다.", "กำลังลงชื่อเข้าใช้ให้เสร็จ");
        put("android.browser", "Waiting for the browser.", "正在等待瀏覽器。", "ブラウザを待っています。",
                "브라우저를 기다리는 중입니다.", "กำลังรอเบราว์เซอร์");
        put("android.cancelled", "Cancelled. Tap Discord to try again.", "已取消。點 Discord 重試。",
                "キャンセルしました。Discordをタップして再試行してください。", "취소되었습니다. Discord를 눌러 다시 시도하세요.",
                "ยกเลิกแล้ว แตะ Discord เพื่อลองอีกครั้ง");
        put("android.failed", "Sign-in failed. Tap Retry.", "登入失敗。請點「重試」。",
                "サインインに失敗しました。「再試行」をタップしてください。", "로그인에 실패했습니다. 다시 시도를 누르세요.",
                "ลงชื่อเข้าใช้ไม่สำเร็จ แตะ ลองอีกครั้ง");
        put("android.continue", "Sign in with Discord to continue.", "使用 Discord 登入以繼續。",
                "続けるには、Discordでサインインしてください。", "계속하려면 Discord로 로그인하세요.",
                "ลงชื่อเข้าใช้ด้วย Discord เพื่อดำเนินการต่อ");
        put("server.row", "Server: %s", "伺服器：%s", "サーバー：%s", "서버: %s", "เซิร์ฟเวอร์: %s");
        put("server.title", "Server", "伺服器", "サーバー", "서버", "เซิร์ฟเวอร์");
        put("server.add.menu", "Add server…", "新增伺服器…", "サーバーを追加…", "서버 추가…", "เพิ่มเซิร์ฟเวอร์…");
        put("server.edit.menu", "Edit or remove…", "編輯或移除…", "編集または削除…", "편집 또는 삭제…", "แก้ไขหรือลบ…");
        put("server.add.title", "Add server", "新增伺服器", "サーバーを追加", "서버 추가", "เพิ่มเซิร์ฟเวอร์");
        put("server.edit.title", "Edit server", "編輯伺服器", "サーバーを編集", "서버 편집", "แก้ไขเซิร์ฟเวอร์");
        put("server.edit.list", "Edit or remove a server", "編輯或移除伺服器", "サーバーを編集または削除",
                "서버 편집 또는 삭제", "แก้ไขหรือลบเซิร์ฟเวอร์");
        put("server.help", "Host name or IPv4 address. Ports only when the server moved them, e.g. 443=8443,80=8080.",
                "主機名稱或 IPv4 位址。只有伺服器改過連接埠時才需要填，例如 443=8443,80=8080。",
                "ホスト名またはIPv4アドレス。ポートはサーバーが変更している場合のみ（例：443=8443,80=8080）。",
                "호스트 이름 또는 IPv4 주소. 포트는 서버가 바꾼 경우에만 입력하세요(예: 443=8443,80=8080).",
                "ชื่อโฮสต์หรือที่อยู่ IPv4 ใส่พอร์ตเฉพาะเมื่อเซิร์ฟเวอร์เปลี่ยนพอร์ต เช่น 443=8443,80=8080");
        put("server.ports", "Ports (optional)", "連接埠（選填）", "ポート（任意）", "포트(선택)", "พอร์ต (ไม่บังคับ)");
        put("server.name", "Name (optional)", "名稱（選填）", "名前（任意）", "이름(선택)", "ชื่อ (ไม่บังคับ)");
        put("server.name.festivity", "Festivity official server", "Festivity官方伺服器", "Festivity公式サーバー",
                "Festivity 공식 서버", "เซิร์ฟเวอร์ทางการ Festivity");
        put("server.name.naot", "Naot test server", "Naot測試伺服器", "Naotテストサーバー", "Naot 테스트 서버",
                "เซิร์ฟเวอร์ทดสอบ Naot");
        put("server.connect", "Connect", "連線", "接続", "연결", "เชื่อมต่อ");
        put("server.save", "Save", "儲存", "保存", "저장", "บันทึก");
        put("server.remove", "Remove", "移除", "削除", "삭제", "ลบ");
        put("server.invalid.title", "Not a valid server", "伺服器無效", "無効なサーバーです", "올바른 서버가 아닙니다",
                "เซิร์ฟเวอร์ไม่ถูกต้อง");
        put("server.invalid.message", "Check the host name and the ports.", "請檢查主機名稱和連接埠。",
                "ホスト名とポートを確認してください。", "호스트 이름과 포트를 확인하세요.", "ตรวจสอบชื่อโฮสต์และพอร์ต");
        put("server.changed.title", "Server changed", "已切換伺服器", "サーバーを変更しました", "서버가 변경되었습니다",
                "เปลี่ยนเซิร์ฟเวอร์แล้ว");
        put("server.changed.message", "LINE PLAY will close. Open it again to connect to %s.",
                "LINE PLAY 將關閉，重新開啟後會連線到 %s。", "LINE PLAYを終了します。もう一度開くと%sに接続します。",
                "LINE PLAY가 종료됩니다. 다시 열면 %s에 연결됩니다.", "LINE PLAY จะปิดลง เปิดอีกครั้งเพื่อเชื่อมต่อกับ %s");
        put("ok", "OK", "確定", "OK", "확인", "ตกลง");
        put("cancel", "Cancel", "取消", "キャンセル", "취소", "ยกเลิก");
        put("launch.title", "LINE PLAY", "LINE PLAY", "LINE PLAY", "LINE PLAY", "LINE PLAY");
        put("launch.continue", "Continue", "繼續", "続ける", "계속", "ดำเนินการต่อ");
        put("status.signedin", "Signed in.", "已登入。", "サインインしました。", "로그인되었습니다.", "ลงชื่อเข้าใช้แล้ว");
        put("language.title", "Language", "語言", "言語", "언어", "ภาษา");
    }

    private final File dir;
    private final Locale device;

    /** dir may be null: the device's language, nothing saved. */
    public SignInText(File dir, Locale device) {
        this.dir = dir;
        this.device = device;
    }

    static String[] keys() {
        return TABLE.keySet().toArray(new String[0]);
    }

    /** The player's language, else the device's when it is one of CODES, else en. */
    public String language() {
        String saved = readSaved();
        for (String code : CODES) {
            if (code.equals(saved)) {
                return code;
            }
        }
        return forLocale(device);
    }

    static String forLocale(Locale locale) {
        if (locale == null) {
            return "en";
        }
        String lang = locale.getLanguage().toLowerCase(Locale.ROOT);
        if (lang.equals("zh")) {
            String script = locale.getScript();
            String country = locale.getCountry().toUpperCase(Locale.ROOT);
            if ("Hant".equals(script) || country.equals("TW") || country.equals("HK") || country.equals("MO")) {
                return "zh-Hant";
            }
            return "en";
        }
        if (lang.equals("ja") || lang.equals("ko") || lang.equals("th")) {
            return lang;
        }
        return "en";
    }

    /** Keeps code as the player's language; ignored when it is not one of CODES. */
    public void setLanguage(String code) {
        for (String c : CODES) {
            if (c.equals(code)) {
                writeSaved(code);
                return;
            }
        }
    }

    public String text(String key) {
        String t = forLanguage(key, language());
        if (t == null) {
            t = forLanguage(key, "en");
        }
        return t != null ? t : key;
    }

    /** text(key) with its "%s" replaced by value. */
    public String text(String key, String value) {
        return text(key).replace("%s", value);
    }

    public static String nameOf(String code) {
        for (int i = 0; i < CODES.length; i++) {
            if (CODES[i].equals(code)) {
                return NAMES[i];
            }
        }
        return code;
    }

    static String forLanguage(String key, String code) {
        String[] row = TABLE.get(key);
        if (row == null) {
            return null;
        }
        for (int i = 0; i < CODES.length; i++) {
            if (CODES[i].equals(code)) {
                return i < row.length && row[i] != null && row[i].length() > 0 ? row[i] : null;
            }
        }
        return null;
    }

    private String readSaved() {
        if (dir == null) {
            return null;
        }
        File f = new File(dir, FILE);
        if (!f.isFile() || f.length() > 64) {
            return null;
        }
        FileInputStream in = null;
        try {
            in = new FileInputStream(f);
            byte[] buf = new byte[64];
            int n = in.read(buf);
            return n > 0 ? new String(buf, 0, n, StandardCharsets.UTF_8).trim() : null;
        } catch (IOException e) {
            return null;
        } finally {
            if (in != null) {
                try {
                    in.close();
                } catch (IOException e) {
                    // ignore
                }
            }
        }
    }

    private void writeSaved(String code) {
        if (dir == null || (!dir.isDirectory() && !dir.mkdirs())) {
            return;
        }
        File tmp = new File(dir, FILE + ".tmp");
        FileOutputStream out = null;
        try {
            out = new FileOutputStream(tmp);
            out.write(code.getBytes(StandardCharsets.UTF_8));
            out.getFD().sync();
        } catch (IOException e) {
            tmp.delete();
            return;
        } finally {
            if (out != null) {
                try {
                    out.close();
                } catch (IOException e) {
                    // ignore
                }
            }
        }
        tmp.renameTo(new File(dir, FILE));
    }
}
