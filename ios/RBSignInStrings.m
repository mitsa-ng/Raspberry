#import "RBSignInStrings.h"

// A file, like the server list: NSUserDefaults may not reach disk before the app is killed or exits.
static NSURL *_Nullable RBSignInLanguageFileURL(void) {
    NSURL *support = [NSFileManager.defaultManager URLsForDirectory:NSApplicationSupportDirectory
                                                          inDomains:NSUserDomainMask]
                         .firstObject;
    return [[support URLByAppendingPathComponent:@"raspberry" isDirectory:YES]
        URLByAppendingPathComponent:@"language.txt"
                        isDirectory:NO];
}

NSArray<NSString *> *RBSignInLanguageCodes(void) {
    return @[ @"en", @"zh-Hant", @"ja", @"ko", @"th" ];
}

NSString *RBSignInLanguageName(NSString *code) {
    NSDictionary *names = @{
        @"en" : @"English",
        @"zh-Hant" : @"繁體中文",
        @"ja" : @"日本語",
        @"ko" : @"한국어",
        @"th" : @"ไทย",
    };
    return names[code] ?: code;
}

// Each key: en, zh-Hant, ja, ko, th.
static NSDictionary<NSString *, NSArray<NSString *> *> *RBSignInTable(void) {
    static NSDictionary *table;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        table = @{
            @"title" : @[
                @"Sign in to LINE PLAY", @"登入 LINE PLAY", @"LINE PLAYにサインイン", @"LINE PLAY 로그인",
                @"ลงชื่อเข้าใช้ LINE PLAY"
            ],
            @"discord" : @[
                @"Sign in with Discord", @"使用 Discord 登入", @"Discordでサインイン", @"Discord로 로그인",
                @"ลงชื่อเข้าใช้ด้วย Discord"
            ],
            @"status.required" : @[
                @"Sign in with Discord to connect to this server.", @"使用 Discord 登入以連線到這個伺服器。",
                @"このサーバーに接続するには、Discordでサインインしてください。",
                @"이 서버에 연결하려면 Discord로 로그인하세요.",
                @"ลงชื่อเข้าใช้ด้วย Discord เพื่อเชื่อมต่อกับเซิร์ฟเวอร์นี้"
            ],
            @"status.handoff" : @[
                @"Finishing browser handoff...", @"正在從瀏覽器返回…", @"ブラウザから戻っています…",
                @"브라우저에서 돌아오는 중...", @"กำลังกลับจากเบราว์เซอร์..."
            ],
            @"status.exchanging" : @[
                @"Exchanging sign-in ticket...", @"正在交換登入憑證…", @"サインインチケットを交換しています…",
                @"로그인 티켓을 교환하는 중...", @"กำลังแลกตั๋วลงชื่อเข้าใช้..."
            ],
            @"status.completing" : @[
                @"Completing Discord sign-in...", @"正在完成 Discord 登入…", @"Discordのサインインを完了しています…",
                @"Discord 로그인을 완료하는 중...", @"กำลังลงชื่อเข้าใช้ด้วย Discord ให้เสร็จ..."
            ],
            @"status.cancelled" : @[
                @"Sign-in was cancelled. Tap below to try again.", @"已取消登入。請點下方按鈕重試。",
                @"サインインがキャンセルされました。下のボタンで再試行してください。",
                @"로그인이 취소되었습니다. 아래를 눌러 다시 시도하세요.",
                @"ยกเลิกการลงชื่อเข้าใช้แล้ว แตะด้านล่างเพื่อลองอีกครั้ง"
            ],
            @"status.expired" : @[
                @"Sign-in ticket expired before exchange. Tap below to try again.",
                @"登入憑證在交換前已過期。請點下方按鈕重試。",
                @"サインインチケットの有効期限が切れました。下のボタンで再試行してください。",
                @"로그인 티켓이 교환 전에 만료되었습니다. 아래를 눌러 다시 시도하세요.",
                @"ตั๋วลงชื่อเข้าใช้หมดอายุก่อนแลก แตะด้านล่างเพื่อลองอีกครั้ง"
            ],
            @"status.foreground" : @[
                @"Sign-in paused because window lost foreground. Tap below to try again.",
                @"視窗離開前景，登入已暫停。請點下方按鈕重試。",
                @"画面がバックグラウンドに移ったため、サインインを中断しました。下のボタンで再試行してください。",
                @"화면이 백그라운드로 전환되어 로그인이 중단되었습니다. 아래를 눌러 다시 시도하세요.",
                @"หยุดการลงชื่อเข้าใช้ชั่วคราวเพราะแอปไม่ได้อยู่บนหน้าจอ แตะด้านล่างเพื่อลองอีกครั้ง"
            ],
            @"status.timeout" : @[
                @"Sign-in exchange timed out. Tap below to try again.", @"登入交換逾時。請點下方按鈕重試。",
                @"サインインの交換がタイムアウトしました。下のボタンで再試行してください。",
                @"로그인 교환 시간이 초과되었습니다. 아래를 눌러 다시 시도하세요.",
                @"การลงชื่อเข้าใช้หมดเวลา แตะด้านล่างเพื่อลองอีกครั้ง"
            ],
            @"status.savefailed" : @[
                @"Sign-in credential save failed. Tap below to try again.", @"無法儲存登入資料。請點下方按鈕重試。",
                @"サインイン情報を保存できませんでした。下のボタンで再試行してください。",
                @"로그인 정보를 저장하지 못했습니다. 아래를 눌러 다시 시도하세요.",
                @"บันทึกข้อมูลการลงชื่อเข้าใช้ไม่สำเร็จ แตะด้านล่างเพื่อลองอีกครั้ง"
            ],
            @"status.failed" : @[
                @"Sign-in could not be completed. Tap below to try again.", @"無法完成登入。請點下方按鈕重試。",
                @"サインインを完了できませんでした。下のボタンで再試行してください。",
                @"로그인을 완료할 수 없습니다. 아래를 눌러 다시 시도하세요.",
                @"ลงชื่อเข้าใช้ไม่สำเร็จ แตะด้านล่างเพื่อลองอีกครั้ง"
            ],
            @"status.signedin" : @[ @"Signed in.", @"已登入。", @"サインインしました。", @"로그인되었습니다.", @"ลงชื่อเข้าใช้แล้ว" ],
            @"server.row" : @[ @"Server: %@", @"伺服器：%@", @"サーバー：%@", @"서버: %@", @"เซิร์ฟเวอร์: %@" ],
            @"server.title" : @[ @"Server", @"伺服器", @"サーバー", @"서버", @"เซิร์ฟเวอร์" ],
            @"server.add.menu" : @[
                @"Add server…", @"新增伺服器…", @"サーバーを追加…", @"서버 추가…", @"เพิ่มเซิร์ฟเวอร์…"
            ],
            @"server.edit.menu" : @[
                @"Edit or remove…", @"編輯或移除…", @"編集または削除…", @"편집 또는 삭제…", @"แก้ไขหรือลบ…"
            ],
            @"server.add.title" : @[ @"Add server", @"新增伺服器", @"サーバーを追加", @"서버 추가", @"เพิ่มเซิร์ฟเวอร์" ],
            @"server.edit.title" : @[
                @"Edit server", @"編輯伺服器", @"サーバーを編集", @"서버 편집", @"แก้ไขเซิร์ฟเวอร์"
            ],
            @"server.edit.list" : @[
                @"Edit or remove a server", @"編輯或移除伺服器", @"サーバーを編集または削除", @"서버 편집 또는 삭제",
                @"แก้ไขหรือลบเซิร์ฟเวอร์"
            ],
            @"server.help" : @[
                @"Host name or IPv4 address. Ports only when the server moved them, e.g. 443=8443,80=8080.",
                @"主機名稱或 IPv4 位址。只有伺服器改過連接埠時才需要填，例如 443=8443,80=8080。",
                @"ホスト名またはIPv4アドレス。ポートはサーバーが変更している場合のみ（例：443=8443,80=8080）。",
                @"호스트 이름 또는 IPv4 주소. 포트는 서버가 바꾼 경우에만 입력하세요(예: 443=8443,80=8080).",
                @"ชื่อโฮสต์หรือที่อยู่ IPv4 ใส่พอร์ตเฉพาะเมื่อเซิร์ฟเวอร์เปลี่ยนพอร์ต เช่น 443=8443,80=8080"
            ],
            @"server.ports" : @[
                @"Ports (optional)", @"連接埠（選填）", @"ポート（任意）", @"포트(선택)", @"พอร์ต (ไม่บังคับ)"
            ],
            @"server.name" : @[ @"Name (optional)", @"名稱（選填）", @"名前（任意）", @"이름(선택)", @"ชื่อ (ไม่บังคับ)" ],
            @"server.name.festivity" : @[
                @"Festivity official server", @"Festivity官方伺服器", @"Festivity公式サーバー", @"Festivity 공식 서버",
                @"เซิร์ฟเวอร์ทางการ Festivity"
            ],
            @"server.name.naot" : @[
                @"Naot test server", @"Naot測試伺服器", @"Naotテストサーバー", @"Naot 테스트 서버", @"เซิร์ฟเวอร์ทดสอบ Naot"
            ],
            @"server.connect" : @[ @"Connect", @"連線", @"接続", @"연결", @"เชื่อมต่อ" ],
            @"server.save" : @[ @"Save", @"儲存", @"保存", @"저장", @"บันทึก" ],
            @"server.remove" : @[ @"Remove", @"移除", @"削除", @"삭제", @"ลบ" ],
            @"server.invalid.title" : @[
                @"Not a valid server", @"伺服器無效", @"無効なサーバーです", @"올바른 서버가 아닙니다",
                @"เซิร์ฟเวอร์ไม่ถูกต้อง"
            ],
            @"server.invalid.message" : @[
                @"Check the host name and the ports.", @"請檢查主機名稱和連接埠。", @"ホスト名とポートを確認してください。",
                @"호스트 이름과 포트를 확인하세요.", @"ตรวจสอบชื่อโฮสต์และพอร์ต"
            ],
            @"server.changed.title" : @[
                @"Server changed", @"已切換伺服器", @"サーバーを変更しました", @"서버가 변경되었습니다",
                @"เปลี่ยนเซิร์ฟเวอร์แล้ว"
            ],
            @"server.changed.message" : @[
                @"LINE PLAY will close. Open it again to connect to %@.", @"LINE PLAY 將關閉，重新開啟後會連線到 %@。",
                @"LINE PLAYを終了します。もう一度開くと%@に接続します。",
                @"LINE PLAY가 종료됩니다. 다시 열면 %@에 연결됩니다.",
                @"LINE PLAY จะปิดลง เปิดอีกครั้งเพื่อเชื่อมต่อกับ %@"
            ],
            @"ok" : @[ @"OK", @"確定", @"OK", @"확인", @"ตกลง" ],
            @"cancel" : @[ @"Cancel", @"取消", @"キャンセル", @"취소", @"ยกเลิก" ],
            @"launch.title" : @[ @"LINE PLAY", @"LINE PLAY", @"LINE PLAY", @"LINE PLAY", @"LINE PLAY" ],
            @"launch.continue" : @[ @"Continue", @"繼續", @"続ける", @"계속", @"ดำเนินการต่อ" ],
            // naot-client: Cherry's guest sign-in.
            @"guest" : @[
                @"Play as Guest", @"以訪客身分遊玩", @"ゲストで遊ぶ", @"게스트로 플레이", @"เล่นในฐานะผู้เยี่ยมชม"
            ],
            @"language.title" : @[ @"Language", @"語言", @"言語", @"언어", @"ภาษา" ],
        };
    });
    return table;
}

NSArray<NSString *> *RBSignInTextKeys(void) {
    return [RBSignInTable().allKeys sortedArrayUsingSelector:@selector(compare:)];
}

static NSString *RBSignInLanguageForTag(NSString *tag) {
    NSString *lower = tag.lowercaseString;
    if ([lower hasPrefix:@"zh-hant"] || [lower hasPrefix:@"zh-tw"] || [lower hasPrefix:@"zh-hk"] ||
        [lower hasPrefix:@"zh-mo"]) {
        return @"zh-Hant";
    }
    for (NSString *code in @[ @"ja", @"ko", @"th" ]) {
        if ([lower isEqualToString:code] || [lower hasPrefix:[code stringByAppendingString:@"-"]]) {
            return code;
        }
    }
    return nil;
}

NSString *RBSignInLanguage(void) {
    NSURL *url = RBSignInLanguageFileURL();
    NSString *saved = url != nil ? [NSString stringWithContentsOfURL:url encoding:NSUTF8StringEncoding error:nil] : nil;
    if (saved != nil && [RBSignInLanguageCodes() containsObject:saved]) {
        return saved;
    }
    for (NSString *tag in NSLocale.preferredLanguages) {
        NSString *code = RBSignInLanguageForTag(tag);
        if (code != nil) {
            return code;
        }
        if ([tag.lowercaseString hasPrefix:@"en"]) {
            break;
        }
    }
    return @"en";
}

void RBSignInSetLanguage(NSString *code) {
    if ([RBSignInLanguageCodes() containsObject:code]) {
        NSURL *url = RBSignInLanguageFileURL();
        if (url != nil &&
            [NSFileManager.defaultManager createDirectoryAtURL:url.URLByDeletingLastPathComponent
                                   withIntermediateDirectories:YES
                                                    attributes:nil
                                                         error:nil]) {
            [[code dataUsingEncoding:NSUTF8StringEncoding] writeToURL:url
                                                              options:NSDataWritingAtomic |
                                                                      NSDataWritingFileProtectionNone
                                                                error:nil];
        }
    }
}

NSString *_Nullable RBSignInTextForLanguage(NSString *key, NSString *code) {
    NSArray<NSString *> *row = RBSignInTable()[key];
    NSUInteger index = [RBSignInLanguageCodes() indexOfObject:code];
    if (row == nil || index == NSNotFound || index >= row.count || row[index].length == 0) {
        return nil;
    }
    return row[index];
}

NSString *RBSignInText(NSString *key) {
    return RBSignInTextForLanguage(key, RBSignInLanguage()) ?: RBSignInTextForLanguage(key, @"en") ?: key;
}

NSString *RBSignInTextWith(NSString *key, NSString *value) {
    return [RBSignInText(key) stringByReplacingOccurrencesOfString:@"%@" withString:value];
}
