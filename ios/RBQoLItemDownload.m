/*
 * Optional QoL "item-download": Settings → Manage Storage gets a "download all item resources" button.
 *
 * The game downloads item art (item/<kind>/<id>/<file> under Library/Caches) one item at a time when a shop or
 * room first shows it, so shops spin and rooms load slowly. The button fetches the server's item manifest
 * (GET <origin>/cherry/items/manifest.txt, one "kind/id/file" per line) and downloads every listed file the
 * device does not have from <origin>/arts_item_<kind>_<id>/<file>, the URL the game itself uses.
 *
 * Hooks: NaSettingCleanLayer's vtable in __DATA of the UUID-locked LINEPlay_Store. Slot 6 init() shows the
 * button after the stock init; slots 1/2 (complete and deleting destructors) remove it. The slots and their
 * stock values were read from the locked executable (RTTI name "19NaSettingCleanLayer" → typeinfo → vtable)
 * and match Android's symbol layout (vtable+16: [1] D1, [2] D0, [6] init).
 */

#import "RBQoLItemDownload.h"

#import <UIKit/UIKit.h>
#include <os/log.h>
#include <stdatomic.h>
#include <stdbool.h>

enum { SLOT_D1 = 0, SLOT_D0, SLOT_INIT, SLOT_N };

static const struct {
    uintptr_t slot_rva;
    uintptr_t expect_rva;
} k_slot[SLOT_N] = {
    {0x1D7C4C0, 0x18E634}, /* NaSettingCleanLayer::~NaSettingCleanLayer() (D1) */
    {0x1D7C4C8, 0x18E650}, /* NaSettingCleanLayer::~NaSettingCleanLayer() (D0) */
    {0x1D7C4E8, 0x18E6AC}, /* NaSettingCleanLayer::init() */
};

static void (*g_stock_d1)(void *);
static void (*g_stock_d0)(void *);
static bool (*g_stock_init)(void *);
static atomic_int g_installed;
static RBQoLItemDownloadOriginProvider g_origin;

@interface RBItemDownloader : NSObject
+ (instancetype)shared;
- (void)showForLayer:(void *)layer;
- (void)hideForLayer:(void *)layer;
@end

static void hook_d1(void *self) {
    [RBItemDownloader.shared hideForLayer:self];
    g_stock_d1(self);
}

static void hook_d0(void *self) {
    [RBItemDownloader.shared hideForLayer:self];
    g_stock_d0(self);
}

static bool hook_init(void *self) {
    bool ok = g_stock_init(self);
    if (ok) {
        [RBItemDownloader.shared showForLayer:self];
    }
    return ok;
}

static void *const k_hook[SLOT_N] = {(void *)hook_d1, (void *)hook_d0, (void *)hook_init};

static bool inside(uint64_t lo, uint64_t size, uint64_t rva, uint64_t n) {
    return rva >= lo && n <= size && rva - lo <= size - n;
}

int RBQoLItemDownloadInstall(const rb_ios_qol_image *img, RBQoLItemDownloadOriginProvider origin) {
    void **slot[SLOT_N];
    void *orig[SLOT_N];
    if (img == NULL || img->base == 0 || origin == nil) {
        return -1;
    }
    if (atomic_load(&g_installed)) {
        return 0;
    }
    for (int i = 0; i < SLOT_N; i++) {
        if (!inside(img->data_rva, img->data_size, k_slot[i].slot_rva, sizeof(void *)) ||
            (k_slot[i].slot_rva % sizeof(void *)) != 0 ||
            !inside(img->text_rva, img->text_size, k_slot[i].expect_rva, 4)) {
            return -1;
        }
        slot[i] = (void **)(img->base + k_slot[i].slot_rva);
        orig[i] = (void *)(img->base + k_slot[i].expect_rva);
        if (__atomic_load_n(slot[i], __ATOMIC_ACQUIRE) != orig[i]) {
            return -1;
        }
    }
    g_origin = [origin copy];
    g_stock_d1 = (void (*)(void *))orig[SLOT_D1];
    g_stock_d0 = (void (*)(void *))orig[SLOT_D0];
    g_stock_init = (bool (*)(void *))orig[SLOT_INIT];
    for (int i = 0; i < SLOT_N; i++) {
        __atomic_store_n(slot[i], k_hook[i], __ATOMIC_RELEASE);
    }
    atomic_store(&g_installed, 1);
    return 0;
}

#pragma mark - strings

typedef NS_ENUM(NSInteger, RBIDString) {
    RBIDTitle,      // button, idle
    RBIDChecking,   // reading the manifest
    RBIDProgress,   // %ld / %ld, tap to stop
    RBIDDone,       // %ld downloaded
    RBIDDoneFailed, // %ld downloaded, %ld failed
    RBIDNothing,    // all present
    RBIDConfirm,    // alert body: %ld files
    RBIDOK,
    RBIDCancel,
    RBIDError,      // manifest failed
    RBIDStopped,    // %ld downloaded, stopped
};

static NSString *RBIDLang(void) {
    NSString *p = NSLocale.preferredLanguages.firstObject ?: @"en";
    if ([p hasPrefix:@"zh"]) {
        return @"zh";
    }
    for (NSString *l in @[ @"ja", @"ko", @"th" ]) {
        if ([p hasPrefix:l]) {
            return l;
        }
    }
    return @"en";
}

static NSString *RBIDStr(RBIDString s) {
    static NSDictionary<NSString *, NSArray<NSString *> *> *t;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        t = @{
            @"en" : @[ @"Download all item resources", @"Checking…", @"Downloading %ld / %ld (tap to stop)",
                       @"Done: %ld files downloaded", @"Done: %ld downloaded, %ld failed",
                       @"All item resources are already on this device",
                       @"Download %ld item files from the server? This may use a lot of data; Wi-Fi is recommended.",
                       @"Download", @"Cancel", @"Could not reach the server. Please try again later.",
                       @"Stopped: %ld files downloaded" ],
            @"zh" : @[ @"下載全部道具資源", @"檢查中…", @"下載中 %ld / %ld（點一下停止）", @"完成：已下載 %ld 個檔案",
                       @"完成：已下載 %ld 個，%ld 個失敗", @"所有道具資源都已在這台裝置上",
                       @"要從伺服器下載 %ld 個道具檔案嗎？可能會使用大量流量，建議使用 Wi-Fi。", @"下載", @"取消",
                       @"無法連線到伺服器，請稍後再試。", @"已停止：已下載 %ld 個檔案" ],
            @"ja" : @[ @"アイテムリソースをすべてダウンロード", @"確認中…", @"ダウンロード中 %ld / %ld（タップで停止）",
                       @"完了：%ld ファイルをダウンロードしました", @"完了：%ld 件成功、%ld 件失敗",
                       @"すべてのアイテムリソースはダウンロード済みです",
                       @"サーバーから %ld 個のアイテムファイルをダウンロードしますか？通信量が多くなる場合があります。Wi-Fi をおすすめします。",
                       @"ダウンロード", @"キャンセル", @"サーバーに接続できませんでした。しばらくしてからお試しください。",
                       @"停止：%ld ファイルをダウンロードしました" ],
            @"ko" : @[ @"아이템 리소스 모두 다운로드", @"확인 중…", @"다운로드 중 %ld / %ld (탭하면 중지)",
                       @"완료: %ld개 파일 다운로드", @"완료: %ld개 다운로드, %ld개 실패", @"모든 아이템 리소스가 이미 기기에 있습니다",
                       @"서버에서 아이템 파일 %ld개를 다운로드할까요? 데이터를 많이 사용할 수 있으니 Wi-Fi를 권장합니다.",
                       @"다운로드", @"취소", @"서버에 연결할 수 없습니다. 잠시 후 다시 시도해 주세요.", @"중지됨: %ld개 파일 다운로드" ],
            @"th" : @[ @"ดาวน์โหลดทรัพยากรไอเทมทั้งหมด", @"กำลังตรวจสอบ…", @"กำลังดาวน์โหลด %ld / %ld (แตะเพื่อหยุด)",
                       @"เสร็จแล้ว: ดาวน์โหลด %ld ไฟล์", @"เสร็จแล้ว: สำเร็จ %ld ล้มเหลว %ld",
                       @"ทรัพยากรไอเทมทั้งหมดอยู่ในเครื่องแล้ว",
                       @"ดาวน์โหลดไฟล์ไอเทม %ld ไฟล์จากเซิร์ฟเวอร์ไหม? อาจใช้อินเทอร์เน็ตมาก แนะนำให้ใช้ Wi-Fi",
                       @"ดาวน์โหลด", @"ยกเลิก", @"เชื่อมต่อเซิร์ฟเวอร์ไม่ได้ โปรดลองอีกครั้งภายหลัง", @"หยุดแล้ว: ดาวน์โหลด %ld ไฟล์" ],
        };
    });
    NSArray<NSString *> *row = t[RBIDLang()] ?: t[@"en"];
    return row[(NSUInteger)s];
}

#pragma mark - downloader

static BOOL RBIDSafeComponent(NSString *s, BOOL digits) {
    if (s.length == 0 || s.length > 128 || [s isEqualToString:@"."] || [s isEqualToString:@".."]) {
        return NO;
    }
    NSCharacterSet *allowed = digits
        ? [NSCharacterSet characterSetWithCharactersInString:@"0123456789"]
        : [NSCharacterSet characterSetWithCharactersInString:
              @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"];
    return [s rangeOfCharacterFromSet:allowed.invertedSet].location == NSNotFound;
}

@implementation RBItemDownloader {
    void *_layer;
    UIButton *_button;
    UILabel *_status;
    BOOL _running;
    atomic_bool _stop;
    NSInteger _done, _failed, _total;
    NSURLSession *_session;
}

+ (instancetype)shared {
    static RBItemDownloader *s;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        s = [RBItemDownloader new];
    });
    return s;
}

- (UIView *)hostView {
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:UIWindowScene.class]) {
            continue;
        }
        for (UIWindow *w in ((UIWindowScene *)scene).windows) {
            if (w.isKeyWindow && w.rootViewController.view != nil) {
                return w.rootViewController.view;
            }
        }
    }
    return nil;
}

- (void)showForLayer:(void *)layer {
    dispatch_async(dispatch_get_main_queue(), ^{
        self->_layer = layer;
        UIView *host = [self hostView];
        if (host == nil) {
            return;
        }
        if (self->_button == nil) {
            UIButton *b = [UIButton buttonWithType:UIButtonTypeCustom];
            b.backgroundColor = [UIColor colorWithRed:0.0 green:0.71 blue:0.87 alpha:1.0];
            [b setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
            b.titleLabel.font = [UIFont boldSystemFontOfSize:17];
            b.titleLabel.adjustsFontSizeToFitWidth = YES;
            b.titleLabel.minimumScaleFactor = 0.6;
            b.layer.cornerRadius = 14;
            [b addTarget:self action:@selector(tapped) forControlEvents:UIControlEventTouchUpInside];
            self->_button = b;
            UILabel *l = [UILabel new];
            l.font = [UIFont systemFontOfSize:13];
            l.textColor = [UIColor colorWithWhite:0.45 alpha:1.0];
            l.textAlignment = NSTextAlignmentCenter;
            l.numberOfLines = 2;
            self->_status = l;
        }
        CGRect r = host.bounds;
        CGFloat w = r.size.width - 64, y = r.size.height * 0.62;
        self->_button.frame = CGRectMake(32, y, w, 52);
        self->_status.frame = CGRectMake(24, y + 58, r.size.width - 48, 36);
        [host addSubview:self->_button];
        [host addSubview:self->_status];
        [self refreshTitle];
    });
}

- (void)hideForLayer:(void *)layer {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (self->_layer != layer) {
            return;
        }
        self->_layer = NULL;
        [self->_button removeFromSuperview];
        [self->_status removeFromSuperview];
    });
}

- (void)refreshTitle {
    NSString *title = RBIDStr(RBIDTitle);
    if (_running) {
        title = _total == 0 ? RBIDStr(RBIDChecking)
                            : [NSString stringWithFormat:RBIDStr(RBIDProgress), (long)(_done + _failed), (long)_total];
    }
    [UIView performWithoutAnimation:^{
        [self->_button setTitle:title forState:UIControlStateNormal];
        [self->_button layoutIfNeeded];
    }];
}

- (void)setStatus:(NSString *)text {
    _status.text = text;
}

- (void)tapped {
    if (_running) {
        atomic_store(&_stop, true);
        return;
    }
    NSString *origin = g_origin ? g_origin() : nil;
    if (origin.length == 0) {
        [self setStatus:RBIDStr(RBIDError)];
        return;
    }
    _running = YES;
    _total = _done = _failed = 0;
    atomic_store(&_stop, false);
    [self setStatus:@""];
    [self refreshTitle];
    NSURLSessionConfiguration *cfg = NSURLSessionConfiguration.ephemeralSessionConfiguration;
    cfg.HTTPMaximumConnectionsPerHost = 8;
    cfg.timeoutIntervalForRequest = 30;
    _session = [NSURLSession sessionWithConfiguration:cfg];
    NSURL *manifest = [NSURL URLWithString:[origin stringByAppendingString:@"/cherry/items/manifest.txt"]];
    [[_session dataTaskWithURL:manifest completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        NSInteger code = [resp isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)resp).statusCode : 0;
        NSString *text = (err == nil && code == 200 && data.length > 0)
            ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : nil;
        NSArray<NSString *> *missing = text ? [self missingFiles:text] : nil;
        dispatch_async(dispatch_get_main_queue(), ^{
            if (missing == nil) {
                [self finishWithStatus:RBIDStr(RBIDError)];
            } else if (missing.count == 0) {
                [self finishWithStatus:RBIDStr(RBIDNothing)];
            } else {
                [self confirm:missing origin:origin];
            }
        });
    }] resume];
}

- (NSString *)itemRoot {
    NSString *caches = NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES).firstObject;
    return [caches stringByAppendingPathComponent:@"item"];
}

/// The manifest's files the device lacks, as "kind/id/file"; invalid lines are skipped.
- (NSArray<NSString *> *)missingFiles:(NSString *)manifest {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *root = [self itemRoot];
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    for (NSString *line in [manifest componentsSeparatedByString:@"\n"]) {
        NSArray<NSString *> *p = [line componentsSeparatedByString:@"/"];
        if (p.count != 3 || !RBIDSafeComponent(p[0], NO) || !RBIDSafeComponent(p[1], YES) ||
            !RBIDSafeComponent(p[2], NO)) {
            continue;
        }
        if (![fm fileExistsAtPath:[root stringByAppendingPathComponent:line]]) {
            [out addObject:line];
        }
    }
    return out;
}

- (void)confirm:(NSArray<NSString *> *)missing origin:(NSString *)origin {
    UIAlertController *a = [UIAlertController
        alertControllerWithTitle:RBIDStr(RBIDTitle)
                         message:[NSString stringWithFormat:RBIDStr(RBIDConfirm), (long)missing.count]
                  preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:RBIDStr(RBIDCancel) style:UIAlertActionStyleCancel
                                        handler:^(__unused UIAlertAction *x) {
                                            [self finishWithStatus:@""];
                                        }]];
    [a addAction:[UIAlertAction actionWithTitle:RBIDStr(RBIDOK) style:UIAlertActionStyleDefault
                                        handler:^(__unused UIAlertAction *x) {
                                            [self download:missing origin:origin];
                                        }]];
    UIViewController *top = [self hostView].window.rootViewController;
    while (top.presentedViewController != nil) {
        top = top.presentedViewController;
    }
    if (top == nil) {
        [self finishWithStatus:@""];
        return;
    }
    [top presentViewController:a animated:YES completion:nil];
}

- (void)download:(NSArray<NSString *> *)files origin:(NSString *)origin {
    _total = (NSInteger)files.count;
    [self refreshTitle];
    NSString *root = [self itemRoot];
    dispatch_queue_t q = dispatch_queue_create("raspberry.item-download", DISPATCH_QUEUE_SERIAL);
    dispatch_async(q, ^{
        dispatch_semaphore_t slots = dispatch_semaphore_create(8);
        dispatch_group_t group = dispatch_group_create();
        NSFileManager *fm = NSFileManager.defaultManager;
        __block NSInteger done = 0, failed = 0;
        NSObject *lock = [NSObject new];
        for (NSString *rel in files) {
            if (atomic_load(&self->_stop)) {
                break;
            }
            dispatch_semaphore_wait(slots, DISPATCH_TIME_FOREVER);
            NSArray<NSString *> *p = [rel componentsSeparatedByString:@"/"];
            NSString *path = [NSString stringWithFormat:@"%@/arts_item_%@_%@/%@", origin, p[0], p[1], p[2]];
            NSURL *url = [NSURL URLWithString:path];
            if (url == nil) {
                dispatch_semaphore_signal(slots);
                continue;
            }
            dispatch_group_enter(group);
            [[self->_session dataTaskWithURL:url completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
                NSInteger code = [resp isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)resp).statusCode : 0;
                BOOL ok = NO;
                if (err == nil && code == 200 && data.length > 0) {
                    NSString *dest = [root stringByAppendingPathComponent:rel];
                    [fm createDirectoryAtPath:dest.stringByDeletingLastPathComponent withIntermediateDirectories:YES
                                   attributes:nil error:nil];
                    ok = [data writeToFile:dest options:NSDataWritingAtomic error:nil];
                }
                NSInteger d, f;
                @synchronized(lock) {
                    if (ok) {
                        done++;
                    } else {
                        failed++;
                    }
                    d = done;
                    f = failed;
                }
                if ((d + f) % 25 == 0) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        self->_done = d;
                        self->_failed = f;
                        [self refreshTitle];
                    });
                }
                dispatch_semaphore_signal(slots);
                dispatch_group_leave(group);
            }] resume];
        }
        dispatch_group_wait(group, DISPATCH_TIME_FOREVER);
        BOOL stopped = atomic_load(&self->_stop);
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_done = done;
            self->_failed = failed;
            NSString *msg = stopped ? [NSString stringWithFormat:RBIDStr(RBIDStopped), (long)done]
                : failed > 0 ? [NSString stringWithFormat:RBIDStr(RBIDDoneFailed), (long)done, (long)failed]
                             : [NSString stringWithFormat:RBIDStr(RBIDDone), (long)done];
            os_log(OS_LOG_DEFAULT, "raspberry-ios qol item-download done=%ld failed=%ld stopped=%d", (long)done,
                (long)failed, stopped ? 1 : 0);
            [self finishWithStatus:msg];
        });
    });
}

- (void)finishWithStatus:(NSString *)text {
    _running = NO;
    _total = 0;
    [_session finishTasksAndInvalidate];
    _session = nil;
    [self setStatus:text];
    [self refreshTitle];
}

@end
