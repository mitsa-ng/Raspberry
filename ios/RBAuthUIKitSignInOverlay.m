#import "RBAuthUIKitSignInOverlay.h"

#include <unistd.h>

#import "RBAuthAttempt.h"
#import "RBAuthUIKitOwnerConditions.h"
#import "RBServerList.h"
#import "RBSignInStrings.h"

NSString *const RBAuthSignInOverlayAccessibilityIdentifier =
    @"raspberry.auth.signin.overlay";
NSString *const RBAuthSignInStatusAccessibilityIdentifier =
    @"raspberry.auth.signin.status";
NSString *const RBAuthSignInButtonAccessibilityIdentifier =
    @"raspberry.auth.signin.button";

@interface RBAuthUIKitSignInOverlay ()
@property(nonatomic, strong) RBAuthSignInSessionController *sessionController;
@property(nonatomic, weak, nullable) UIViewController *foregroundOwner;
@property(nonatomic, strong, nullable) UIView *overlayView;
@property(nonatomic, strong, nullable) UIView *cardView;
@property(nonatomic, strong, nullable) UILabel *titleLabel;
@property(nonatomic, strong, nullable) UILabel *statusLabel;
@property(nonatomic, strong, nullable) UIButton *signInButton;
@property(nonatomic, strong, nullable) UIButton *guestButton; // naot-client: Cherry guest sign-in
@property(nonatomic, strong, nullable) NSLayoutConstraint *guestTop;
@property(nonatomic, strong, nullable) NSLayoutConstraint *guestHeight;
@property(nonatomic, strong, nullable) UIButton *serverButton;
@property(nonatomic, strong, nullable) UIButton *languageButton;
- (void)ensureViewsCreated;
- (void)updateContentsForCurrentState;
- (void)handleSignInButtonTap:(id)sender;
@end

// naot-client: what the server lists show for a server: the player's name for it, else the known host's default
// name, else the host (with its port map).
static NSString *RBServerLabel(NSString *_Nullable host, NSString *_Nullable ports, NSString *_Nullable name) {
    if (name.length > 0) {
        return name;
    }
    NSString *key = [RBServerList defaultNameKeyForHost:host];
    if (key != nil) {
        return RBSignInText(key);
    }
    if (host == nil) {
        return @"?";
    }
    return ports.length > 0 ? [NSString stringWithFormat:@"%@ (%@)", host, ports] : host;
}

@implementation RBAuthUIKitSignInOverlay

- (nullable instancetype)initWithSessionController:
    (RBAuthSignInSessionController *)sessionController {
    if (![NSThread isMainThread] || sessionController == nil) {
        return nil;
    }
    self = [super init];
    if (self == nil) {
        return nil;
    }
    _sessionController = sessionController;
    return self;
}

- (BOOL)isAttached {
    return _overlayView != nil && _overlayView.superview != nil;
}

- (BOOL)wantsOverlay {
    return _sessionController.requiresSignInOverlay || _showsLaunchCard;
}

- (BOOL)syncWithForegroundOwner:(UIViewController *)foregroundOwner {
    if (![NSThread isMainThread]) {
        return NO;
    }
    if (!self.wantsOverlay) {
        [self detachOverlay];
        return YES;
    }
    if (![foregroundOwner isKindOfClass:[UIViewController class]] ||
        !RBAuthUIKitOwnerIsForeground(
            foregroundOwner, UIApplication.sharedApplication, NULL)) {
        return NO;
    }
    UIView *hostView = foregroundOwner.viewIfLoaded;
    if (hostView == nil) {
        return NO;
    }

    _foregroundOwner = foregroundOwner;
    [self ensureViewsCreated];
    if (_overlayView.superview != hostView) {
        [_overlayView removeFromSuperview];
        _overlayView.frame = hostView.bounds;
        [hostView addSubview:_overlayView];
    } else {
        _overlayView.frame = hostView.bounds;
        [hostView bringSubviewToFront:_overlayView];
    }
    [self updateContentsForCurrentState];
    return YES;
}

- (RBAuthFlowStatus)triggerSignIn {
    if (![NSThread isMainThread]) {
        return RBAuthFlowStatusMainThreadRequired;
    }
    if (!_sessionController.requiresSignInOverlay) {
        _showsLaunchCard = NO; // signed in: the main button is Continue
        [self detachOverlay];
        return RBAuthFlowStatusAuthorized;
    }
    UIViewController *owner = _foregroundOwner;
    if (owner == nil ||
        !RBAuthUIKitOwnerIsForeground(
            owner, UIApplication.sharedApplication, NULL)) {
        [self updateContentsForCurrentState];
        return RBAuthFlowStatusInvalidRequest;
    }

    __weak typeof(self) weakSelf = self;
    RBAuthFlowStatus status = [_sessionController
        startSignInWithForegroundOwner:owner
                         statusHandler:^(RBAuthFlowStatus flowStatus) {
                             RBAuthUIKitSignInOverlay *strongSelf = weakSelf;
                             if (strongSelf == nil || ![NSThread isMainThread]) {
                                 return;
                             }
                             if (flowStatus == RBAuthFlowStatusAuthorized ||
                                 !strongSelf->_sessionController
                                      .requiresSignInOverlay) {
                                 strongSelf->_showsLaunchCard = NO;
                                 [strongSelf detachOverlay];
                                 return;
                             }
                             [strongSelf updateContentsForCurrentState];
                         }];
    if (!_sessionController.requiresSignInOverlay) {
        _showsLaunchCard = NO;
        [self detachOverlay];
    } else {
        [self updateContentsForCurrentState];
    }
    return status;
}

- (void)detachOverlay {
    if (![NSThread isMainThread]) {
        return;
    }
    [_overlayView removeFromSuperview];
}

- (void)ensureViewsCreated {
    if (_overlayView != nil) {
        return;
    }

    UIView *overlay = [[UIView alloc] initWithFrame:CGRectZero];
    overlay.autoresizingMask =
        UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    overlay.backgroundColor = [UIColor colorWithWhite:0.0 alpha:0.72];
    overlay.userInteractionEnabled = YES;
    overlay.accessibilityIdentifier =
        RBAuthSignInOverlayAccessibilityIdentifier;

    UIView *card = [[UIView alloc] initWithFrame:CGRectZero];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [UIColor colorWithRed:0.12
                                           green:0.13
                                            blue:0.16
                                           alpha:0.96];
    card.layer.cornerRadius = 16.0;
    card.clipsToBounds = YES;

    UILabel *titleLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    titleLabel.translatesAutoresizingMaskIntoConstraints = NO;
    titleLabel.text = RBSignInText(@"title");
    titleLabel.textColor = UIColor.whiteColor;
    titleLabel.font = [UIFont boldSystemFontOfSize:20.0];
    titleLabel.textAlignment = NSTextAlignmentCenter;
    titleLabel.numberOfLines = 0;

    UILabel *statusLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    statusLabel.translatesAutoresizingMaskIntoConstraints = NO;
    statusLabel.textColor = [UIColor colorWithWhite:0.88 alpha:1.0];
    statusLabel.font = [UIFont systemFontOfSize:14.0];
    statusLabel.textAlignment = NSTextAlignmentCenter;
    statusLabel.numberOfLines = 0;
    statusLabel.accessibilityIdentifier =
        RBAuthSignInStatusAccessibilityIdentifier;

    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    button.backgroundColor = [UIColor colorWithRed:0.35
                                             green:0.40
                                              blue:0.95
                                             alpha:1.0];
    [button setTitle:RBSignInText(@"discord") forState:UIControlStateNormal];
    [button setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    [button setTitleColor:[UIColor colorWithWhite:1.0 alpha:0.45]
                 forState:UIControlStateDisabled];
    button.titleLabel.font = [UIFont boldSystemFontOfSize:16.0];
    button.layer.cornerRadius = 10.0;
    button.clipsToBounds = YES;
    button.accessibilityIdentifier = RBAuthSignInButtonAccessibilityIdentifier;
    [button addTarget:self
               action:@selector(handleSignInButtonTap:)
     forControlEvents:UIControlEventTouchUpInside];

    UIButton *language = [UIButton buttonWithType:UIButtonTypeSystem];
    language.translatesAutoresizingMaskIntoConstraints = NO;
    [language setTitleColor:[UIColor colorWithWhite:0.80 alpha:1.0] forState:UIControlStateNormal];
    language.titleLabel.font = [UIFont systemFontOfSize:13.0];
    language.accessibilityIdentifier = @"raspberry.auth.signin.language";
    [language addTarget:self action:@selector(handleLanguageButtonTap:) forControlEvents:UIControlEventTouchUpInside];

    UIButton *guest = [UIButton buttonWithType:UIButtonTypeSystem];
    guest.translatesAutoresizingMaskIntoConstraints = NO;
    guest.backgroundColor = [UIColor colorWithWhite:0.32 alpha:1.0];
    [guest setTitle:RBSignInText(@"guest") forState:UIControlStateNormal];
    [guest setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    [guest setTitleColor:[UIColor colorWithWhite:1.0 alpha:0.45] forState:UIControlStateDisabled];
    guest.titleLabel.font = [UIFont boldSystemFontOfSize:16.0];
    guest.layer.cornerRadius = 10.0;
    guest.clipsToBounds = YES;
    guest.accessibilityIdentifier = @"raspberry.auth.signin.guest";
    [guest addTarget:self action:@selector(handleGuestButtonTap:) forControlEvents:UIControlEventTouchUpInside];

    UIButton *server = [UIButton buttonWithType:UIButtonTypeSystem];
    server.translatesAutoresizingMaskIntoConstraints = NO;
    [server setTitleColor:[UIColor colorWithWhite:0.80 alpha:1.0] forState:UIControlStateNormal];
    server.titleLabel.font = [UIFont systemFontOfSize:13.0];
    server.titleLabel.numberOfLines = 0;
    server.titleLabel.textAlignment = NSTextAlignmentCenter;
    server.accessibilityIdentifier = @"raspberry.auth.signin.server";
    [server addTarget:self action:@selector(handleServerButtonTap:) forControlEvents:UIControlEventTouchUpInside];

    [card addSubview:titleLabel];
    [card addSubview:statusLabel];
    [card addSubview:button];
    [card addSubview:guest];
    [card addSubview:server];
    [card addSubview:language];
    [overlay addSubview:card];

    NSLayoutConstraint *guestTop = [guest.topAnchor constraintEqualToAnchor:button.bottomAnchor constant:10.0];
    NSLayoutConstraint *guestHeight = [guest.heightAnchor constraintEqualToConstant:46.0];
    [NSLayoutConstraint activateConstraints:@[
        [card.centerXAnchor constraintEqualToAnchor:overlay.centerXAnchor],
        [card.centerYAnchor constraintEqualToAnchor:overlay.centerYAnchor],
        [card.widthAnchor constraintLessThanOrEqualToConstant:320.0],
        [card.leadingAnchor
            constraintGreaterThanOrEqualToAnchor:overlay.leadingAnchor
                                        constant:24.0],
        [overlay.trailingAnchor
            constraintGreaterThanOrEqualToAnchor:card.trailingAnchor
                                        constant:24.0],

        [titleLabel.topAnchor constraintEqualToAnchor:card.topAnchor
                                             constant:24.0],
        [titleLabel.leadingAnchor constraintEqualToAnchor:card.leadingAnchor
                                                 constant:20.0],
        [card.trailingAnchor constraintEqualToAnchor:titleLabel.trailingAnchor
                                            constant:20.0],

        [statusLabel.topAnchor constraintEqualToAnchor:titleLabel.bottomAnchor
                                              constant:12.0],
        [statusLabel.leadingAnchor constraintEqualToAnchor:card.leadingAnchor
                                                  constant:20.0],
        [card.trailingAnchor constraintEqualToAnchor:statusLabel.trailingAnchor
                                            constant:20.0],

        [button.topAnchor constraintEqualToAnchor:statusLabel.bottomAnchor
                                         constant:20.0],
        [button.leadingAnchor constraintEqualToAnchor:card.leadingAnchor
                                             constant:20.0],
        [card.trailingAnchor constraintEqualToAnchor:button.trailingAnchor
                                            constant:20.0],
        [button.heightAnchor constraintEqualToConstant:46.0],

        guestTop,
        [guest.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:20.0],
        [card.trailingAnchor constraintEqualToAnchor:guest.trailingAnchor constant:20.0],
        guestHeight,

        [server.topAnchor constraintEqualToAnchor:guest.bottomAnchor constant:12.0],
        [server.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:20.0],
        [card.trailingAnchor constraintEqualToAnchor:server.trailingAnchor constant:20.0],
        [server.heightAnchor constraintGreaterThanOrEqualToConstant:30.0],

        [language.topAnchor constraintEqualToAnchor:server.bottomAnchor constant:2.0],
        [language.centerXAnchor constraintEqualToAnchor:card.centerXAnchor],
        [language.heightAnchor constraintGreaterThanOrEqualToConstant:30.0],
        [card.bottomAnchor constraintEqualToAnchor:language.bottomAnchor
                                          constant:12.0],
    ]];

    _overlayView = overlay;
    _cardView = card;
    _titleLabel = titleLabel;
    _statusLabel = statusLabel;
    _signInButton = button;
    _guestButton = guest;
    _guestTop = guestTop;
    _guestHeight = guestHeight;
    _serverButton = server;
    _languageButton = language;
}

- (void)updateContentsForCurrentState {
    if (_overlayView == nil) {
        return;
    }
    BOOL signedIn = !_sessionController.requiresSignInOverlay; // only on screen as the launch card
    _titleLabel.text = RBSignInText(signedIn ? @"launch.title" : @"title");
    [_signInButton setTitle:RBSignInText(signedIn ? @"launch.continue" : @"discord") forState:UIControlStateNormal];
    RBAuthSignInGateState state = signedIn ? RBAuthSignInGateStateAuthorized : _sessionController.state;
    [_guestButton setTitle:RBSignInText(@"guest") forState:UIControlStateNormal];
    switch (state) {
    case RBAuthSignInGateStateSignInRequired:
        _statusLabel.text =
            RBSignInText(@"status.required");
        break;
    case RBAuthSignInGateStateAttemptInProgress:
        switch (_sessionController.lastFlowStatus) {
        case RBAuthFlowStatusWaitingForOwningApplicationForeground:
            _statusLabel.text = RBSignInText(@"status.handoff");
            break;
        case RBAuthFlowStatusExchangeInProgress:
            _statusLabel.text = RBSignInText(@"status.exchanging");
            break;
        default:
            _statusLabel.text = RBSignInText(@"status.completing");
            break;
        }
        break;
    case RBAuthSignInGateStateRetryRequired:
        switch (_sessionController.lastFlowStatus) {
        case RBAuthFlowStatusCancelled:
            _statusLabel.text =
                RBSignInText(@"status.cancelled");
            break;
        case RBAuthFlowStatusExpired:
            _statusLabel.text =
                RBSignInText(@"status.expired");
            break;
        case RBAuthFlowStatusForegroundLost:
            _statusLabel.text =
                RBSignInText(@"status.foreground");
            break;
        case RBAuthFlowStatusExchangeTimedOut:
            _statusLabel.text =
                RBSignInText(@"status.timeout");
            break;
        case RBAuthFlowStatusCommitFailed:
            _statusLabel.text =
                RBSignInText(@"status.savefailed");
            break;
        default:
            _statusLabel.text =
                RBSignInText(@"status.failed");
            break;
        }
        break;
    case RBAuthSignInGateStateAuthorized:
        _statusLabel.text = RBSignInText(@"status.signedin");
        break;
    }

    BOOL canStart = _sessionController.canStartSignIn || signedIn;
    _signInButton.enabled = canStart;
    _signInButton.alpha = canStart ? 1.0 : 0.6;
    BOOL guest = !signedIn && [RBServerList currentServerAllowsGuest];
    _guestButton.enabled = canStart && guest;
    _guestButton.alpha = canStart ? 1.0 : 0.6;
    // Hidden on the launch card (already signed in) and on servers without guest sign-in.
    _guestButton.hidden = !guest;
    _guestTop.constant = guest ? 10.0 : 0.0;
    _guestHeight.constant = guest ? 46.0 : 0.0;
    _serverButton.enabled = canStart;
    NSString *server = RBServerLabel([RBServerList currentHost], nil, [RBServerList currentName]);
    [_serverButton setTitle:[RBSignInTextWith(@"server.row", server) stringByAppendingString:@"  \u25BE"]
                   forState:UIControlStateNormal];
    _languageButton.enabled = canStart;
    [_languageButton setTitle:[NSString stringWithFormat:@"\U0001F310 %@  \u25BE", RBSignInLanguageName(RBSignInLanguage())]
                     forState:UIControlStateNormal];
}

- (void)handleSignInButtonTap:(id)sender {
    (void)sender;
    RBAuthAttemptSetGuest(NO);
    [self triggerSignIn];
}

// naot-client: a guest account on this server (Cherry deletes guests and their data every day).
- (void)handleGuestButtonTap:(id)sender {
    (void)sender;
    RBAuthAttemptSetGuest(YES);
    [self triggerSignIn];
}

// The topmost view controller of the synced foreground owner, to present the server list from.
- (nullable UIViewController *)presenter {
    UIViewController *top = _foregroundOwner;
    while (top.presentedViewController != nil && !top.presentedViewController.isBeingDismissed) {
        top = top.presentedViewController;
    }
    return top;
}

// Presents controller on the next turn of the main loop: an alert action's handler runs while that alert is still
// going away, and a controller presented on it then is dropped.
- (void)presentDialog:(UIViewController *)controller {
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        [[weakSelf presenter] presentViewController:controller animated:YES completion:nil];
    });
}

// label: what the lists call the server the next start connects to.
- (void)askRestartForServer:(NSString *)label {
    UIViewController *presenter = [self presenter];
    if (presenter == nil) {
        return;
    }
    UIAlertController *alert = [UIAlertController
        alertControllerWithTitle:RBSignInText(@"server.changed.title")
                         message:RBSignInTextWith(@"server.changed.message", label)
                  preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:RBSignInText(@"ok")
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
                                                (void)action;
                                                // The socket routing is set up once, at start. _exit, not exit: exit
                                                // runs the game's static destructors while its thread pool still runs,
                                                // which crashed (SIGSEGV in ThreadPool::ThreadProc). Our files are
                                                // already written.
                                                _exit(0);
                                            }]];
    [self presentDialog:alert];
}

// The host, ports and name fields (textFields 0, 1, 2) of the add and edit alerts.
- (void)addServerFieldsToAlert:(UIAlertController *)alert
                          host:(NSString *)host
                         ports:(NSString *)ports
                          name:(NSString *)name {
    NSArray<NSString *> *placeholders = @[ @"play.example.com", RBSignInText(@"server.ports") ];
    NSArray<NSString *> *texts = @[ host, ports ];
    for (NSUInteger i = 0; i < placeholders.count; i++) {
        [alert addTextFieldWithConfigurationHandler:^(UITextField *field) {
            field.placeholder = placeholders[i];
            field.text = texts[i];
            field.keyboardType = UIKeyboardTypeASCIICapable; // a host is ASCII: never a Zhuyin or Kana layout
            field.autocapitalizationType = UITextAutocapitalizationTypeNone;
            field.autocorrectionType = UITextAutocorrectionTypeNo;
        }];
    }
    [alert addTextFieldWithConfigurationHandler:^(UITextField *field) {
        field.placeholder = RBSignInText(@"server.name"); // any language: the default keyboard
        field.text = name;
        field.autocapitalizationType = UITextAutocapitalizationTypeWords;
    }];
}

- (void)showEditServerWithHost:(NSString *)oldHost ports:(NSString *)oldPorts name:(NSString *)oldName {
    UIViewController *presenter = [self presenter];
    if (presenter == nil) {
        return;
    }
    UIAlertController *alert = [UIAlertController
        alertControllerWithTitle:RBSignInText(@"server.edit.title")
                         message:RBSignInText(@"server.help")
                  preferredStyle:UIAlertControllerStyleAlert];
    [self addServerFieldsToAlert:alert host:oldHost ports:oldPorts name:oldName];
    __weak typeof(self) weakSelf = self;
    __weak UIAlertController *weakAlert = alert;
    [alert addAction:[UIAlertAction actionWithTitle:RBSignInText(@"cancel") style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:RBSignInText(@"server.remove")
                                              style:UIAlertActionStyleDestructive
                                            handler:^(UIAlertAction *action) {
                                                (void)action;
                                                BOOL wasCurrent = [RBServerList isCurrentServerWithHost:oldHost ports:oldPorts];
                                                [RBServerList removeServerWithHost:oldHost ports:oldPorts];
                                                NSString *fallback = [RBServerList fallbackHost];
                                                if (wasCurrent && fallback != nil) {
                                                    [weakSelf askRestartForServer:RBServerLabel(fallback, nil, [RBServerList fallbackName])];
                                                }
                                            }]];
    [alert addAction:[UIAlertAction actionWithTitle:RBSignInText(@"server.save")
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
                                                (void)action;
                                                NSString *host = weakAlert.textFields[0].text ?: @"";
                                                NSString *ports = weakAlert.textFields[1].text ?: @"";
                                                NSString *name = weakAlert.textFields[2].text ?: @"";
                                                BOOL wasCurrent = [RBServerList isCurrentServerWithHost:oldHost ports:oldPorts];
                                                if (![RBServerList replaceServerWithHost:oldHost
                                                                                   ports:oldPorts
                                                                                withHost:host
                                                                                   ports:ports
                                                                                    name:name]) {
                                                    [weakSelf showInvalidServer];
                                                    return;
                                                }
                                                if (wasCurrent) {
                                                    [weakSelf askRestartForServer:RBServerLabel(host, ports, name)];
                                                }
                                            }]];
    [self presentDialog:alert];
}

// The saved servers except the one this run is connected to: that one is not edited or removed from under the game.
- (NSArray<NSDictionary<NSString *, NSString *> *> *)editableServers {
    NSMutableArray *out = [NSMutableArray array];
    for (NSDictionary<NSString *, NSString *> *server in [RBServerList savedServers]) {
        if (![RBServerList isCurrentServerWithHost:server[@"host"] ports:server[@"ports"]]) {
            [out addObject:server];
        }
    }
    return out;
}

- (void)showEditServerList {
    UIViewController *presenter = [self presenter];
    if (presenter == nil) {
        return;
    }
    UIAlertController *sheet = [UIAlertController alertControllerWithTitle:RBSignInText(@"server.edit.list")
                                                                   message:nil
                                                            preferredStyle:UIAlertControllerStyleActionSheet];
    __weak typeof(self) weakSelf = self;
    for (NSDictionary<NSString *, NSString *> *server in [self editableServers]) {
        NSString *host = server[@"host"], *ports = server[@"ports"], *name = server[@"name"];
        [sheet addAction:[UIAlertAction actionWithTitle:RBServerLabel(host, ports, name)
                                                  style:UIAlertActionStyleDefault
                                                handler:^(UIAlertAction *action) {
                                                    (void)action;
                                                    [weakSelf showEditServerWithHost:host ports:ports name:name];
                                                }]];
    }
    [sheet addAction:[UIAlertAction actionWithTitle:RBSignInText(@"cancel") style:UIAlertActionStyleCancel handler:nil]];
    sheet.popoverPresentationController.sourceView = _serverButton;
    sheet.popoverPresentationController.sourceRect = _serverButton.bounds;
    [self presentDialog:sheet];
}

- (void)showAddServer {
    UIViewController *presenter = [self presenter];
    if (presenter == nil) {
        return;
    }
    UIAlertController *alert = [UIAlertController
        alertControllerWithTitle:RBSignInText(@"server.add.title")
                         message:RBSignInText(@"server.help")
                  preferredStyle:UIAlertControllerStyleAlert];
    [self addServerFieldsToAlert:alert host:@"" ports:@"" name:@""];
    __weak typeof(self) weakSelf = self;
    __weak UIAlertController *weakAlert = alert;
    [alert addAction:[UIAlertAction actionWithTitle:RBSignInText(@"cancel") style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:RBSignInText(@"server.connect")
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
                                                (void)action;
                                                NSString *host = weakAlert.textFields[0].text ?: @"";
                                                NSString *ports = weakAlert.textFields[1].text ?: @"";
                                                NSString *name = weakAlert.textFields[2].text ?: @"";
                                                if (![RBServerList saveServerWithHost:host ports:ports name:name] ||
                                                    ![RBServerList chooseServerWithHost:host ports:ports]) {
                                                    [weakSelf showInvalidServer];
                                                    return;
                                                }
                                                [weakSelf askRestartForServer:RBServerLabel(host, ports, name)];
                                            }]];
    [self presentDialog:alert];
}

- (void)showInvalidServer {
    UIViewController *presenter = [self presenter];
    if (presenter == nil) {
        return;
    }
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:RBSignInText(@"server.invalid.title")
                                                                   message:RBSignInText(@"server.invalid.message")
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:RBSignInText(@"ok") style:UIAlertActionStyleDefault handler:nil]];
    [self presentDialog:alert];
}

- (void)handleLanguageButtonTap:(id)sender {
    UIViewController *presenter = [self presenter];
    if (presenter == nil) {
        return;
    }
    UIAlertController *sheet = [UIAlertController alertControllerWithTitle:RBSignInText(@"language.title")
                                                                   message:nil
                                                            preferredStyle:UIAlertControllerStyleActionSheet];
    __weak typeof(self) weakSelf = self;
    NSString *current = RBSignInLanguage();
    for (NSString *code in RBSignInLanguageCodes()) {
        NSString *name = RBSignInLanguageName(code);
        NSString *title = [code isEqualToString:current] ? [@"\u2713 " stringByAppendingString:name] : name;
        [sheet addAction:[UIAlertAction actionWithTitle:title
                                                  style:UIAlertActionStyleDefault
                                                handler:^(UIAlertAction *action) {
                                                    (void)action;
                                                    RBSignInSetLanguage(code);
                                                    [weakSelf updateContentsForCurrentState];
                                                }]];
    }
    [sheet addAction:[UIAlertAction actionWithTitle:RBSignInText(@"cancel") style:UIAlertActionStyleCancel handler:nil]];
    UIView *source = [sender isKindOfClass:UIView.class] ? sender : _languageButton;
    sheet.popoverPresentationController.sourceView = source;
    sheet.popoverPresentationController.sourceRect = source.bounds;
    [self presentDialog:sheet];
}

- (void)handleServerButtonTap:(id)sender {
    UIViewController *presenter = [self presenter];
    if (presenter == nil) {
        return;
    }
    NSString *current = [RBServerList currentHost];
    UIAlertController *sheet = [UIAlertController alertControllerWithTitle:RBSignInText(@"server.title")
                                                                   message:nil
                                                            preferredStyle:UIAlertControllerStyleActionSheet];
    __weak typeof(self) weakSelf = self;
    NSString *builtInHost = [RBServerList builtInHost];
    BOOL onSaved = NO;
    for (NSDictionary<NSString *, NSString *> *server in [RBServerList savedServers]) {
        onSaved = onSaved || [RBServerList isCurrentServerWithHost:server[@"host"] ports:server[@"ports"]];
    }
    if (builtInHost != nil) {
        BOOL isCurrent = !onSaved && [builtInHost isEqualToString:current];
        NSString *builtInLabel = RBServerLabel(builtInHost, nil, nil);
        NSString *title = isCurrent ? [NSString stringWithFormat:@"\u2713 %@", builtInLabel] : builtInLabel;
        [sheet addAction:[UIAlertAction actionWithTitle:title
                                                  style:UIAlertActionStyleDefault
                                                handler:^(UIAlertAction *action) {
                                                    (void)action;
                                                    if (!isCurrent) {
                                                        [RBServerList chooseBuiltInServer];
                                                        [weakSelf askRestartForServer:builtInLabel];
                                                    }
                                                }]];
    }
    for (NSDictionary<NSString *, NSString *> *server in [RBServerList savedServers]) {
        NSString *host = server[@"host"], *ports = server[@"ports"];
        BOOL isCurrent = [RBServerList isCurrentServerWithHost:host ports:ports];
        NSString *label = RBServerLabel(host, ports, server[@"name"]);
        NSString *title = label;
        if (isCurrent) {
            title = [@"\u2713 " stringByAppendingString:title];
        }
        [sheet addAction:[UIAlertAction actionWithTitle:title
                                                  style:UIAlertActionStyleDefault
                                                handler:^(UIAlertAction *action) {
                                                    (void)action;
                                                    if (isCurrent) {
                                                        return;
                                                    }
                                                    if (![RBServerList chooseServerWithHost:host ports:ports]) {
                                                        [weakSelf showInvalidServer];
                                                        return;
                                                    }
                                                    [weakSelf askRestartForServer:label];
                                                }]];
    }
    [sheet addAction:[UIAlertAction actionWithTitle:RBSignInText(@"server.add.menu")
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
                                                (void)action;
                                                [weakSelf showAddServer];
                                            }]];
    if ([self editableServers].count > 0) {
        [sheet addAction:[UIAlertAction actionWithTitle:RBSignInText(@"server.edit.menu")
                                                  style:UIAlertActionStyleDefault
                                                handler:^(UIAlertAction *action) {
                                                    (void)action;
                                                    [weakSelf showEditServerList];
                                                }]];
    }
    [sheet addAction:[UIAlertAction actionWithTitle:RBSignInText(@"cancel") style:UIAlertActionStyleCancel handler:nil]];
    UIView *source = [sender isKindOfClass:UIView.class] ? sender : _serverButton;
    sheet.popoverPresentationController.sourceView = source;
    sheet.popoverPresentationController.sourceRect = source.bounds;
    [self presentDialog:sheet];
}

@end
