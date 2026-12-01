#import "RBAuthUIKitSignInOverlay.h"

#import "RBAuthUIKitOwnerConditions.h"
#import "RBServerList.h"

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
@property(nonatomic, strong, nullable) UIButton *serverButton;
- (void)ensureViewsCreated;
- (void)updateContentsForCurrentState;
- (void)handleSignInButtonTap:(id)sender;
@end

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

- (BOOL)syncWithForegroundOwner:(UIViewController *)foregroundOwner {
    if (![NSThread isMainThread]) {
        return NO;
    }
    if (!_sessionController.requiresSignInOverlay) {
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
                                 [strongSelf detachOverlay];
                                 return;
                             }
                             [strongSelf updateContentsForCurrentState];
                         }];
    if (!_sessionController.requiresSignInOverlay) {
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
    titleLabel.text = @"Sign in to LINE PLAY";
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
    [button setTitle:@"Sign in with Discord" forState:UIControlStateNormal];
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
    [card addSubview:server];
    [overlay addSubview:card];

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

        [server.topAnchor constraintEqualToAnchor:button.bottomAnchor constant:12.0],
        [server.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:20.0],
        [card.trailingAnchor constraintEqualToAnchor:server.trailingAnchor constant:20.0],
        [server.heightAnchor constraintGreaterThanOrEqualToConstant:30.0],
        [card.bottomAnchor constraintEqualToAnchor:server.bottomAnchor
                                          constant:16.0],
    ]];

    _overlayView = overlay;
    _cardView = card;
    _titleLabel = titleLabel;
    _statusLabel = statusLabel;
    _signInButton = button;
    _serverButton = server;
}

- (void)updateContentsForCurrentState {
    if (_overlayView == nil) {
        return;
    }
    RBAuthSignInGateState state = _sessionController.state;
    switch (state) {
    case RBAuthSignInGateStateSignInRequired:
        _statusLabel.text =
            @"Sign in with Discord to connect to this server.";
        break;
    case RBAuthSignInGateStateAttemptInProgress:
        switch (_sessionController.lastFlowStatus) {
        case RBAuthFlowStatusWaitingForOwningApplicationForeground:
            _statusLabel.text = @"Finishing browser handoff...";
            break;
        case RBAuthFlowStatusExchangeInProgress:
            _statusLabel.text = @"Exchanging sign-in ticket...";
            break;
        default:
            _statusLabel.text = @"Completing Discord sign-in...";
            break;
        }
        break;
    case RBAuthSignInGateStateRetryRequired:
        switch (_sessionController.lastFlowStatus) {
        case RBAuthFlowStatusCancelled:
            _statusLabel.text =
                @"Sign-in was cancelled. Tap below to try again.";
            break;
        case RBAuthFlowStatusExpired:
            _statusLabel.text =
                @"Sign-in ticket expired before exchange. Tap below to try again.";
            break;
        case RBAuthFlowStatusForegroundLost:
            _statusLabel.text =
                @"Sign-in paused because window lost foreground. Tap below to try again.";
            break;
        case RBAuthFlowStatusExchangeTimedOut:
            _statusLabel.text =
                @"Sign-in exchange timed out. Tap below to try again.";
            break;
        case RBAuthFlowStatusCommitFailed:
            _statusLabel.text =
                @"Sign-in credential save failed. Tap below to try again.";
            break;
        default:
            _statusLabel.text =
                @"Sign-in could not be completed. Tap below to try again.";
            break;
        }
        break;
    case RBAuthSignInGateStateAuthorized:
        _statusLabel.text = @"Signed in.";
        break;
    }

    BOOL canStart = _sessionController.canStartSignIn;
    _signInButton.enabled = canStart;
    _signInButton.alpha = canStart ? 1.0 : 0.6;
    _serverButton.enabled = canStart;
    NSString *host = [RBServerList currentHost] ?: @"?";
    [_serverButton setTitle:[NSString stringWithFormat:@"Server: %@  \u25BE", host] forState:UIControlStateNormal];
}

- (void)handleSignInButtonTap:(id)sender {
    (void)sender;
    [self triggerSignIn];
}

// The topmost view controller of the synced foreground owner, to present the server list from.
- (nullable UIViewController *)presenter {
    UIViewController *top = _foregroundOwner;
    while (top.presentedViewController != nil) {
        top = top.presentedViewController;
    }
    return top;
}

- (void)askRestartForHost:(NSString *)host {
    UIViewController *presenter = [self presenter];
    if (presenter == nil) {
        return;
    }
    UIAlertController *alert = [UIAlertController
        alertControllerWithTitle:@"Server changed"
                         message:[NSString stringWithFormat:@"LINE PLAY will close. Open it again to connect to %@.", host]
                  preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"OK"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
                                                (void)action;
                                                exit(0); // the socket routing is set up once, at start
                                            }]];
    [presenter presentViewController:alert animated:YES completion:nil];
}

// The host and ports fields of the add and edit alerts.
- (void)addServerFieldsToAlert:(UIAlertController *)alert host:(NSString *)host ports:(NSString *)ports {
    NSArray<NSString *> *placeholders = @[ @"play.example.com", @"Ports (optional)" ];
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
}

- (void)showEditServerWithHost:(NSString *)oldHost ports:(NSString *)oldPorts {
    UIViewController *presenter = [self presenter];
    if (presenter == nil) {
        return;
    }
    UIAlertController *alert = [UIAlertController
        alertControllerWithTitle:@"Edit server"
                         message:@"Host name or IPv4 address. Ports only when the server moved them, e.g. 443=8443,80=8080."
                  preferredStyle:UIAlertControllerStyleAlert];
    [self addServerFieldsToAlert:alert host:oldHost ports:oldPorts];
    __weak typeof(self) weakSelf = self;
    __weak UIAlertController *weakAlert = alert;
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"Remove"
                                              style:UIAlertActionStyleDestructive
                                            handler:^(UIAlertAction *action) {
                                                (void)action;
                                                BOOL wasCurrent = [RBServerList isCurrentServerWithHost:oldHost ports:oldPorts];
                                                [RBServerList removeServerWithHost:oldHost ports:oldPorts];
                                                NSString *fallback = [RBServerList fallbackHost];
                                                if (wasCurrent && fallback != nil) {
                                                    [weakSelf askRestartForHost:fallback];
                                                }
                                            }]];
    [alert addAction:[UIAlertAction actionWithTitle:@"Save"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
                                                (void)action;
                                                NSString *host = weakAlert.textFields[0].text ?: @"";
                                                NSString *ports = weakAlert.textFields[1].text ?: @"";
                                                BOOL wasCurrent = [RBServerList isCurrentServerWithHost:oldHost ports:oldPorts];
                                                if (![RBServerList replaceServerWithHost:oldHost
                                                                                   ports:oldPorts
                                                                                withHost:host
                                                                                   ports:ports]) {
                                                    [weakSelf showInvalidServer];
                                                    return;
                                                }
                                                if (wasCurrent) {
                                                    [weakSelf askRestartForHost:host];
                                                }
                                            }]];
    [presenter presentViewController:alert animated:YES completion:nil];
}

- (void)showEditServerList {
    UIViewController *presenter = [self presenter];
    if (presenter == nil) {
        return;
    }
    UIAlertController *sheet = [UIAlertController alertControllerWithTitle:@"Edit or remove a server"
                                                                   message:nil
                                                            preferredStyle:UIAlertControllerStyleActionSheet];
    __weak typeof(self) weakSelf = self;
    for (NSDictionary<NSString *, NSString *> *server in [RBServerList savedServers]) {
        NSString *host = server[@"host"], *ports = server[@"ports"];
        NSString *title = ports.length > 0 ? [NSString stringWithFormat:@"%@ (%@)", host, ports] : host;
        [sheet addAction:[UIAlertAction actionWithTitle:title
                                                  style:UIAlertActionStyleDefault
                                                handler:^(UIAlertAction *action) {
                                                    (void)action;
                                                    [weakSelf showEditServerWithHost:host ports:ports];
                                                }]];
    }
    [sheet addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    sheet.popoverPresentationController.sourceView = _serverButton;
    sheet.popoverPresentationController.sourceRect = _serverButton.bounds;
    [presenter presentViewController:sheet animated:YES completion:nil];
}

- (void)showAddServer {
    UIViewController *presenter = [self presenter];
    if (presenter == nil) {
        return;
    }
    UIAlertController *alert = [UIAlertController
        alertControllerWithTitle:@"Add server"
                         message:@"Host name or IPv4 address. Ports only when the server moved them, e.g. 443=8443,80=8080."
                  preferredStyle:UIAlertControllerStyleAlert];
    [self addServerFieldsToAlert:alert host:@"" ports:@""];
    __weak typeof(self) weakSelf = self;
    __weak UIAlertController *weakAlert = alert;
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"Connect"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
                                                (void)action;
                                                NSString *host = weakAlert.textFields[0].text ?: @"";
                                                NSString *ports = weakAlert.textFields[1].text ?: @"";
                                                if (![RBServerList saveServerWithHost:host ports:ports] ||
                                                    ![RBServerList chooseServerWithHost:host ports:ports]) {
                                                    [weakSelf showInvalidServer];
                                                    return;
                                                }
                                                [weakSelf askRestartForHost:host];
                                            }]];
    [presenter presentViewController:alert animated:YES completion:nil];
}

- (void)showInvalidServer {
    UIViewController *presenter = [self presenter];
    if (presenter == nil) {
        return;
    }
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Not a valid server"
                                                                   message:@"Check the host name and the ports."
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [presenter presentViewController:alert animated:YES completion:nil];
}

- (void)handleServerButtonTap:(id)sender {
    UIViewController *presenter = [self presenter];
    if (presenter == nil) {
        return;
    }
    NSString *current = [RBServerList currentHost];
    UIAlertController *sheet = [UIAlertController alertControllerWithTitle:@"Server"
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
        NSString *title = isCurrent ? [NSString stringWithFormat:@"\u2713 %@", builtInHost] : builtInHost;
        [sheet addAction:[UIAlertAction actionWithTitle:title
                                                  style:UIAlertActionStyleDefault
                                                handler:^(UIAlertAction *action) {
                                                    (void)action;
                                                    if (!isCurrent) {
                                                        [RBServerList chooseBuiltInServer];
                                                        [weakSelf askRestartForHost:builtInHost];
                                                    }
                                                }]];
    }
    for (NSDictionary<NSString *, NSString *> *server in [RBServerList savedServers]) {
        NSString *host = server[@"host"], *ports = server[@"ports"];
        BOOL isCurrent = [RBServerList isCurrentServerWithHost:host ports:ports];
        NSString *title = ports.length > 0 ? [NSString stringWithFormat:@"%@ (%@)", host, ports] : host;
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
                                                    [weakSelf askRestartForHost:host];
                                                }]];
    }
    [sheet addAction:[UIAlertAction actionWithTitle:@"Add server…"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
                                                (void)action;
                                                [weakSelf showAddServer];
                                            }]];
    if ([RBServerList savedServers].count > 0) {
        [sheet addAction:[UIAlertAction actionWithTitle:@"Edit or remove…"
                                                  style:UIAlertActionStyleDefault
                                                handler:^(UIAlertAction *action) {
                                                    (void)action;
                                                    [weakSelf showEditServerList];
                                                }]];
    }
    [sheet addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    UIView *source = [sender isKindOfClass:UIView.class] ? sender : _serverButton;
    sheet.popoverPresentationController.sourceView = source;
    sheet.popoverPresentationController.sourceRect = source.bounds;
    [presenter presentViewController:sheet animated:YES completion:nil];
}

@end
